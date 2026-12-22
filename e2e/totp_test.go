package e2e

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kaka-milan-22/AnB/v3/internal/aclrules"
	"github.com/kaka-milan-22/AnB/v3/internal/authz"
	"github.com/kaka-milan-22/AnB/v3/internal/client"
	"github.com/kaka-milan-22/AnB/v3/internal/crypto"
	"github.com/kaka-milan-22/AnB/v3/internal/proto"
	"github.com/kaka-milan-22/AnB/v3/internal/totp"
)

func TestBobOperationBoundary(t *testing.T) {
	const id = "e2e-exec-alice"
	ks := unlockedStore(t)
	az := &authz.Policy{Rules: map[string][]string{id: {"*"}, "second": {"*"}}}
	now := time.Unix(1234567890, 0)
	g := &totp.Gate{Dir: t.TempDir(), Store: ks, Authz: az, Now: func() time.Time { return now }}
	p := totp.Default()
	f := &crypto.EnvelopeFile{Current: 1, Keys: []crypto.Envelope{{ID: 1}}, TOTP: &crypto.TOTPState{Records: map[string]string{}}}
	save := func() {
		hash, err := p.Stage(g.Dir, az)
		if err != nil {
			t.Fatal(err)
		}
		f.TOTP.Policy = hash
		if err := totp.Save(g.Dir, ks, f, true); err != nil {
			t.Fatal(err)
		}
	}
	seed := []byte("12345678901234567890")
	if err := totp.Enable(ks, f, id, seed, totp.Code(seed, now.Unix()/30-1), now); err != nil {
		t.Fatal(err)
	}
	save()
	var audit bytes.Buffer
	var mu sync.Mutex
	b := startBobWithGate(t, ks, az, g, func(kind string, kv ...any) { mu.Lock(); defer mu.Unlock(); fmt.Fprintln(&audit, kind, kv) })
	h := harnessFor(t, b)
	// A local identity string cannot select another certificate's policy.
	cfg, err := h.vault.LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Identity = "second"
	if err := h.vault.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	h.run(t, fixture, "set", "sample", "--stdin")
	h.seedAllowlist(t, aclrules.LiteralRule("/bin/sh", []string{"-c", "test -n \"$TOKEN\""}, []string{"TOKEN=sample"}, "test"))
	args := []string{"exec", "--env", "TOKEN=<agent-vault:sample>", "--", "/bin/sh", "-c", "test -n \"$TOKEN\""}
	h.run(t, "", args...)
	packed := h.entry(t, "sample").Value
	if _, _, err := h.cl.Decrypt("sample", packed); err != client.ErrUnauthorized {
		t.Fatal("legacy unscoped decrypt")
	}
	if _, _, err := b.aliceClient(t, "second").Decrypt("sample", packed); err != nil {
		t.Fatal("unenrolled compatibility", err)
	}
	// A modified binary can declare exec and request plaintext. This test
	// documents the limit of command-purpose checks, not a CLI reveal.
	other := b.aliceClient(t, id)
	defer other.Close()
	if err := other.Begin(proto.Request{Op: proto.OpBegin, Operation: "exec"}, nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := other.Decrypt("sample", packed); err != client.ErrUnauthorized {
		t.Fatal("cross-operation reuse")
	}
	if pts, _, err := other.DecryptMany([]string{"sample"}, []string{packed}); err != nil || pts[0] != fixture {
		t.Fatal("generic decrypt boundary")
	}
	if _, _, err := other.DecryptMany([]string{"sample"}, []string{packed}); err != client.ErrUnauthorized {
		t.Fatal("reused invocation")
	}
	if err := p.Change(id, "exec", true); err != nil {
		t.Fatal(err)
	}
	if err := p.Change(id, "list", true); err != nil {
		t.Fatal(err)
	}
	save()
	for _, a := range [][]string{args, {"list"}, {"rollback", "sample", "--revision", "2"}} {
		c := h.command(t, a...)
		c.Stdin = strings.NewReader("123456\n")
		if out, err := c.CombinedOutput(); err == nil || !strings.Contains(string(out), "TOTP required") {
			t.Fatal("noninteractive bypass", a[0])
		}
	}
	if err := p.Change(id, "exec", false); err != nil {
		t.Fatal(err)
	}
	save()
	h.run(t, "", args...)
	good := totp.Code(seed, now.Unix()/30)
	for i, code := range []string{"999999", good, good} {
		cl := b.aliceClient(t, id)
		err := cl.Begin(proto.Request{Op: proto.OpBegin, Operation: "get.reveal", Key: "sample"}, func() (string, error) { return code, nil })
		if (i == 1) != (err == nil) {
			t.Fatal("unexpected OTP decision", i)
		}
		if err == nil {
			if pt, _, err := cl.Decrypt("sample", packed); err != nil || pt != fixture {
				t.Fatal("authorized reveal")
			}
		}
		cl.Close()
	}
	mu.Lock()
	events := audit.String()
	mu.Unlock()
	for _, s := range []string{fixture, string(seed), good, "999999"} {
		if strings.Contains(events, s) {
			t.Fatal("private audit data")
		}
	}
	for _, s := range []string{"TOTP_SUCCESS", "TOTP_FAILURE", "TOTP_REPLAY"} {
		if !strings.Contains(events, s) {
			t.Fatal("missing audit event", s)
		}
	}
	if err := os.Remove(filepath.Join(g.Dir, "totp-policy-"+f.TOTP.Policy+".json")); err != nil {
		t.Fatal(err)
	}
	// No permissive retry even for a non-TOTP operation.
	err = h.command(t, args...).Run()
	if err == nil {
		t.Fatal("missing policy ignored")
	}
}
