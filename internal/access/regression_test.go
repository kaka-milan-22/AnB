package access

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/creack/pty"
	"github.com/kaka-milan-22/AnB/v4/internal/server"
)

func TestCLIProfilesAndPTY(t *testing.T) {
	h := setup(t)
	home := t.TempDir()
	binary := filepath.Join(home, "alice")
	build := exec.Command("go", "build", "-o", binary, "../../cmd/alice")
	if b, e := build.CombinedOutput(); e != nil {
		t.Fatalf("%s: %v", b, e)
	}
	dir := filepath.Join(home, ".anb-v4", "profiles", "agent-default")
	must(t, os.MkdirAll(dir, 0700))
	cfg := h.agent.Certificates[0]
	priv, e := x509.MarshalPKCS8PrivateKey(cfg.PrivateKey)
	must(t, e)
	for name, b := range map[string][]byte{
		"profile.json": []byte(fmt.Sprintf(`{"address":%q,"server":"localhost","identity":"agent-default"}`, h.addr)),
		"client.key":   pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: priv}),
		"client.crt":   pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cfg.Leaf.Raw}),
		"ca.crt":       h.roots, "exec-allowlist.rules": []byte(".*\n"),
	} {
		must(t, os.WriteFile(filepath.Join(dir, name), b, 0600))
	}
	// Never read a workstation's actual human profile in a test.
	run := func(ok bool, args ...string) {
		ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, binary, args...)
		cmd.Env = []string{"HOME=" + home, "ANB_PROFILE=agent", "ANB_ALICE_DIR=" + dir, "ANB_BOB_ALLOW_ALL=1"}
		m, s, e := pty.Open()
		must(t, e)
		defer m.Close()
		defer s.Close()
		cmd.Stdin, cmd.Stdout, cmd.Stderr = s, s, s
		var output bytes.Buffer
		drained := make(chan struct{})
		go func() { io.Copy(&output, m); close(drained) }()
		if e := cmd.Run(); (e == nil) != ok || ctx.Err() != nil {
			t.Fatalf("%v: %v", args, e)
		}
		s.Close()
		select {
		case <-drained:
			if strings.Contains(output.String(), "synthetic-value") {
				t.Fatal("plaintext exposed")
			}
		case <-ctx.Done():
			t.Fatal("PTY drain timeout")
		}
	}
	run(true, "status")
	run(true, "get", "dev.gh-token")
	run(false, "get", "dev.gh-token", "--reveal")
	run(false, "--profile", "../human", "status")
	run(false, "exec", "--", "/bin/sh")
	run(false, "write", filepath.Join(home, "out"), "--content", "<agent-vault:dev.gh-token>")
	if _, e := os.Stat(filepath.Join(home, "out")); !os.IsNotExist(e) {
		t.Fatal("wrote file")
	}
}

func TestScopesQuotaAndApprovalIsolation(t *testing.T) {
	h := setup(t)
	id := h.p.Identities["agent-default"]
	for _, op := range []string{"shell", "run", "delete", "overwrite", "import", "read", "scan", "redact", "template", "write", "reveal", "decrypt", "decryptMany", "revoke", "policy-apply", "approve", "sign-csr"} {
		r := Request{Version: 4, Op: op, Key: "dev.gh-token"}
		switch op {
		case "shell", "run":
			r.Args = []string{"TOKEN", "/bin/sh"}
		case "import":
			r.Key = ""
			r.Values = map[string]string{"dev.gh-x": "test"}
		case "read", "scan", "redact":
			r.Key = ""
			r.Value = "test"
		case "template", "write":
			r.Key = ""
			r.Value = "<agent-vault:dev.gh-token>"
			r.Target = "/tmp/example"
		case "overwrite":
			r.Value = "test"
		case "approve":
			r.Key = ""
			r.Ticket = randomID()
		}
		if h.p.allows(id, r) {
			t.Errorf("agent authorized %s", op)
		}
	}
	id.Rate = 1
	h.p.Identities["agent-default"] = id
	h.p.Revision++
	must(t, Apply(h.dir, encode(t, h.p)))
	r := Request{Version: 4, Op: "status"}
	_, e := Call(h.addr, h.agent, r, nil)
	must(t, e)
	if _, e = Call(h.addr, h.agent, r, nil); e == nil {
		t.Fatal("quota exceeded")
	}
	_, e = Call(h.addr, h.human, r, nil)
	must(t, e)
}

func TestResumedStateRechecks(t *testing.T) {
	h := setup(t)
	leaf := h.agent.Certificates[0].Leaf
	st := tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.X25519MLKEM768, DidResume: true, VerifiedChains: [][]*x509.Certificate{{leaf, h.ca}}}
	must(t, h.s.VerifyConnection(st))
	delete(h.p.Identities, "agent-default")
	h.p.Revoked = []string{Digest(leaf.Raw)}
	h.p.Revision++
	must(t, Apply(h.dir, encode(t, h.p)))
	if h.s.VerifyConnection(st) == nil {
		t.Fatal("resumption accepted revoked pin")
	}
}

func TestSimultaneousCreateAndSnapshot(t *testing.T) {
	h := setup(t)
	tx := h.approved(t)
	var wins atomic.Int32
	var wg sync.WaitGroup
	for range 6 {
		wg.Go(func() {
			if _, e := Call(h.addr, h.agent, Request{Version: 4, Op: "create", Key: "dev.gh-race", Value: "test"}, nil); e == nil {
				wins.Add(1)
			}
		})
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatal(wins.Load())
	}
	if h.s.commit(tx).Error == "" {
		t.Fatal("vault changed during approval")
	}
}

func TestClosedPolicy(t *testing.T) {
	h := setup(t)
	raw := encode(t, h.p)
	for _, b := range [][]byte{bytes.Replace(raw, []byte(`"require_approval":false,`), nil, 1), bytes.Replace(raw, []byte(`"deny"`), []byte(`"allow"`), 1), bytes.Replace(raw, []byte(`"agent"`), []byte(`"admin"`), 1), bytes.Replace(raw, []byte(`"version":4`), []byte(`"version":4,"version":4`), 1), bytes.Replace(raw, []byte(`"version":4`), []byte(`"version":4,"allow_fallback":true`), 1)} {
		if _, e := Parse(b); e == nil {
			t.Fatal("invalid policy accepted")
		}
	}
	old := h.p.Identities["operator"]
	rawKey, e := h.human.Certificates[0].Leaf.PublicKey.(*ecdsa.PublicKey).Bytes()
	must(t, e)
	old.Approval = fmt.Sprintf("%x", rawKey)
	h.p.Identities["operator"] = old
	if _, e := Parse(encode(t, h.p)); e == nil {
		t.Fatal("reused TLS key")
	}
}

func TestApprovalTimeoutAndAudit(t *testing.T) {
	h := setup(t)
	var mu sync.Mutex
	var log strings.Builder
	h.s.audit = func(kind string, kv ...any) { mu.Lock(); defer mu.Unlock(); fmt.Fprint(&log, kind, kv) }
	h.p.TTL = 1
	h.p.Revision++
	must(t, Apply(h.dir, encode(t, h.p)))
	_, e := Call(h.addr, h.human, reveal(), mockApproval{key: h.approval, before: func() { time.Sleep(1100 * time.Millisecond) }})
	if e != ErrExpired {
		t.Fatal("expected challenge expiry", e)
	}
	mu.Lock()
	defer mu.Unlock()
	if strings.Contains(log.String(), "synthetic-value") || strings.Contains(log.String(), "dev.gh-token") || !strings.Contains(log.String(), "DENY") {
		t.Fatal("audit failure")
	}
}

// Enable tickets on a test listener only. Real TLS 1.3 resumptions must
// still pass through the same VerifyConnection callback.
func TestTLS13Resumption(t *testing.T) {
	h := setup(t)
	cfg := h.server.Clone()
	cfg.SessionTicketsDisabled = false
	var resumed atomic.Int32
	cfg.VerifyConnection = func(st tls.ConnectionState) error {
		if st.DidResume {
			resumed.Add(1)
		}
		return h.s.VerifyConnection(st)
	}
	l, e := tls.Listen("tcp", "127.0.0.1:0", cfg)
	must(t, e)
	done := make(chan struct{})
	go func() { defer close(done); server.Sessions(h.s.Session, h.s.audit).Serve(l) }()
	defer func() { l.Close(); <-done }()
	client := h.agent.Clone()
	client.ClientSessionCache = tls.NewLRUClientSessionCache(2)
	status := func() error {
		_, err := Call(l.Addr().String(), client, Request{Version: 4, Op: "status"}, nil)
		return err
	}
	must(t, status())
	must(t, status())
	if resumed.Load() != 1 {
		t.Fatal("did not resume")
	}
	h.p.Revision++
	h.p.Revoked = []string{h.p.Identities["agent-default"].Fingerprint}
	delete(h.p.Identities, "agent-default")
	must(t, Apply(h.dir, encode(t, h.p)))
	if status() == nil || resumed.Load() != 2 {
		t.Fatal("revocation missing from resumption check")
	}
}
