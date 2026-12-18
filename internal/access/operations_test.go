package access

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDailyAndInsertOnly(t *testing.T) {
	h := setup(t)
	key := "business.example"
	create := func(k string) error {
		_, e := Call(h.addr, h.operator, Request{Version: Version, Op: "create", Key: k, Value: "synthetic-value"}, nil)
		return e
	}
	must(t, create(key))
	must(t, create("Business.example"))
	must(t, create("ordinary"))
	before, e := os.ReadFile(h.s.vault.VaultPath())
	must(t, e)
	for _, k := range []string{key, "ordinary", "default.ordinary", "Business.example", "business.ｅxample", "business/../example", "business..example", "admin.key", "Admin.Key", "system.key", "anb.key", "executor.key", "policy.key", "root.key"} {
		if create(k) == nil {
			t.Fatal(k)
		}
	}
	after, e := os.ReadFile(h.s.vault.VaultPath())
	must(t, e)
	if !bytes.Equal(before, after) {
		t.Fatal("existing entries changed")
	}
	for _, op := range []string{"list", "status", "has", "metadata", "audit"} {
		r := Request{Version: Version, Op: op}
		if op == "has" || op == "metadata" {
			r.Key = key
		}
		out, e := Call(h.addr, h.operator, r, nil)
		must(t, e)
		raw := string(encode(t, out))
		secret := []byte("synthetic-value")
		for _, bad := range []string{string(secret), Digest(secret), base64.StdEncoding.EncodeToString(secret), "plaintext", "Parameters"} {
			if strings.Contains(raw, bad) {
				t.Fatal("metadata leak", op)
			}
		}
	}
	// Even an absent, previously deleted executor credential stays reserved.
	_, e = Call(h.addr, h.operator, Request{Version: Version, Op: "delete", Key: "dev.gh-token"}, mockApproval{key: h.approval})
	must(t, e)
	if create("dev.gh-token") != ErrPolicy {
		t.Fatal("executor name squatting")
	}
}

func TestCaseSensitiveKeys(t *testing.T) {
	h := setup(t)
	approval := mockApproval{key: h.approval}
	call := func(r Request) Response {
		t.Helper()
		r.Version = Version
		out, err := Call(h.addr, h.operator, r, approval)
		must(t, err)
		return out
	}
	values := map[string]string{"OPENAI_API_KEY": "upper", "openai_api_key": "lower", "OPENAI-API-KEY": "hyphen"}
	for k, v := range values {
		call(Request{Op: "create", Key: k, Value: v})
	}
	imported := map[string]string{"Dev_App.Token_1": "mixed", "dev_app.Token_1": "other"}
	call(Request{Op: "import", Values: imported})
	for k, v := range imported {
		values[k] = v
	}
	check := func() {
		t.Helper()
		must(t, CheckVault(h.s.vault, h.s.keys))
		for k, want := range values {
			meta := call(Request{Op: "metadata", Key: k})
			if len(meta.Entries) != 1 || meta.Entries[0].Key != k {
				t.Fatal("metadata spelling changed", k)
			}
			out := call(Request{Op: "reveal", Key: k, Target: TerminalTarget})
			if string(out.RevealBytes) != want {
				t.Fatal("wrong entry", k)
			}
		}
	}
	check()
	call(Request{Op: "overwrite", Key: "OPENAI_API_KEY", Value: "changed"})
	values["OPENAI_API_KEY"] = "changed"
	check()
	call(Request{Op: "delete", Key: "OPENAI_API_KEY"})
	delete(values, "OPENAI_API_KEY")
	check()
	for _, k := range []string{"OPENAI_API_KEY", "OpenAI_API_Key"} {
		if _, err := Call(h.addr, h.operator, Request{Version: Version, Op: "has", Key: k}, nil); err != ErrKeyNotFound {
			t.Fatal("unexpected case-insensitive lookup", k, err)
		}
	}
}

func TestKeyAndIdentityGrammars(t *testing.T) {
	h := setup(t)
	if Name("Dev") || Name("dev_team") || !Name("dev-team") {
		t.Fatal("non-key names changed")
	}
	x := h.p.Executors["github-read"]
	x.Key = "Dev.GH_TOKEN"
	h.p.Executors["github-read"] = x
	p, err := Parse(encode(t, h.p))
	must(t, err)
	r := Request{Version: Version, Op: "create", Key: x.Key, Value: "fixture"}
	if p.allows(p.Identities["operator"], r) {
		t.Fatal("executor key not protected")
	}
	r.Key = "dev.gh_token"
	if !p.allows(p.Identities["operator"], r) {
		t.Fatal("executor protection matched a different key")
	}
}

func TestServerRequiresProofForEverySensitiveOperation(t *testing.T) {
	h := setup(t)
	id := h.p.Identities["operator"]
	shared := id
	id.Isolated = true
	h.p.Identities["operator"] = id
	h.p.Revision++
	must(t, Apply(h.dir, encode(t, h.p)))
	for _, op := range []string{"delete", "overwrite", "import", "reveal", "shell", "run", "write", "template", "scan", "read", "redact"} {
		r := Request{Version: Version, Op: op, Key: "dev.gh-token"}
		switch op {
		case "overwrite":
			r.Value = "other"
		case "shell", "run":
			r.Args = []string{"TOKEN", "/usr/bin/true"}
		case "import":
			r.Key = ""
			r.Values = map[string]string{"test.key": "fixture"}
		case "write", "template":
			r.Key = ""
			r.Target = "/tmp/example"
			r.Value = "<agent-vault:dev.gh-token>"
		case "scan", "read", "redact":
			r.Key = ""
			r.Value = "fixture"
		}
		rule, ok := Classify(op)
		if !ok || !rule.RequiresApproval || rule.RequiresIsolation && h.p.allows(shared, r) {
			t.Fatal(op)
		}
		tx := &transaction{id: randomID(), channel: randomID(), peer: h.operator.Certificates[0].Leaf, request: r, ctx: t.Context()}
		if !h.s.begin(tx) || tx.challenge == nil || !tx.challenge.matches(r) {
			t.Fatal("missing bound challenge", op)
		}
		if out := h.s.commit(tx); out.Error == "" || out.Plaintext != "" {
			t.Fatal("unsigned", op)
		}
	}
	for _, op := range []string{"approve", "gen", "enroll", "policy-upgrade", "allowlist", "revoke", "unknown", "policy-apply", "sign-operator"} {
		if h.p.allows(id, Request{Version: Version, Op: op}) {
			t.Fatal(op)
		}
	}
	tx := h.approved(t)
	tx.request.Op = "delete"
	if h.s.commit(tx).Error == "" {
		t.Fatal("cross-operation replay")
	}
}

func TestLostWriteAndOldResponse(t *testing.T) {
	h := setup(t)
	for _, tc := range []struct {
		op, reply string
		want      error
	}{
		{"create", "", ErrUnknown}, {"create", "{\"version\":4,\"status\":\"ok\"}\n", ErrUnknown}, {"status", "{\"version\":4,\"status\":\"ok\"}\n", ErrUnavailable},
	} {
		l, e := tls.Listen("tcp", "127.0.0.1:0", h.server)
		must(t, e)
		done := make(chan error, 1)
		go func() {
			c, e := l.Accept()
			if e != nil {
				done <- e
				return
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(3 * time.Second))
			_, e = bufio.NewReader(c).ReadBytes('\n')
			if e == nil && tc.reply != "" {
				_, e = c.Write([]byte(tc.reply))
			}
			done <- e
		}()
		r := Request{Version: Version, Op: tc.op}
		if tc.op == "create" {
			r.Key = "dev.one"
			r.Value = "fixture"
		}
		_, e = Call(l.Addr().String(), h.operator, r, nil)
		l.Close()
		must(t, <-done)
		if e != tc.want {
			t.Fatal(tc.op, e)
		}
	}
}

func TestOfflineUpgradeAndRollback(t *testing.T) {
	h := setup(t)
	dir := t.TempDir()
	retired, spki, revoked := randomID(), randomID(), randomID()
	oldKey, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, e)
	oldPoint, e := oldKey.PublicKey.Bytes()
	must(t, e)
	oldLeaf, oldTLS := randomID(), randomID()
	legacy := []byte(fmt.Sprintf(`{"version":4,"revision":6,"default":"deny","identities":{"old":{"role":"agent","spki_sha256":%q,"sha256":%q,"rate_limit":5,"policy":"dev"},"former":{"role":"human","spki_sha256":%q,"sha256":%q,"rate_limit":5,"approval_key":"%x"}},"policies":{"dev":{}},"executors":{},"revoked":[%q]}`, spki, retired, oldTLS, oldLeaf, oldPoint, revoked))
	write := func(name string, b []byte) { must(t, os.WriteFile(filepath.Join(dir, name), b, 0600)) }
	write("policy.json", legacy)
	write("policy.sha256", []byte(Digest(legacy)))
	source, e := os.ReadFile(h.s.vault.VaultPath())
	must(t, e)
	write("vault.json", source)
	if _, e = Load(dir); e == nil {
		t.Fatal("legacy accepted")
	}
	h.p.Revision = 7
	if UpgradePolicy(dir, encode(t, h.p)) == nil {
		t.Fatal("missing retirements")
	}
	h.p.Revoked = []string{retired, spki, revoked, oldTLS, oldLeaf}
	current := h.p.Identities["operator"]
	reused := current
	reused.Approval = fmt.Sprintf("%x", oldPoint)
	h.p.Identities["operator"] = reused
	if UpgradePolicy(dir, encode(t, h.p)) == nil {
		t.Fatal("legacy approval key accepted")
	}
	h.p.Identities["operator"] = current
	next := encode(t, h.p)
	if Apply(dir, next) == nil {
		t.Fatal("implicit upgrade")
	}
	must(t, UpgradePolicy(dir, next))
	if UpgradePolicy(dir, next) == nil || Apply(dir, legacy) == nil {
		t.Fatal("downgrade or replay")
	}
	svc, e := New(dir, h.s.keys, h.s.audit)
	must(t, e)
	tx := &transaction{id: randomID(), channel: randomID(), peer: h.operator.Certificates[0].Leaf, request: reveal(), ctx: t.Context()}
	if !svc.begin(tx) {
		t.Fatal("new credential")
	}
	// Roll back allowlist content under a new revision. Never roll back pins.
	old := h.p.Executors
	h.p.Executors = map[string]Executor{}
	h.p.Revision++
	must(t, Apply(dir, encode(t, h.p)))
	h.p.Executors = old
	h.p.Revision++
	must(t, Apply(dir, encode(t, h.p)))
	if svc.commit(tx).Error == "" {
		t.Fatal("stale approval")
	}
	after, e := os.ReadFile(svc.vault.VaultPath())
	must(t, e)
	if !bytes.Equal(source, after) {
		t.Fatal("vault changed")
	}
	// Pre-cutover abort restores the original checkpoint in a disposable copy.
	write("policy.json", legacy)
	write("policy.sha256", []byte(Digest(legacy)))
	if _, e = New(dir, h.s.keys, h.s.audit); e == nil {
		t.Fatal("mixed deployment")
	}
	b, e := checkpoint(dir)
	must(t, e)
	if !bytes.Equal(legacy, b) {
		t.Fatal("checkpoint")
	}
}

func TestBoundWriteAndCancellation(t *testing.T) {
	h := setup(t)
	r := Request{Version: Version, Op: "overwrite", Key: "dev.gh-token", Value: "replacement"}
	before, e := os.ReadFile(h.s.vault.VaultPath())
	must(t, e)
	for _, reason := range []string{"cancelled", "Touch ID unavailable"} {
		if _, e := Call(h.addr, h.operator, r, cancelledReview{fmt.Errorf("%s", reason)}); e == nil {
			t.Fatal(reason)
		}
	}
	tx := &transaction{id: randomID(), channel: randomID(), peer: h.operator.Certificates[0].Leaf, request: r, ctx: t.Context()}
	if !h.s.begin(tx) {
		t.Fatal("challenge")
	}
	tx.signature, e = (mockApproval{key: h.approval}).Approve(*tx.challenge)
	must(t, e)
	tx.request.Value = "tampered"
	if h.s.commit(tx).Error == "" {
		t.Fatal("parameter substitution")
	}
	after, e := os.ReadFile(h.s.vault.VaultPath())
	must(t, e)
	if !bytes.Equal(before, after) {
		t.Fatal("failed write changed vault")
	}
	_, e = Call(h.addr, h.operator, r, mockApproval{key: h.approval})
	must(t, e)
	out, e := Call(h.addr, h.operator, reveal(), mockApproval{key: h.approval})
	must(t, e)
	if out.Plaintext != r.Value {
		t.Fatal("approved overwrite not committed")
	}
}
