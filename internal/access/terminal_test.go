package access

import (
	"bytes"
	"crypto/ecdsa"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
)

func TestTerminalApproval(t *testing.T) {
	h := setup(t)
	r := reveal()
	r.Target = TerminalTarget
	legacy := h.approved(t)
	legacy.request = r
	if out := h.s.commit(legacy); out.Error == "" || out.RevealBytes != nil || out.Plaintext != "" {
		t.Fatal("display proof authorized terminal")
	}
	data := []byte("terminal-fixture\xff\x1b\n")
	v, e := h.s.vault.Load()
	must(t, e)
	entry, _ := v.Get(r.Key)
	entry.Value, e = h.s.keys.Encrypt(r.Key, data)
	must(t, e)
	v.Set(r.Key, entry)
	must(t, h.s.vault.Save(v))
	var mu sync.Mutex
	var audit strings.Builder
	h.s.audit = func(kind string, kv ...any) { mu.Lock(); defer mu.Unlock(); fmt.Fprintln(&audit, kind, kv) }
	out, e := Call(h.addr, h.operator, r, mockApproval{key: h.approval})
	if e != nil || !bytes.Equal(out.RevealBytes, data) || out.Plaintext != "" {
		t.Fatal("terminal round trip failed")
	}
	for _, p := range []Provider{nil, mockApproval{deny: true}, mockApproval{key: h.operator.Certificates[0].PrivateKey.(*ecdsa.PrivateKey)}, mockApproval{key: h.approval, before: func() {
		_, err := Call(h.addr, h.operator, Request{Version: Version, Op: "create", Key: "dev.changed", Value: "fixture"}, nil)
		must(t, err)
	}}} {
		out, e = Call(h.addr, h.operator, r, p)
		if e == nil || out.RevealBytes != nil || out.Plaintext != "" || strings.Contains(e.Error(), "terminal-fixture") {
			t.Fatal("invalid or stale proof released data")
		}
	}
	tx := &transaction{peer: h.operator.Certificates[0].Leaf, request: r, ctx: t.Context(), id: randomID(), channel: randomID()}
	if !h.s.begin(tx) || tx.challenge == nil || tx.challenge.Target != TerminalTarget {
		t.Fatal("terminal challenge missing")
	}
	tx.signature, e = mockApproval{key: h.approval}.Approve(*tx.challenge)
	must(t, e)
	if !bytes.Equal(h.s.commit(tx).RevealBytes, data) || h.s.commit(tx).Error == "" {
		t.Fatal("terminal proof consumption")
	}
	mu.Lock()
	defer mu.Unlock()
	if !strings.Contains(audit.String(), "ALLOW") || strings.Contains(audit.String(), "terminal-fixture") || strings.Contains(audit.String(), base64.StdEncoding.EncodeToString(data)) {
		t.Fatal("unsafe audit")
	}
}

func TestOperatorErrors(t *testing.T) {
	h := setup(t)
	provider := mockApproval{key: h.approval, before: func() { t.Fatal("unexpected approval") }}
	for _, c := range []struct {
		op, key, value, target, id string
		want                       error
		msg                        string
	}{
		{"reveal", "dev.missing", "", TerminalTarget, "", ErrKeyNotFound, "key not found: dev.missing"},
		{"delete", "dev.missing", "", "", "", ErrKeyNotFound, "key not found: dev.missing"},
		{"overwrite", "dev.missing", "new", "", "", ErrKeyNotFound, "key not found: dev.missing; use 'alice set' to create it"},
		{"create", "dev.hidden", "new", "", "", ErrKeyExists, "key already exists: dev.hidden; use --force to overwrite"},
		{"exec", "", "", "", "unknown", ErrExecutor, "executor not allowed: unknown"},
		{"create", "dev.gh-token", "new", "", "", ErrPolicy, ErrPolicy.Error()},
		{"create", "admin.missing", "new", "", "", ErrPolicy, ErrPolicy.Error()},
	} {
		r := Request{Version: Version, Op: c.op, Key: c.key, Value: c.value, Target: c.target, Executor: c.id}
		_, e := Call(h.addr, h.operator, r, provider)
		if !errors.Is(e, c.want) || e.Error() != c.msg {
			t.Fatalf("wrong %s classification", c.op)
		}
	}
	r := reveal()
	r.Target = TerminalTarget
	for _, k := range []string{"dev.hidden", "dev.missing"} {
		r.Key = k
		if _, e := Call(h.addr, h.other, r, provider); e == nil || errors.Is(e, ErrKeyNotFound) || strings.Contains(e.Error(), k) {
			t.Fatal("unregistered caller learned existence")
		}
	}
	h.s.keys.Zeroize()
	if _, e := Call(h.addr, h.operator, r, provider); !errors.Is(e, ErrVault) {
		t.Fatal("unavailable vault")
	}
	for code, want := range map[string]error{"rate limited": ErrRateLimited, codeExpired: ErrExpired, "OUTCOME_UNKNOWN": ErrUnknown} {
		if requestError(r, code) != want {
			t.Fatal("lost failure semantics")
		}
	}
	if requestError(r, "operation refused").Error() != "operation refused" {
		t.Fatal("misclassified legacy refusal")
	}
}
