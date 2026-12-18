package signeripc

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/kaka-milan-22/AnB/v5/internal/access"
)

func TestKeyGrammarCompatibility(t *testing.T) {
	if checkVersion("alice-signer 1.0.2 IPC 1 wire 401\n") != nil {
		t.Fatal("compatible signer rejected")
	}
	for _, version := range []string{"1.0.0 IPC 1 wire 401", "1.0.1 IPC 1 wire 401", "1.0.2 IPC 2 wire 401", "1.0.2 IPC 1 wire 4"} {
		if checkVersion("alice-signer "+version) != Upgrade {
			t.Fatal(version)
		}
	}
}

func TestStrictProtocol(t *testing.T) {
	const valid = `{"version":1,"operation":"status","profile":"test"}`
	frame := func(body string) []byte {
		return append(binary.BigEndian.AppendUint32(nil, uint32(len(body))), body...)
	}
	for _, b := range [][]byte{
		{}, {0, 0, 0, 0}, {255, 255, 255, 255}, frame(valid)[:9], append(frame(valid), 1), append(frame(valid), frame(valid)...), frame(valid + valid),
		frame(`{"version":1,"operation":"status","operation":"sign","profile":"test"}`),
		frame(`{"version":1,"operation":"status","profile":"test","address":"localhost"}`),
		frame(`{"version":1,"operation":"delete","profile":"test","key":"dev.test","approval_mode":"device-password"}`),
		frame(`{"version":1,"operation":"status","profile":null}`),
		frame(`{"version":1,"operation":"exec","profile":"test","executor":"test","args":[ ]}`),
		frame(`{"version":1,"operation":"reveal","profile":"test","key":"dev.test","digest":"fake"}`),
		frame(`{"version":1,"operation":"status","Profile":"test"}`),
	} {
		var q Request
		if Read(bytes.NewReader(b), &q, MaxRequest) == nil {
			t.Fatal("accepted malformed frame")
		}
	}
	var q Request
	if Read(bytes.NewReader(frame(valid)), &q, MaxRequest) != nil {
		t.Fatal("valid frame")
	}
	for _, op := range []string{"sign", "tls_sign", "sign_digest", "decrypt", "load_private_key", "export_sealed_state", "approve", "enroll", "policy-apply", "unknown"} {
		q.Operation = op
		if _, e := q.Business(); e != Upgrade {
			t.Fatal("unexpected capability")
		}
	}
	q.Operation = "status"
	q.Version++
	if _, e := q.Business(); e != Upgrade {
		t.Fatal("IPC version")
	}
	q.Version = Version
	q.Profile = "../prod"
	if _, e := q.Business(); e == nil {
		t.Fatal("profile traversal")
	}
	q = Request{Version: Version, Profile: "test", Operation: "exec", Executor: "github-api"}
	if _, e := q.Business(); e != nil {
		t.Fatal("executor id")
	}
	q.Args = []string{"injected"}
	if _, e := q.Business(); e == nil {
		t.Fatal("executor arguments")
	}
	q = Request{Version: Version, Profile: "test", Operation: "reveal", Key: "dev.test"}
	if r, e := q.Business(); e != nil || r.Target != access.TerminalTarget {
		t.Fatal("missing target")
	}
	q.Destination = "/tmp/path"
	if _, e := q.Business(); e == nil {
		t.Fatal("target injection")
	}
}

func TestPublicResponse(t *testing.T) {
	const marker = "private-fixture"
	var b bytes.Buffer
	reply := Response{Version: 1, Signer: "1", Result: Public(access.Response{Status: "ok", Plaintext: marker, RevealBytes: []byte(marker), Error: marker, Challenge: &access.Challenge{Nonce: marker}})}
	if Write(&b, reply, MaxResponse) != nil || bytes.Contains(b.Bytes(), []byte(marker)) || bytes.Contains(b.Bytes(), []byte("reveal_bytes")) {
		t.Fatal("secret response")
	}
	if (Request{Operation: "create"}).Error(marker) != access.ErrUnknown {
		t.Fatal("unknown outcome")
	}
}

func TestEarlyExit(t *testing.T) {
	for _, tc := range []struct {
		op   string
		want error
	}{{"status", Lost}, {"exec", access.ErrUnknown}, {"create", access.ErrUnknown}} {
		if _, e := exchange("/usr/bin/false", Request{Version: 1, Operation: tc.op, Profile: "test"}, 2*time.Second); !errors.Is(e, tc.want) {
			t.Fatal("wrong failure after exit")
		}
	}
}

func TestRejectReplacement(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "alice-signer")
	if os.Symlink("/usr/bin/false", f) != nil {
		t.Fatal("fixture")
	}
	if Protected(f) == nil || signature(f) == nil {
		t.Fatal("accepted alternate path")
	}
}

func TestPublicErrorMessages(t *testing.T) {
	for _, tc := range []struct{ op, code, want string }{
		{"has", "missing", "key not found: dev.test"},
		{"metadata", "missing", "key not found: dev.test"},
		{"has", "refused", "operation refused"},
		{"metadata", "refused", "operation refused"},
		{"reveal", "missing", "key not found: dev.test"},
		{"delete", "missing", "key not found: dev.test"},
		{"overwrite", "missing", "key not found: dev.test; use 'alice set' to create it"},
		{"create", "exists", "key already exists: dev.test; use --force to overwrite"},
		{"exec", "executor", "executor not allowed: unknown"},
		{"exec", "executor unavailable", "executor unavailable"},
		{"status", "policy", "authorization denied"},
		{"status", "profile-missing", "profile not found"},
		{"delete", "touch-unavailable", "Touch ID unavailable"},
		{"delete", "touch-failed", "Touch ID authentication failed"},
		{"delete", "password-unavailable", "Device Password unavailable"},
		{"delete", "password-failed", "Device Password authentication failed"},
		{"delete", "enclave-unavailable", "Secure Enclave unavailable"},
		{"delete", "approval-denied", "approval denied"},
		{"status", "profile", "invalid or unenrolled profile"},
		{"delete", "cancel", "approval cancelled"},
		{"delete", "touch-cancel", "approval cancelled"},
		{"delete", "touch", "Touch ID authentication failed or unavailable"},
		{"delete", "expired", "approval expired"},
		{"status", "rate", "rate limit exceeded"},
		{"delete", "locked", "vault locked"},
		{"create", "missing", "operation outcome unknown; verify before retrying"},
		{"status", "vault", "vault unavailable"},
		{"status", "unavailable", "Bob unavailable"},
		{"status", "upgrade", "incompatible signer version"},
		{"reveal", "terminal", "interactive terminal required"},
		{"status", "invalid", "invalid argument"},
		{"delete", "unknown", "operation outcome unknown; verify before retrying"},
		{"overwrite", "private-fixture", "operation outcome unknown; verify before retrying"},
		{"has", "private-fixture", "signer unavailable"},
	} {
		q := Request{Version: Version, Operation: tc.op, Profile: "test", Key: "dev.test"}
		switch tc.op {
		case "create", "overwrite":
			q.Value = "private-fixture"
		case "exec":
			q.Executor = "unknown"
			q.Key = ""
		}
		err := q.Error(tc.code)
		if err == nil || err.Error() != tc.want {
			t.Errorf("unexpected public message for %s/%s", tc.op, tc.code)
		}
	}
}
