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

func TestStrictProtocol(t *testing.T) {
	const valid = `{"version":1,"operation":"status","profile":"test"}`
	frame := func(body string) []byte {
		return append(binary.BigEndian.AppendUint32(nil, uint32(len(body))), body...)
	}
	for _, b := range [][]byte{
		{}, {0, 0, 0, 0}, {255, 255, 255, 255}, frame(valid)[:9], append(frame(valid), 1), append(frame(valid), frame(valid)...), frame(valid + valid),
		frame(`{"version":1,"operation":"status","operation":"sign","profile":"test"}`),
		frame(`{"version":1,"operation":"status","profile":"test","address":"localhost"}`),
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
