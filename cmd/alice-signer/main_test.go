package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/kaka-milan-22/AnB/v5/internal/access"
	ipc "github.com/kaka-milan-22/AnB/v5/internal/signeripc"
)

func TestDirectInvocation(t *testing.T) {
	for _, op := range []string{"sign", "tls_sign", "approve", "export_sealed_state", "reveal"} {
		q := ipc.Request{Version: ipc.Version, Profile: "fixture", Operation: op, Key: "dev.example"}
		var res ipc.Response
		if op == "reveal" && exportTTY() {
			continue
		}
		if e := handle(context.Background(), q, &res); e == nil || res.Result != nil {
			t.Fatal("direct capability")
		}
	}
	if errorCode(errors.New("sensitive detail")) != "refused" || errorCode(access.ErrUnknown) != "unknown" {
		t.Fatal("error disclosure")
	}
}

func TestPinnedDirectory(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "original")
	if os.Mkdir(p, 0700) != nil {
		t.Fatal("mkdir")
	}
	r := access.Request{Op: "write", Target: filepath.Join(p, "out")}
	e := deliver(t.Context(), r, func() error { return nil }, nil, func(check func() error) (access.Response, error) {
		if check() != nil || os.Rename(p, p+"-moved") != nil || os.Mkdir(p, 0700) != nil {
			t.Fatal("setup")
		}
		return access.Response{Status: "ok", Plaintext: "fixture"}, nil
	})
	if e == nil {
		t.Fatal("accepted swapped directory")
	}
}

func TestStructuredFailureOnly(t *testing.T) {
	for _, op := range []string{"has", "metadata"} {
		q := ipc.Request{Version: ipc.Version, Operation: op, Key: "dev.test", Profile: "test"}
		r, e := q.Business()
		if e != nil {
			t.Fatal(e)
		}
		if code := errorCode(access.OperatorError(r, "KEY_NOT_FOUND")); code != "missing" || !errors.Is(q.Error(code), access.ErrKeyNotFound) {
			t.Fatal("lost classified failure")
		}
		if code := errorCode(access.OperatorError(r, "operation refused")); code != "refused" || q.Error(code) != access.ErrRefused {
			t.Fatal("invented presence")
		}
	}
	for _, msg := range []string{"executor unavailable", "executor refused", "capacity", "KEY_NOT_FOUND", "vault unavailable"} {
		if errorCode(errors.New(msg)) != "refused" {
			t.Fatal("untyped error escaped")
		}
	}
}
