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
