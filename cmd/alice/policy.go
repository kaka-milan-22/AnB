package main

import (
	"errors"
	"os"

	"github.com/kaka-milan-22/AnB/v3/internal/aclrules"
	"github.com/kaka-milan-22/AnB/v3/internal/client"
	"github.com/kaka-milan-22/AnB/v3/internal/localvault"
	"github.com/kaka-milan-22/AnB/v3/internal/proto"
	"github.com/kaka-milan-22/AnB/v3/internal/term"
)

// Alice runs exactly one command per process. Pin both the profile and
// connection so an operation cannot switch identities after its check.
var invocation struct {
	dir string
	cl  *client.Client
	cfg *localvault.Config
}

func loadClient(s *localvault.Store) (*client.Client, *localvault.Config, error) {
	if invocation.cl == nil || invocation.dir != s.Dir {
		return nil, nil, errors.New("missing Bob operation check")
	}
	return invocation.cl, invocation.cfg, nil
}

func check(dir, op string) error {
	return begin(localvault.Open(dir), op, "", 0, 0)
}

func begin(s *localvault.Store, op, key string, revision uint64, keep int) error {
	// Unenrolled setup and standalone utilities have no client certificate.
	switch op {
	case "enroll":
		if _, err := os.Lstat(s.ClientCertPath()); os.IsNotExist(err) {
			return nil
		}
	case "status", "init", "gen", "completion", "allowlist-check":
		_, a := os.Lstat(s.ConfigPath())
		_, b := os.Lstat(s.ClientCertPath())
		if os.IsNotExist(a) && os.IsNotExist(b) && !s.VaultExists() {
			return nil
		}
	}
	return authorize(s, op, key, revision, keep, nil)
}

func authorize(s *localvault.Store, op, key string, revision uint64, keep int, cert []byte) error {
	cl, cfg, err := newClient(s, cert)
	if err != nil {
		return err
	}
	r := proto.Request{Op: proto.OpBegin, Operation: op, Key: key, TargetRevision: revision, Keep: keep}
	err = cl.Begin(r, func() (string, error) {
		if !term.StdinIsTTY() || !term.StdoutIsTTY() || !term.IsTTY(os.Stderr) {
			return "", errors.New("TOTP required: interactive TTYs on stdin, stdout and stderr required")
		}
		return term.ReadPassword("Enter 6-digit TOTP code: ")
	})
	if err != nil {
		return err
	}
	invocation.dir, invocation.cl, invocation.cfg = s.Dir, cl, cfg
	// Never rewrite rules on a failed check or in the wrong --dir.
	switch op {
	case "get", "get.reveal", "write", "template", "shell", "eth.new", "eth.show", "eth.reveal-mnemonic", "eth.address", "eth.import", "eth.list":
	default:
		_ = aclrules.MigrateLegacy(s.Dir)
	}
	return nil
}

func checkGet(s *localvault.Store, key string, reveal bool) error {
	if reveal {
		return begin(s, "get.reveal", key, 0, 0)
	}
	return check(s.Dir, "get")
}

func checkEth(dir string, reveal bool) error {
	if reveal {
		return check(dir, "eth.reveal-mnemonic")
	}
	return check(dir, "eth.show")
}
