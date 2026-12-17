package main

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/creack/pty"
	"github.com/kaka-milan-22/AnB/v5/internal/crypto"
)

// Exercise the real administrator gate in a child with synthetic state and
// a controlling PTY. A correct password alone must never authorize the action.
func TestOperatorPrompt(t *testing.T) {
	if len(os.Args) > 1 && os.Args[len(os.Args)-1] == "operator-fixture" {
		err := operator(".", "Proceed?")
		switch {
		case err == nil:
			os.Exit(0)
		case errors.Is(err, crypto.ErrBadPassword):
			os.Exit(11)
		case err.Error() == "administrative action cancelled":
			os.Exit(12)
		default:
			os.Exit(13)
		}
	}
	dir := t.TempDir()
	const pw = "test-only-operator"
	env, e := crypto.Wrap(make([]byte, 32), pw)
	if e != nil {
		t.Fatal(e)
	}
	env.ID = 1
	data, e := crypto.MarshalEnvelopeFile(&crypto.EnvelopeFile{Current: 1, Keys: []crypto.Envelope{*env}})
	if e != nil {
		t.Fatal(e)
	}
	if e = writeFile(dir, "envelope.json", data, 0600); e != nil {
		t.Fatal(e)
	}
	for _, tc := range []struct {
		input, answer string
		code          int
	}{{pw, "n", 12}, {pw, "y", 0}, {"wrong", "", 11}} {
		ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestOperatorPrompt$", "operator-fixture")
		cmd.Dir = dir
		cmd.Env = []string{"ANB_BOB_PASSWORD=" + pw}
		terminal, e := pty.Start(cmd)
		if e != nil {
			cancel()
			t.Fatal(e)
		}
		expect := func(s string) {
			t.Helper()
			b := make([]byte, len(s))
			if _, e := io.ReadFull(terminal, b); e != nil || string(b) != s {
				cancel()
				terminal.Close()
				cmd.Wait()
				t.Fatal("unexpected prompt or echo")
			}
		}
		expect("Bob master password: ")
		terminal.WriteString(tc.input + "\r")
		expect("\r\n")
		if tc.answer != "" {
			expect("Proceed? [y/N] ")
			terminal.WriteString(tc.answer + "\r")
		}
		cmd.Wait()
		terminal.Close()
		cancel()
		if cmd.ProcessState.ExitCode() != tc.code {
			t.Fatal("wrong authorization decision", cmd.ProcessState.ExitCode())
		}
	}
}
