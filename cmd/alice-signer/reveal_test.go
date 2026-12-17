//go:build !anb_v3_test

package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"

	"github.com/creack/pty"
	"github.com/kaka-milan-22/AnB/v5/internal/access"
	"github.com/kaka-milan-22/AnB/v5/internal/hardware"
	"golang.org/x/sys/unix"
)

func TestTerminalEncoding(t *testing.T) {
	for in, want := range map[string]string{
		"中🙂\\foo":                 "中🙂\\foo",
		"\\x0A":                   "\\x5cx0A",
		"\x1b]52;c;AA==\a\x1b[2J": "\\x1b]52;c;AA==\\x07\\x1b[2J",
		"\x00\t\r\n\x7f\x9b\xff":  "\\x00\\x09\\x0d\\x0a\\x7f\\x9b\\xff",
		"\u202e\u009b":            "\\xe2\\x80\\xae\\xc2\\x9b",
	} {
		if !bytes.Equal(terminalLine([]byte(in)), []byte(want+"\n")) {
			t.Fatal("unsafe or lossy terminal representation")
		}
	}
}

// Run in a session with a disposable controlling terminal, never the test runner's TTY.
func TestRevealPTY(t *testing.T) {
	if len(os.Args) >= 3 && os.Args[len(os.Args)-2] == "--" {
		mode := os.Args[len(os.Args)-1]
		denied := map[string]error{"cancel": hardware.ErrCancelled, "touch-cancel": hardware.ErrTouchCancelled, "unavailable": hardware.ErrTouchFailed, "timeout": access.ErrExpired, "signature": access.ErrPolicy}
		calls := 0
		raw := []byte("fixture-中\n\x1b")
		err := withTerminalContext(t.Context(), func(check func() error) (access.Response, error) {
			calls++
			if check() != nil {
				os.Exit(3)
			}
			if mode == "swap" {
				f, e := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
				if e != nil || unix.Dup2(int(f.Fd()), 1) != nil {
					os.Exit(4)
				}
			}
			return access.Response{Status: "ok", RevealBytes: raw}, denied[mode]
		})
		if mode == "ok" || mode == "swap" || denied[mode] != nil {
			want := denied[mode]
			if mode == "swap" {
				want = errTerminal
			}
			if calls != 1 || !errors.Is(err, want) || !bytes.Equal(raw, make([]byte, len(raw))) {
				os.Exit(5)
			}
		} else if calls != 0 || err != errTerminal {
			os.Exit(6)
		}
		os.Exit(0)
	}
	for _, mode := range []string{"ok", "stdin", "stdout", "stderr", "pipe", "substitution", "mixed", "swap", "cancel", "touch-cancel", "unavailable", "timeout", "signature"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			m, s, e := pty.Open()
			if e != nil {
				t.Fatal(e)
			}
			defer m.Close()
			defer s.Close()
			null, e := os.OpenFile(os.DevNull, os.O_RDWR, 0)
			if e != nil {
				t.Fatal(e)
			}
			defer null.Close()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestRevealPTY$", "--", mode)
			if mode == "substitution" {
				cmd = exec.CommandContext(ctx, "/bin/sh", "-c", "v=$(\"$1\" '-test.run=^TestRevealPTY$' -- substitution) && test -z \"$v\"", "sh", os.Args[0])
			}
			cmd.Stdin, cmd.Stdout, cmd.Stderr = s, s, s
			cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
			var pipe bytes.Buffer
			switch mode {
			case "stdin":
				cmd.Stdin = null
				cmd.SysProcAttr.Ctty = 2
			case "stdout":
				cmd.Stdout = null
			case "stderr":
				cmd.Stderr = null
			case "pipe":
				cmd.Stdout = &pipe
			case "mixed":
				other, slave, e := pty.Open()
				if e != nil {
					t.Fatal(e)
				}
				defer other.Close()
				defer slave.Close()
				cmd.Stderr = slave
			}
			if e = cmd.Start(); e != nil {
				t.Fatal(e)
			}
			s.Close()
			done := make(chan []byte, 1)
			go func() { b, _ := io.ReadAll(m); done <- b }()
			if e = cmd.Wait(); e != nil {
				t.Fatal(e)
			}
			var want []byte
			if mode == "ok" {
				want = []byte("fixture-中\\x0a\\x1b\n")
			}
			select {
			case b := <-done:
				if !bytes.Equal(bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n")), want) || pipe.Len() != 0 {
					t.Fatal("unexpected terminal or pipe output")
				}
			case <-ctx.Done():
				t.Fatal("PTY timeout")
			}
		})
	}
}
