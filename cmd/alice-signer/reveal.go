//go:build !anb_v3_test

package main

import (
	"context"
	"errors"
	"os"
	"unicode"
	"unicode/utf8"

	"github.com/kaka-milan-22/AnB/v5/internal/access"
	"github.com/kaka-milan-22/AnB/v5/internal/hardware"
	"github.com/kaka-milan-22/AnB/v5/internal/signeripc"
	"github.com/kaka-milan-22/AnB/v5/internal/term"
	"golang.org/x/sys/unix"
)

var errTerminal = signeripc.Terminal

func exportTTY() bool { return term.StdinIsTTY() && term.StdoutIsTTY() && term.IsTTY(os.Stderr) }

type checkedApproval struct {
	device *hardware.Device
	check  func() error
}

func (p checkedApproval) Approve(c access.Challenge) ([]byte, error) {
	if err := p.check(); err != nil {
		return nil, err
	}
	return p.device.ApproveChecked(c, p.check)
}

// A foreground PTY is still capturable by its owner. Pin stdout across review
// and write only to its duplicate, never to a freshly resolved fd or /dev/tty.
func withTerminalContext(ctx context.Context, call func(func() error) (access.Response, error)) error {
	return boundTerminal(func(check func() error, dst *os.File) error {
		guard := func() error {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return check()
		}
		out, err := call(guard)
		defer clear(out.RevealBytes)
		if err != nil {
			return err
		}
		if out.Status != "ok" || out.RevealBytes == nil || out.Plaintext != "" {
			return errors.New("invalid terminal response")
		}
		line := terminalLine(out.RevealBytes)
		defer clear(line)
		if err = guard(); err != nil {
			return err
		}
		if n, e := dst.Write(line); e != nil || n != len(line) {
			return errDelivery
		}
		return nil
	})
}

func boundTerminal(run func(func() error, *os.File) error) error {
	if !exportTTY() {
		return errTerminal
	}
	fd, err := unix.FcntlInt(os.Stdout.Fd(), unix.F_DUPFD_CLOEXEC, 3)
	if err != nil {
		return errTerminal
	}
	dst := os.NewFile(uintptr(fd), "reveal")
	defer dst.Close()
	original, err := dst.Stat()
	if err != nil {
		return errTerminal
	}
	check := func() error {
		if !exportTTY() {
			return errTerminal
		}
		for _, f := range []*os.File{os.Stdin, os.Stdout, os.Stderr, dst} {
			st, e := f.Stat()
			if e != nil || !os.SameFile(original, st) {
				return errTerminal
			}
			flags, e := unix.FcntlInt(f.Fd(), unix.F_GETFL, 0)
			mode := flags & unix.O_ACCMODE
			if e != nil || (f == os.Stdin && mode == unix.O_WRONLY) || (f != os.Stdin && mode == unix.O_RDONLY) {
				return errTerminal
			}
			pg, e := unix.IoctlGetInt(int(f.Fd()), unix.TIOCGPGRP)
			if e != nil || pg <= 0 || pg != unix.Getpgrp() {
				return errTerminal
			}
		}
		return nil
	}
	if err = check(); err != nil {
		return err
	}
	return run(check, dst)
}

// Encode unsafe bytes as \xHH. Escape a literal backslash only if it would
// start such an escape. The sole raw newline is the display terminator.
func terminalLine(b []byte) []byte {
	const hex = "0123456789abcdef"
	isHex := func(c byte) bool { return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' }
	out := make([]byte, 0, 4*len(b)+1)
	for len(b) > 0 {
		r, n := utf8.DecodeRune(b)
		ambiguous := r == '\\' && len(b) >= 4 && b[1] == 'x' && isHex(b[2]) && isHex(b[3])
		if !ambiguous && !(r == utf8.RuneError && n == 1) && unicode.IsPrint(r) {
			out = append(out, b[:n]...)
		} else {
			for _, c := range b[:n] {
				out = append(out, '\\', 'x', hex[c>>4], hex[c&15])
			}
		}
		b = b[n:]
	}
	return append(out, '\n')
}
