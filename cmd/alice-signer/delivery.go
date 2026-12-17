package main

import (
	"context"
	"crypto/rand"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/kaka-milan-22/AnB/v5/internal/access"
	"golang.org/x/sys/unix"
)

// Isolated exports never travel over IPC. Pin the directory for atomic
// replacement and reject an executable change while the review is open.
func deliver(ctx context.Context, r access.Request, tty func() error, dst *os.File, call func(func() error) (access.Response, error)) error {
	var path string
	var dir *os.File
	switch r.Op {
	case "template", "write":
		path = filepath.Dir(r.Target)
		var e error
		dir, e = os.Open(path)
		if e != nil {
			return errDelivery
		}
		defer dir.Close()
	case "shell", "run":
		path = r.Args[1]
	case "scan", "read", "redact":
	default:
		return errDelivery
	}
	var original os.FileInfo
	if path != "" {
		var e error
		original, e = os.Stat(path)
		if e != nil || (dir == nil && !original.Mode().IsRegular()) || (dir != nil && !original.IsDir()) {
			return errDelivery
		}
	}
	check := func() error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if path != "" {
			current, e := os.Stat(path)
			if e != nil || !os.SameFile(original, current) || (dir == nil && original.ModTime() != current.ModTime()) {
				return errDelivery
			}
			if dir != nil {
				p, e := dir.Stat()
				if e != nil || !os.SameFile(p, current) {
					return errDelivery
				}
			}
		}
		return tty()
	}
	out, e := call(check)
	if e != nil {
		return e
	}
	if e = check(); e != nil {
		return e
	}
	if out.Status != "ok" {
		return errDelivery
	}
	switch r.Op {
	case "write", "template":
		b := []byte(out.Plaintext)
		defer clear(b)
		return replace(dir, filepath.Base(r.Target), b)
	case "shell", "run":
		cmd := exec.CommandContext(ctx, path, r.Args[2:]...)
		cmd.Env = []string{"PATH=/usr/bin:/bin", r.Args[0] + "=" + out.Plaintext}
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, dst, os.Stderr
		if cmd.Run() != nil {
			return errDelivery
		}
	default:
		if _, e = dst.WriteString(out.Plaintext); e != nil {
			return errDelivery
		}
	}
	return nil
}

func replace(dir *os.File, name string, b []byte) error {
	d := int(dir.Fd())
	tmp := ".anb-" + rand.Text()
	fd, e := unix.Openat(d, tmp, unix.O_CREAT|unix.O_EXCL|unix.O_WRONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0600)
	if e != nil {
		return errDelivery
	}
	defer unix.Unlinkat(d, tmp, 0)
	f := os.NewFile(uintptr(fd), "export")
	_, e = f.Write(b)
	if f.Close() != nil || e != nil || unix.Renameat(d, tmp, d, name) != nil {
		return errDelivery
	}
	return nil
}
