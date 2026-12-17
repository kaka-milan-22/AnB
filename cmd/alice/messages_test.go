//go:build !anb_v3_test

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/creack/pty"
	"github.com/kaka-milan-22/AnB/v5/internal/access"
	"github.com/kaka-milan-22/AnB/v5/internal/signeripc"
)

func TestCLIMessageStreams(t *testing.T) {
	if os.Getenv("ANB_MESSAGES_CHILD") == "1" {
		os.Args = append([]string{"alice"}, os.Args[3:]...)
		main()
		os.Exit(0)
	}
	for _, tc := range []struct{ args, err string }{
		{"get", "invalid argument"},
		{"get --reveal", "invalid argument"},
		{"has Bad.Key", "invalid key: Bad.Key"},
		{"has dev.\x1b[31m", "invalid key"},
		{"set --generate Bad.Key", "invalid key: Bad.Key"},
		{"get dev.example --reveal", "interactive terminal required"},
		{"get --reveal dev.example", "interactive terminal required"},
		{"--help", ""},
		{"version", ""},
	} {
		args := append([]string{"-test.run=^TestCLIMessageStreams$", "--"}, strings.Fields(tc.args)...)
		cmd := exec.Command(os.Args[0], args...)
		cmd.Env = []string{"ANB_MESSAGES_CHILD=1"}
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		err := cmd.Run()
		if tc.err == "" {
			if err != nil || stdout.Len() == 0 || stderr.Len() != 0 {
				t.Fatal("unexpected success streams")
			}
		} else if err == nil || cmd.ProcessState.ExitCode() != 1 || stdout.Len() != 0 || stderr.String() != "alice: "+tc.err+"\n" {
			t.Fatalf("wrong error streams for %q", tc.args)
		}
	}
}

func TestListTerminalAndPipe(t *testing.T) {
	m, s, err := pty.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	defer s.Close()
	r := &signeripc.Result{Status: "ok", Entries: []access.Metadata{{Key: "dev.one"}, {Key: "dev.two"}}}
	read := func(f *os.File) string {
		t.Helper()
		buf := make([]byte, 4096)
		n, e := f.Read(buf)
		if e != nil {
			t.Fatal(e)
		}
		return strings.ReplaceAll(string(buf[:n]), "\r", "")
	}
	if printPublic(s, r, true) != nil || read(m) != "dev.one\ndev.two\n" {
		t.Fatal("expected one key per line")
	}
	if printPublic(s, r, false) != nil || !json.Valid([]byte(read(m))) {
		t.Fatal("explicit JSON")
	}
	a, b, e := os.Pipe()
	if e != nil {
		t.Fatal(e)
	}
	defer a.Close()
	defer b.Close()
	if printPublic(b, r, true) != nil || read(a) != "dev.one\ndev.two\n" {
		t.Fatal("pipe must default to key names")
	}
	if printPublic(b, r, false) != nil || !json.Valid([]byte(read(a))) {
		t.Fatal("pipe must preserve JSON")
	}
	r.Entries[1].Key = "bad\x1b[2J"
	if printPublic(s, r, true) != signeripc.Invalid {
		t.Fatal("unsafe key")
	}
	r.Entries = nil
	if printPublic(s, r, true) != nil || read(m) != "No keys found.\n" {
		t.Fatal("empty list or partial output")
	}
}
