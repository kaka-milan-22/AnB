//go:build !anb_v3_test

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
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
		{"has Bad..Key", "invalid key: Bad..Key"},
		{"has dev.\x1b[31m", "invalid key"},
		{"set --generate Bad/Key", "invalid key: Bad/Key"},
		{"get dev.example --reveal", "interactive terminal required"},
		{"get --reveal dev.example", "interactive terminal required"},
		{"list -a --namespace dev", "list: --all (-a) and --namespace (-ns) are mutually exclusive"},
		{"list -ns", "list: --namespace or -ns requires NAME"},
		{"list --help", ""},
		{"", ""},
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

func TestKeySpellingThroughSignerIPC(t *testing.T) {
	t.Setenv("ANB_SYNTHETIC", "fixture")
	for _, k := range []string{"OPENAI_API_KEY", "openai_api_key", "OPENAI-API-KEY", "Dev_Team.Api-Key_2"} {
		for _, cmd := range []string{"set", "has", "get", "rm"} {
			args := []string{k}
			if cmd == "set" {
				args = []string{"--from-env", "ANB_SYNTHETIC", k}
			}
			r, err := operation(cmd, args)
			if err != nil {
				t.Fatal(cmd, err)
			}
			got, err := signeripc.New("test", r).Business()
			if err != nil || got.Key != k {
				t.Fatal(cmd, k, err)
			}
		}
	}
	path := filepath.Join(t.TempDir(), "fixture.json")
	if err := os.WriteFile(path, []byte(`{"API_Key":"one","api_key":"two"}`), 0600); err != nil {
		t.Fatal(err)
	}
	r, err := operation("import", []string{path})
	if err != nil {
		t.Fatal(err)
	}
	got, err := signeripc.New("test", r).Business()
	if err != nil || len(got.Values) != 2 || got.Values["API_Key"] != "one" || got.Values["api_key"] != "two" {
		t.Fatal("import changed key spelling", err)
	}
}

func TestListTerminalAndPipe(t *testing.T) {
	m, s, err := pty.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	defer s.Close()
	r := &signeripc.Result{Status: "ok", Entries: []access.Metadata{{Key: "Dev.API_Key"}, {Key: "dev.api_key"}}}
	const want = "Dev.API_Key\ndev.api_key\n"
	textList := listOptions{all: true}
	jsonList := listOptions{all: true, json: true}
	defaultList := listOptions{}
	read := func(f *os.File) string {
		t.Helper()
		buf := make([]byte, 4096)
		n, e := f.Read(buf)
		if e != nil {
			t.Fatal(e)
		}
		return strings.ReplaceAll(string(buf[:n]), "\r", "")
	}
	if textList.print(s, r) != nil || read(m) != want {
		t.Fatal("expected one key per line")
	}
	if jsonList.print(s, r) != nil || !json.Valid([]byte(read(m))) {
		t.Fatal("explicit JSON")
	}
	a, b, e := os.Pipe()
	if e != nil {
		t.Fatal(e)
	}
	defer a.Close()
	defer b.Close()
	if textList.print(b, r) != nil || read(a) != want {
		t.Fatal("--all must print full key names to a pipe")
	}
	if jsonList.print(b, r) != nil || !json.Valid([]byte(read(a))) {
		t.Fatal("pipe must preserve JSON")
	}
	if defaultList.print(s, r) != nil || read(m) != "No keys found.\n" {
		t.Fatal("empty default namespace on terminal")
	}
	if defaultList.print(b, r) != nil || textList.print(b, r) != nil || read(a) != want {
		t.Fatal("empty default namespace must write nothing to a pipe")
	}
	r.Entries[1].Key = "dev.bad\x1b[2J"
	if textList.print(s, r) != signeripc.Invalid || (listOptions{namespace: "dev"}).print(s, r) != signeripc.Invalid {
		t.Fatal("unsafe key")
	}
	r.Entries = nil
	if textList.print(s, r) != nil || read(m) != "No keys found.\n" {
		t.Fatal("empty list or partial output")
	}
}
