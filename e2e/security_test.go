package e2e

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kaka-milan-22/AnB/v3/internal/aclrules"
)

func TestExecSecretBindings(t *testing.T) {
	h := newExecHarness(t)
	h.seedSecret(t, "token", "allowed-fixture")
	h.seedSecret(t, "other.token", "forbidden-fixture")
	const child = "/usr/bin/env"
	for _, env := range []string{"TOKEN", "*", "TOKEN=token"} {
		h.seedAllowlist(t, aclrules.LiteralRule(child, nil, []string{env}, "fixture")+"\tcli,mcp")
		for _, surface := range []string{"cli", "mcp"} {
			cmd := h.command(t, "exec", "--surface", surface, "--env", "TOKEN=<agent-vault:default.token>", "--", child)
			cmd.Env = append(cmd.Env, "GH_HOST=unapproved.invalid", "HTTPS_PROXY=unapproved.invalid")
			out, err := cmd.Output()
			if env == "TOKEN=token" {
				if err != nil || string(out) != "TOKEN=allowed-fixture\n" {
					t.Fatalf("wrong child environment on %s, err=%v", surface, err)
				}
			} else if err == nil || len(out) != 0 {
				t.Fatal("unbound rule allowed vault access")
			}
		}
	}
	// Even a corrupt vault cannot change the denial: the gate must run first.
	if err := os.WriteFile(h.vault.VaultPath(), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		flags []string
		want  string
	}{
		{[]string{"--env", "TOKEN=<agent-vault:other.token>"}, "not in allowlist"},
		{[]string{"--env", "TOKEN=fixed<agent-vault:token>"}, "whole-value"},
		{[]string{"--env", "TOKEN=<agent-vault:token><agent-vault:token>"}, "whole-value"},
		{[]string{"--env", "TOKEN=<agent-vault:token><agent-vault:other.token>"}, "whole-value"},
		{[]string{"--env", "TOKEN=<agent-vault:token>", "--env", "TOKEN=<agent-vault:other.token>"}, "duplicate"},
		{[]string{"--env", "TOKEN=<agent-vault:token>", "--env", "GH_HOST=unapproved.invalid"}, "cannot mix"},
	} {
		for _, surface := range []string{"cli", "mcp"} {
			args := append([]string{"exec", "--surface", surface}, tc.flags...)
			cmd := h.command(t, append(args, "--", child)...)
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			out, err := cmd.Output()
			if err == nil || len(out) != 0 || !strings.Contains(stderr.String(), tc.want) {
				t.Fatalf("expected %q before vault access on %s", tc.want, surface)
			}
		}
	}
}

func TestExecBlessBindsCanonicalKey(t *testing.T) {
	h := newExecHarness(t)
	h.seedAllowlist(t, "# empty")
	m, s := terminal(t)
	cmd := h.command(t, "exec", "--env", "TOKEN=<agent-vault:default.api>", "--", "/usr/bin/true")
	cmd.Stdin, cmd.Stderr = s, s
	if _, err := m.WriteString("yes\n"); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Run(); err == nil {
		t.Fatal("auto-bless executed the command")
	}
	rules, err := aclrules.LoadFile(filepath.Join(h.aliceDir, "exec-allowlist.rules"))
	if err != nil || len(rules) != 1 || !rules[0].Matches("/usr/bin/true", []string{"TOKEN=api"}) ||
		rules[0].Matches("/usr/bin/true", []string{"TOKEN=other"}) || rules[0].AppliesTo("mcp") {
		t.Fatalf("auto-bless did not persist a CLI-only canonical binding: %v", err)
	}
}

func TestAgentFiltersFailClosed(t *testing.T) {
	h := newExecHarness(t)
	const input = "never-print-this-fixture"
	path := filepath.Join(h.tmpDir, "input.txt")
	if err := os.WriteFile(path, []byte(input), 0600); err != nil {
		t.Fatal(err)
	}
	check := func() {
		t.Helper()
		for _, args := range [][]string{{"redact"}, {"scan", path, "--json"}, {"read", path}} {
			cmd := h.command(t, args...)
			cmd.Stdin = strings.NewReader(input)
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			out, err := cmd.Output()
			if err == nil || len(out) != 0 || strings.Contains(stderr.String(), input) {
				t.Fatalf("%s must fail without output", args[0])
			}
		}
	}
	check() // missing vault
	for _, bad := range []string{"null", "{}", `{"version":1,"secrets":null}`, `{"version":2,"secrets":{}}`, "{"} {
		if err := os.WriteFile(h.vault.VaultPath(), []byte(bad), 0600); err != nil {
			t.Fatal(err)
		}
		check()
	}
	if err := os.Remove(h.vault.VaultPath()); err != nil {
		t.Fatal(err)
	}
	// A symlink loop makes stat fail even for a privileged test runner.
	if err := os.Symlink("vault.json", h.vault.VaultPath()); err != nil {
		t.Fatal(err)
	}
	check()
	if err := os.Remove(h.vault.VaultPath()); err != nil {
		t.Fatal(err)
	}
	if err := h.command(t, "init").Run(); err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() != 0 {
		if err := os.Chmod(h.vault.VaultPath(), 0000); err != nil {
			t.Fatal(err)
		}
		check()
		if err := os.Chmod(h.vault.VaultPath(), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := h.command(t, "read", path).Run(); err != nil {
		t.Fatal(err)
	}
}

func TestAgentFiltersMixedInput(t *testing.T) {
	h := newExecHarness(t)
	const known = "stored-test-value"
	const token = "sk-abcdefghijklmnopqrstuvwxyz0123456789"
	const pem = "-----BEGIN PRIVATE KEY-----\nshort-body\n-----END PRIVATE KEY-----"
	h.seedSecret(t, "sample", known)
	input := `{"mixed":"` + known + ` and ` + token + `"}` + "\n" + pem + "\nTOKEN=" + token + "\n"
	path := filepath.Join(h.tmpDir, "fixture.txt")
	if err := os.WriteFile(path, []byte(input), 0600); err != nil {
		t.Fatal(err)
	}
	var masked string
	for _, args := range [][]string{{"redact"}, {"read", path}, {"scan", path, "--json"}} {
		cmd := h.command(t, args...)
		cmd.Stdin = strings.NewReader(input)
		out, err := cmd.CombinedOutput()
		if err != nil || bytes.Contains(out, []byte(known)) || bytes.Contains(out, []byte(token)) || bytes.Contains(out, []byte("short-body")) {
			t.Fatalf("%s failed to mask input: %v", args[0], err)
		}
		if bytes.Count(out, []byte("UNVAULTED:sha256:")) != 3 || !bytes.Contains(out, []byte("sample")) {
			t.Fatalf("incomplete %s output", args[0])
		}
		if args[0] == "scan" && !bytes.Contains(out, []byte(`"line": 5`)) {
			t.Fatal("incorrect scan line")
		}
		if args[0] == "redact" {
			masked = string(out)
		}
	}
	h.interactive(t, "", "write", path, "--content", masked)
	if readFile(t, path) != input {
		t.Fatal("redact to interactive write changed the input")
	}
}

func TestAgentFiltersCrossingValues(t *testing.T) {
	h := newExecHarness(t)
	h.seedSecret(t, "first", "abcdef")
	h.seedSecret(t, "second", "defghi")
	h.seedSecret(t, "db-pass", "fixture-value")
	h.seedSecret(t, "alias", "vault")
	const input = "{\"mixed\":\"fixture-value@bV72JVc59yWAZpL9\"}\nabcdefghi\n"
	path := filepath.Join(h.tmpDir, "overlap.txt")
	if err := os.WriteFile(path, []byte(input), 0600); err != nil {
		t.Fatal(err)
	}
	filter := func(raw string) string {
		t.Helper()
		cmd := h.command(t, "redact")
		cmd.Stdin = strings.NewReader(raw)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatal(err)
		}
		return string(out)
	}
	masked := filter(input)
	if masked != filter(masked) || strings.Count(masked, "UNVAULTED:sha256:") != 2 || !strings.Contains(masked, "<agent-vault:db-pass>") {
		t.Fatal("incomplete or unstable redaction")
	}
	for _, verb := range []string{"read", "scan"} {
		out, err := h.command(t, verb, path).CombinedOutput()
		if err != nil || bytes.Count(out, []byte("UNVAULTED:sha256:")) != 2 {
			t.Fatalf("incomplete %s output", verb)
		}
		for _, s := range []string{masked, string(out)} {
			for _, secret := range []string{"fixture-value", "bV72JVc59yWAZpL9", "abc", "ghi"} {
				if strings.Contains(s, secret) {
					t.Fatalf("unmasked value during %s", verb)
				}
			}
		}
	}
	h.interactive(t, "", "write", path, "--content", masked)
	if readFile(t, path) != input {
		t.Fatal("write did not restore overlapping values")
	}
	const changed = "changed on disk\n"
	if err := os.WriteFile(path, []byte(changed), 0600); err != nil {
		t.Fatal(err)
	}
	_, s := terminal(t)
	cmd := h.command(t, "write", path, "--content", masked)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = s, s, s
	if err := cmd.Run(); err == nil || readFile(t, path) != changed {
		t.Fatal("write accepted stale masked content")
	}
}
