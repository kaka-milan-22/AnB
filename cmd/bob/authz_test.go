package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckAuthzAndServeRejectBadPolicy(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ANB_BOB_ALLOW_ALL", "1")
	args := []string{"--dir", dir}
	if err := cmdCheckAuthz(args); err == nil {
		t.Fatal("missing policy accepted")
	}
	path := filepath.Join(dir, "authz.json")
	if err := os.WriteFile(path, []byte(`{"rules":{"ci":[null]}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := cmdCheckAuthz(args); err == nil {
		t.Fatal("invalid policy accepted")
	}
	if err := cmdServe(append(args, "-D", "--insecure-allow-all")); err == nil || !strings.Contains(err.Error(), "invalid key prefix") {
		t.Fatalf("policy should fail before unlocking or daemonizing: %v", err)
	}
	if err := os.WriteFile(path, []byte(authzExampleJSON), 0600); err != nil {
		t.Fatal(err)
	}
	if err := cmdCheckAuthz(args); err != nil {
		t.Fatal(err)
	}
}
