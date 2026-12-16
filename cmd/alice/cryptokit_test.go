//go:build !anb_v3_test

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kaka-milan-22/AnB/v4/internal/access"
)

func TestHumanProviderBinding(t *testing.T) {
	pin := strings.Repeat("a", 64)
	for _, tc := range []struct {
		provider, hash string
		ok             bool
	}{
		{"", "", true}, {"secure-enclave", "", true}, {"cryptokit", pin, true}, {"cryptokit", "", false}, {"cryptokit", "short", false}, {"cryptokit", strings.Repeat("z", 64), false}, {"cryptokit", strings.ToUpper(pin), false}, {"", pin, false}, {"secure-enclave", pin, false}, {"software", "", false},
	} {
		p := profile{Label: "test", Provider: tc.provider, SealedHash: tc.hash}
		if p.validProvider(true) != tc.ok || p.validProvider(false) {
			t.Fatalf("unexpected provider decision for %q %q", tc.provider, tc.hash)
		}
	}
	if !(profile{}).validProvider(false) || (profile{Provider: "cryptokit", SealedHash: pin}).validProvider(false) {
		t.Fatal("agent profile validation")
	}
}
func TestSealedFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cryptokit.sealed")
	b := []byte("opaque fixture")
	pin := access.Digest(b)
	reject := func(file, hash string) {
		t.Helper()
		if _, err := readSealed(file, hash); err == nil {
			t.Fatal("accepted unsafe state")
		}
	}
	reject(path, pin)
	if err := os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readSealed(path, pin); err != nil {
		t.Fatal(err)
	}
	reject(path, access.Digest([]byte("changed")))
	link := filepath.Join(dir, "alias")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	reject(link, pin)
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	reject(path, pin)
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]byte{nil, make([]byte, 65537)} {
		if err := os.WriteFile(path, bad, 0600); err != nil {
			t.Fatal(err)
		}
		reject(path, access.Digest(bad))
	}
}
