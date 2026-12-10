package statefile

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPrivateReplacement(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "state")
	oldTemp := target + ".tmp"
	if err := os.WriteFile(oldTemp, []byte("sentinel"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := Write(target, []byte("synthetic"), 0600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(target)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("wrong state permissions")
	}
	if b, err := os.ReadFile(oldTemp); err != nil || string(b) != "sentinel" {
		t.Fatal("unrelated temp file changed")
	}
}
