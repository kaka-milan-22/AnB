package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWriteCreatesPrivateFile(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "config")
	if err := cmdWrite([]string{"--dir", dir, "--quiet", "--content", "fixture", target}); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if mode := info.Mode().Perm(); mode&0o077 != 0 {
		t.Fatalf("new file mode %04o grants group or other access", mode)
	}
}
