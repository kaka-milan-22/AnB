package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/kaka-milan-22/AnB/v4/internal/crypto"
	"github.com/kaka-milan-22/AnB/v4/internal/keystore"
	"github.com/kaka-milan-22/AnB/v4/internal/localvault"
)

func TestOfflineV4Migration(t *testing.T) {
	const password = "synthetic-only"
	t.Setenv("ANB_BOB_PASSWORD", password)
	dir, src := t.TempDir(), localvault.Open(t.TempDir())
	master, e := crypto.NewMasterKey()
	if e != nil {
		t.Fatal(e)
	}
	envelope, e := crypto.Wrap(master, password)
	if e != nil {
		t.Fatal(e)
	}
	envelope.ID = 1
	b, e := crypto.MarshalEnvelopeFile(&crypto.EnvelopeFile{Keys: []crypto.Envelope{*envelope}, Current: 1})
	if e != nil {
		t.Fatal(e)
	}
	if e = writeFile(dir, "envelope.json", b, 0600); e != nil {
		t.Fatal(e)
	}
	s := keystore.New(nil)
	s.Hold(master, 0)
	defer s.Zeroize()
	packed, e := s.Encrypt("dev.sample", []byte("fixture"))
	if e != nil {
		t.Fatal(e)
	}
	v, e := src.Load()
	if e != nil {
		t.Fatal(e)
	}
	v.Set("wrong", localvault.SecretEntry{Value: packed})
	if e = src.Save(v); e != nil {
		t.Fatal(e)
	}
	args := []string{"--dir", dir, src.Dir}
	if cmdAccess("migrate-v4", args) == nil || exists(dir, "vault.json") {
		t.Fatal("accepted key swap")
	}
	t.Setenv("ANB_BOB_PASSWORD", password)
	v.Remove("wrong")
	v.Set("dev.sample", localvault.SecretEntry{Value: packed})
	if e = src.Save(v); e != nil {
		t.Fatal(e)
	}
	if e = cmdAccess("migrate-v4", args); e != nil {
		t.Fatal(e)
	}
	if cmdAccess("migrate-v4", args) == nil {
		t.Fatal("overwrote service state")
	}
	a, e := os.ReadFile(src.VaultPath())
	if e != nil {
		t.Fatal(e)
	}
	c, e := os.ReadFile(filepath.Join(dir, "vault.json"))
	if e != nil || !bytes.Equal(a, c) {
		t.Fatal("snapshot changed")
	}
}
