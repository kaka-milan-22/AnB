package localvault

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func snapshot(t *testing.T, s *Store) *Vault {
	t.Helper()
	v, err := s.Load()
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// Simulate independent Alice processes staging changes on the same disk
// snapshot. The loser must get a visible conflict, even across keys.
func TestRevisionConflicts(t *testing.T) {
	for _, pair := range [][2]string{{"set", "set"}, {"set", "other"}, {"set", "rollback"}, {"set", "prune"}, {"rm", "rollback"}, {"rekey", "set"}} {
		t.Run(strings.Join(pair[:], "-"), func(t *testing.T) {
			s := Open(t.TempDir())
			v := snapshot(t, s)
			e := SecretEntry{Revision: 2, Value: "v1:r2@now|active", CreatedAt: "now", KeyEpoch: 1, History: []Archive{{1, "old", 1, "v1:r1@old|archive"}}}
			v.Set("x", e)
			if err := s.Save(v); err != nil {
				t.Fatal(err)
			}
			replies := make(chan error, 2)
			start := make(chan struct{})
			var wg sync.WaitGroup
			for _, op := range pair {
				next := snapshot(t, s)
				entry := next.Secrets["x"]
				switch op {
				case "set", "rollback":
					entry.ArchiveCurrent(entry.Value, 10)
					entry.Revision++
					entry.Value = "v1:r3@now|" + op
					next.Set("x", entry)
				case "other":
					next.Set("y", SecretEntry{Value: "v1:new"})
				case "prune":
					entry.Prune(0)
					next.Set("x", entry)
				case "rm":
					next.Remove("x")
				case "rekey":
					entry.KeyEpoch = 2
					entry.Value = "v2:r2@now|active"
					entry.History[0].KeyEpoch = 2
					entry.History[0].Value = "v2:r1@old|archive"
					next.Set("x", entry)
				}
				wg.Go(func() { <-start; replies <- s.Save(next) })
			}
			close(start)
			wg.Wait()
			close(replies)
			successes := 0
			for err := range replies {
				if err == nil {
					successes++
				} else if !strings.Contains(err.Error(), "concurrently") {
					t.Fatal(err)
				}
			}
			if successes != 1 {
				t.Fatal("expected exactly one commit")
			}
			_ = snapshot(t, s)
		})
	}
}

func TestCannotWriteAndMalformedRevisions(t *testing.T) {
	s := Open(t.TempDir())
	v := snapshot(t, s)
	v.Set("x", SecretEntry{Value: "v1:current"})
	if err := s.Save(v); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(s.VaultPath())
	if err != nil {
		t.Fatal(err)
	}
	e := v.Secrets["x"]
	e.Revision = 0
	v.Secrets["x"] = e
	if s.Save(v) == nil {
		t.Fatal("accepted zero revision")
	}
	v.Remove("x")
	lock := filepath.Join(s.Dir, "vault.lock")
	if err := os.Remove(lock); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(lock, 0700); err != nil {
		t.Fatal(err)
	}
	if err := s.Save(v); err == nil || errors.Is(err, os.ErrNotExist) {
		t.Fatal("write should fail")
	}
	if after, err := os.ReadFile(s.VaultPath()); err != nil || !bytes.Equal(before, after) {
		t.Fatal("failed write replaced snapshot")
	}
}
