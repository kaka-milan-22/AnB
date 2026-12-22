package main

import (
	"reflect"
	"testing"

	"github.com/kaka-milan-22/AnB/v3/internal/localvault"
)

// applyRewraps must refresh KeyEpoch from the new packed prefix while leaving
// the value-derived metadata (UpdatedAt, LenBytes, EntropyBits, CreatedAt)
// untouched — a rewrap moves the master-key version forward but the plaintext is
// unchanged.
func TestApplyRewrapsBumpsKeyEpochOnly(t *testing.T) {
	dir := t.TempDir()
	s := localvault.Open(dir)
	v, err := s.Load()
	if err != nil {
		t.Fatal(err)
	}
	v.Set("k", localvault.SecretEntry{
		Value:       "v1:iv:tag:ct",
		CreatedAt:   "created",
		UpdatedAt:   "updated",
		KeyEpoch:    1,
		LenBytes:    13,
		EntropyBits: 80,
	})
	if err := s.Save(v); err != nil {
		t.Fatal(err)
	}

	n, err := applyRewraps(s, []string{"k"}, []string{"v1:iv:tag:ct"}, []string{"v3:IV:TAG:CT"})
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("applyRewraps updated %d entries, want 1", n)
	}

	v2, err := s.Load()
	if err != nil {
		t.Fatal(err)
	}
	e, _ := v2.Get("k")
	if e.Value != "v3:IV:TAG:CT" {
		t.Errorf("Value = %q, want rewrapped ciphertext", e.Value)
	}
	if e.KeyEpoch != 3 {
		t.Errorf("KeyEpoch = %d, want 3 (parsed from new packed prefix)", e.KeyEpoch)
	}
	if e.CreatedAt != "created" || e.UpdatedAt != "updated" {
		t.Errorf("timestamps changed on rewrap: CreatedAt=%q UpdatedAt=%q", e.CreatedAt, e.UpdatedAt)
	}
	if e.LenBytes != 13 || e.EntropyBits != 80 {
		t.Errorf("strength metadata changed on rewrap: LenBytes=%d EntropyBits=%d", e.LenBytes, e.EntropyBits)
	}
}

func TestDelayedRewrapPreservesNewCredential(t *testing.T) {
	s := localvault.Open(t.TempDir())
	v, err := s.Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"rotated", "deleted", "unchanged"} {
		v.Set(name, localvault.SecretEntry{Value: "v1:old"})
	}
	if err := s.Save(v); err != nil {
		t.Fatal(err)
	}
	stale, err := s.Load()
	if err != nil {
		t.Fatal(err)
	}

	fresh := localvault.SecretEntry{Revision: 1, Value: "v2:new", UpdatedAt: "later"}
	v.Set("rotated", fresh)
	v.Remove("deleted")
	if err := s.Save(v); err != nil {
		t.Fatal(err)
	}

	// A backfill or rewrap that loaded before the rotation cannot commit its snapshot.
	stale.Set("rotated", localvault.SecretEntry{Value: "v2:rewrapped"})
	if err := s.Save(stale); err == nil {
		t.Fatal("stale snapshot committed")
	}

	// A delayed batch response can still migrate entries that match its inputs.
	n, err := applyRewraps(s, []string{"rotated", "deleted", "unchanged"},
		[]string{"v1:old", "v1:old", "v1:old"}, []string{"v2:a", "v2:b", "v2:c"})
	if err != nil || n != 1 {
		t.Fatalf("updated %d, error %v", n, err)
	}
	got, err := s.Load()
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.Secrets["rotated"], fresh) || got.Has("deleted") || got.Secrets["unchanged"].Value != "v2:c" {
		t.Fatal("delayed batch did not preserve newer state")
	}
}
