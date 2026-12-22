package localvault

import (
	"errors"
	"strconv"
	"strings"

	"github.com/kaka-milan-22/AnB/v3/internal/crypto"
)

type Archive struct {
	Revision  uint64 `json:"revision"`
	CreatedAt string `json:"createdAt"`
	KeyEpoch  int    `json:"keyEpoch"`
	Value     string `json:"value"`
}

func (e SecretEntry) Active() Archive {
	at := e.UpdatedAt
	if at == "" {
		at = e.CreatedAt
	}
	ver, _, _ := crypto.ParseVersion(e.Value)
	return Archive{e.Revision, at, ver, e.Value}
}

func (a Archive) valid(legacy bool) bool {
	if a.Revision == 0 || a.KeyEpoch <= 0 {
		return false
	}
	raw, ok := strings.CutPrefix(a.Value, "v"+strconv.Itoa(a.KeyEpoch)+":")
	if !ok {
		return legacy && a.KeyEpoch == 1 && a.Revision == 1 && !strings.HasPrefix(a.Value, "v") && a.Value != ""
	}
	if !strings.HasPrefix(raw, "r") {
		return legacy && a.Revision == 1 && raw != ""
	}
	return strings.HasPrefix(raw, crypto.RevisionHeader(a.Revision, a.CreatedAt))
}

func (e SecretEntry) validate() error {
	active := e.Active()
	if !active.valid(true) || (e.KeyEpoch != 0 && active.KeyEpoch != e.KeyEpoch) {
		return errors.New("invalid active revision or key epoch")
	}
	prev := e.Revision
	for _, a := range e.History {
		if a.Revision >= prev || !a.valid(false) {
			return errors.New("invalid history order, revision or metadata")
		}
		prev = a.Revision
	}
	return nil
}

// Zero disables future archival without removing existing snapshots.
// A positive, lowered limit is applied only on the next changed value.
func (e *SecretEntry) ArchiveCurrent(packed string, keep int) {
	if keep == 0 {
		return
	}
	a := e.Active()
	a.Value = packed
	a.KeyEpoch, _, _ = crypto.ParseVersion(packed)
	e.History = append([]Archive{a}, e.History...)
	e.Prune(keep)
}

func (e *SecretEntry) Prune(keep int) {
	if len(e.History) > keep {
		e.History = e.History[:keep:keep]
	}
}
