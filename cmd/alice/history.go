package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"text/tabwriter"
	"time"

	"github.com/kaka-milan-22/AnB/v3/internal/client"
	"github.com/kaka-milan-22/AnB/v3/internal/crypto"
	"github.com/kaka-milan-22/AnB/v3/internal/keyname"
	"github.com/kaka-milan-22/AnB/v3/internal/localvault"
	"github.com/kaka-milan-22/AnB/v3/internal/proto"
	"github.com/kaka-milan-22/AnB/v3/internal/term"
)

// All value-changing commands stage their writes on the original snapshot.
// The caller commits once, including for a multi-key import.
func stageValue(cl *client.Client, cfg *localvault.Config, v *localvault.Vault, key, value, desc string, target uint64, more bool) error {
	e, exists := v.Get(key)
	keep := 10
	if cfg.HistoryLimit != nil {
		keep = *cfg.HistoryLimit
	}
	if keep < 0 {
		return errors.New("historyLimit must be non-negative")
	}
	r := proto.Request{Op: proto.OpUpdate, More: more, Key: key, Plaintext: value, Packed: e.Value, Revision: e.Revision, PreviousAt: e.Active().CreatedAt}
	if target != 0 {
		r.Op = proto.OpRollback
		r.TargetRevision = target
		for _, a := range e.History {
			if a.Revision == target {
				r.Target = a.Value
				break
			}
		}
		if r.Target == "" {
			return errors.New("revision is not archived (missing or pruned)")
		}
	}
	resp, err := cl.Update(r)
	if err != nil {
		return err
	}
	e.Desc = desc
	if !resp.Unchanged {
		if exists {
			e.ArchiveCurrent(resp.Archived, keep)
		}
		if e.CreatedAt == "" {
			e.CreatedAt = resp.UpdatedAt
		}
		e.UpdatedAt = resp.UpdatedAt
		e.Revision++
		e.Value = resp.Packed
		e.KeyEpoch, _, _ = crypto.ParseVersion(e.Value)
		e.LenBytes = resp.LenBytes
		e.EntropyBits = resp.EntropyBits
	}
	v.Set(key, e)
	return nil
}

func cmdRollback(args []string) error { return revisions("rollback", args) }
func cmdHistory(args []string) error  { return revisions("history", args) }

func revisions(op string, args []string) error {
	fs := newFS(op)
	dir := dirFlag(fs)
	var asJSON, prune bool
	var keep int
	var revision uint64
	if op == "history" {
		fs.BoolVar(&asJSON, "json", false, "print metadata only")
		fs.BoolVar(&prune, "prune", false, "remove older archives after confirmation")
		fs.IntVar(&keep, "keep", -1, "number of archived revisions to retain")
	} else {
		fs.Uint64Var(&revision, "revision", 0, "archived revision to restore as a new revision")
	}
	pos := parse(fs, args)
	if len(pos) != 1 || !keyname.Valid(pos[0]) {
		return fmt.Errorf("usage: alice %s <key> [options]", op)
	}
	if op == "rollback" && revision == 0 {
		return errors.New("--revision must be positive")
	}
	if prune != isSet(fs, "keep") || prune && (keep < 0 || asJSON) {
		return errors.New("use --prune with --keep N (N >= 0), without --json")
	}
	key := keyname.Canonical(pos[0])
	s := localvault.Open(*dir)
	v, err := s.LoadRequired()
	if err != nil {
		return err
	}
	e, ok := v.Get(key)
	if !ok {
		return errors.New("secret not found")
	}
	if op == "rollback" && revision == e.Revision {
		return errors.New("revision is already active")
	}
	if prune {
		requireExportTTY("history --prune")
		yes, err := term.Confirm(fmt.Sprintf("Keep only %d archived revisions of %s?", keep, key), false)
		if err != nil {
			return err
		}
		if !yes {
			return errors.New("prune cancelled")
		}
		op = "history.prune"
	}
	if err := begin(s, op, key, revision, keep); err != nil {
		return err
	}
	if prune {
		e.Prune(keep)
		v.Set(key, e)
	} else if op == "rollback" {
		cl, cfg, err := loadClient(s)
		if err != nil {
			return err
		}
		if err := stageValue(cl, cfg, v, key, "", e.Desc, revision, false); err != nil {
			return err
		}
	} else {
		return showHistory(key, e, asJSON)
	}
	if err := s.Save(v); err != nil {
		return err
	}
	fmt.Printf("%s: %s, active revision %d, %d archived\n", op, key, v.Secrets[key].Revision, len(v.Secrets[key].History))
	return nil
}

func showHistory(key string, e localvault.SecretEntry, asJSON bool) error {
	type row struct {
		Revision   uint64 `json:"revision"`
		CreatedAt  string `json:"createdAt"`
		KeyVersion int    `json:"masterKeyVersion"`
		Status     string `json:"status"`
	}
	rows := make([]row, 0, len(e.History)+1)
	a := e.Active()
	rows = append(rows, row{a.Revision, a.CreatedAt, a.KeyEpoch, "ACTIVE"})
	for _, h := range e.History {
		rows = append(rows, row{h.Revision, h.CreatedAt, h.KeyEpoch, "ARCHIVED"})
	}
	if asJSON {
		return json.NewEncoder(os.Stdout).Encode(map[string]any{"key": key, "revisions": rows})
	}
	fmt.Printf("SECRET: %s\n\n", key)
	tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "REVISION\tCREATED AT (UTC)\tKEY VERSION\tSTATUS")
	for _, r := range rows {
		at := "unknown"
		if t, err := time.Parse(time.RFC3339, r.CreatedAt); err == nil {
			at = t.UTC().Format(time.DateTime)
		}
		fmt.Fprintf(tw, "%d\t%s\tv%d\t%s\n", r.Revision, at, r.KeyVersion, r.Status)
	}
	return tw.Flush()
}

// processVault is used only by redaction, scanning and explicit rekey.
// No writeback or output until every batch has authenticated successfully.
func processVault(s *localvault.Store, v *localvault.Vault, cl *client.Client, filter bool) (map[string]string, int, int, error) {
	vals := map[string]string{}
	var keys, packed []string
	var indexes []int
	size, count, changed := 0, 0, 0
	flush := func(more bool) error {
		if len(keys) == 0 {
			return nil
		}
		pts, wraps, err := cl.DecryptBatch(keys, packed, more)
		if err != nil {
			return err
		}
		for i, k := range keys {
			idx := indexes[i]
			e := v.Secrets[k]
			if filter {
				if idx < 0 {
					vals[pts[i]] = k
				} else if _, exists := vals[pts[i]]; !exists {
					vals[pts[i]] = fmt.Sprintf("HISTORY:%s:%d", k, e.History[idx].Revision)
				}
			}
			if len(wraps) == 0 || wraps[i] == "" {
				continue
			}
			ver, _, err := crypto.ParseVersion(wraps[i])
			if err != nil {
				return err
			}
			if idx < 0 {
				e.Value, e.KeyEpoch = wraps[i], ver
			} else {
				e.History[idx].Value, e.History[idx].KeyEpoch = wraps[i], ver
			}
			v.Set(k, e)
			changed++
		}
		keys, packed, indexes = keys[:0], packed[:0], indexes[:0]
		size = 0
		return nil
	}
	for k, e := range v.Secrets {
		for j := -1; j < len(e.History); j++ {
			p := e.Value
			if j >= 0 {
				p = e.History[j].Value
			}
			cost := len(k) + len(p) + 6
			if size+cost > 960<<10 {
				if err := flush(true); err != nil {
					return nil, 0, 0, err
				}
			}
			keys = append(keys, k)
			packed = append(packed, p)
			indexes = append(indexes, j)
			size += cost
			count++
		}
	}
	if err := flush(false); err != nil {
		return nil, 0, 0, err
	}
	if changed != 0 {
		if err := s.Save(v); err != nil {
			return nil, 0, 0, err
		}
	}
	return vals, changed, count, nil
}
