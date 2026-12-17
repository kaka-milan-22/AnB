package access

import (
	"maps"
	"slices"
	"time"

	"github.com/kaka-milan-22/AnB/v5/internal/localvault"
	"github.com/kaka-milan-22/AnB/v5/internal/redact"
	"github.com/kaka-milan-22/AnB/v5/internal/strength"
)

func (s *Service) perform(t *transaction) Response {
	fail := Response{Error: "operation refused"}
	unavailable := Response{Error: codeVault}
	out := Response{Identity: t.peer.Subject.CommonName, Role: t.identity.Role, Revision: t.revision, Status: "ok"}
	r := t.request
	if r.Op == "status" {
		out.Fingerprint = t.identity.Fingerprint
		out.Rate = t.identity.Rate
		if !s.keys.Unlocked() {
			out.Status = "locked"
		}
		return out
	}
	v, e := s.vault.LoadExisting()
	if e != nil || v.Version != localvault.Version || v.Secrets == nil {
		return unavailable
	}
	switch r.Op {
	case "list", "has", "metadata", "audit":
		for _, k := range slices.Sorted(maps.Keys(v.Secrets)) {
			if r.Key != "" && r.Key != k {
				continue
			}
			a := v.Secrets[k]
			m := Metadata{Key: k}
			if r.Op == "metadata" || r.Op == "audit" {
				m.Created = timestamp(a.CreatedAt)
				m.Updated = timestamp(a.UpdatedAt)
				m.Epoch = a.KeyEpoch
				m.Length = a.LenBytes
				m.Bits = a.EntropyBits
			}
			if r.Op == "audit" {
				if m.Epoch == 0 || m.Length == 0 || m.Bits == 0 {
					m.Findings = append(m.Findings, "missing-metadata")
				}
				if m.Bits > 0 && strength.Tier(m.Bits) == "weak" {
					m.Findings = append(m.Findings, "weak")
				}
				if epoch, ok := s.keys.CurrentVersion(); ok && m.Epoch > 0 && m.Epoch < epoch {
					m.Findings = append(m.Findings, "stale-key")
				}
			}
			out.Entries = append(out.Entries, m)
		}
		if (r.Op == "has" || r.Op == "metadata") && len(out.Entries) == 0 {
			return Response{Error: codeMissing}
		}
		return out
	case "create", "overwrite", "import", "delete":
		if !s.keys.Unlocked() {
			return Response{Error: codeLocked}
		}
		if r.Op == "create" {
			if _, exists := v.Get(r.Key); exists {
				return Response{Error: codeExists}
			}
		}
		if r.Op == "create" && len(v.Secrets) >= 4096 {
			return fail
		}
		if r.Op == "delete" {
			if !v.Remove(r.Key) {
				return Response{Error: codeMissing}
			}
		} else {
			vals := r.Values
			if r.Op != "import" {
				vals = map[string]string{r.Key: r.Value}
			}
			for k, value := range vals {
				a, exists := v.Get(k)
				if exists != (r.Op == "overwrite") {
					if r.Op == "overwrite" {
						return Response{Error: codeMissing}
					}
					return fail
				}
				packed, e := s.keys.Encrypt(k, []byte(value))
				if e != nil {
					return unavailable
				}
				now := time.Now().UTC().Format(time.RFC3339Nano)
				if exists {
					a.UpdatedAt = now
				} else {
					a.CreatedAt = now
				}
				a.Value = packed
				a.LenBytes = len(value)
				a.EntropyBits = strength.EstimateBits(value)
				a.KeyEpoch, _ = s.keys.CurrentVersion()
				v.Set(k, a)
			}
		}
		if r.Op == "create" {
			// Account for the actual serialized ciphertext expansion.
			size := 0
			for _, entry := range v.Secrets {
				size += len(entry.Value)
			}
			if size > 32<<20 {
				return fail
			}
		}
		if s.vault.Save(v) != nil {
			return Response{Error: "OUTCOME_UNKNOWN"}
		}
		return out
	}
	if rule, ok := Classify(r.Op); !ok || !rule.ExposesPlaintext || t.approval != "approved" {
		return fail
	}
	// Send terminal data as bytes, including non-UTF-8 entries from older
	// Vaults. Session owns this buffer until it has written the sole response.
	if r.Op == "reveal" && r.Target == TerminalTarget {
		a, ok := v.Get(r.Key)
		if !ok {
			return Response{Error: codeMissing}
		}
		pt, _, _, err := s.keys.Decrypt(r.Key, a.Value)
		if err != nil {
			clear(pt)
			return unavailable
		}
		out.RevealBytes = pt
		return out
	}
	values := map[string]string{}
	for _, k := range t.challenge.Keys {
		a, ok := v.Get(k)
		if !ok {
			return fail
		}
		pt, _, _, err := s.keys.Decrypt(k, a.Value)
		if err != nil {
			return fail
		}
		values[k] = string(pt)
		clear(pt)
	}
	switch r.Op {
	case "reveal", "shell", "run":
		out.Plaintext = values[r.Key]
	case "template", "write":
		rr := redact.Restore(r.Value, func(k string) (string, bool) { v, ok := values[k]; return v, ok })
		if len(rr.Missing) > 0 {
			return fail
		}
		out.Plaintext = rr.Content
	case "redact", "read", "scan":
		byValue := map[string]string{}
		for k, value := range values {
			byValue[value] = k
		}
		out.Plaintext = redact.Redact(r.Value, byValue)
	default:
		return fail
	}
	return out
}

// Do not echo arbitrary legacy strings into global metadata.
func timestamp(s string) string {
	t, e := time.Parse(time.RFC3339Nano, s)
	if e != nil {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}
