package access

import (
	"maps"
	"slices"
	"time"

	"github.com/kaka-milan-22/AnB/v4/internal/localvault"
	"github.com/kaka-milan-22/AnB/v4/internal/redact"
	"github.com/kaka-milan-22/AnB/v4/internal/strength"
)

func (s *Service) perform(t *transaction) Response {
	fail := Response{Error: "operation refused"}
	out := Response{Identity: t.peer.Subject.CommonName, Role: t.identity.Role, Revision: t.revision, Status: "ok"}
	r := t.request
	if r.Op == "status" {
		out.Fingerprint = t.identity.Fingerprint
		out.Rate = t.identity.Rate
		out.Policy = t.identity.Policy
		if t.identity.Role == "agent" {
			sc := s.policy.Policies[t.identity.Policy]
			out.Scope = &sc
		}
		if !s.keys.Unlocked() {
			out.Status = "locked"
		}
		return out
	}
	if !s.vault.VaultExists() {
		return fail
	}
	v, e := s.vault.Load()
	if e != nil || v.Version != localvault.Version {
		return fail
	}
	switch r.Op {
	case "list", "has", "metadata", "audit":
		for _, k := range slices.Sorted(maps.Keys(v.Secrets)) {
			if r.Key != "" && r.Key != k {
				continue
			}
			if t.identity.Role == "agent" && !s.policy.Policies[t.identity.Policy].contains(k) {
				continue
			}
			a := v.Secrets[k]
			m := Metadata{Key: k}
			if r.Op == "metadata" || r.Op == "audit" {
				m.Created = a.CreatedAt
				m.Updated = a.UpdatedAt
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
		if r.Key != "" && len(out.Entries) == 0 {
			return fail
		}
		return out
	case "create", "overwrite", "import", "delete":
		if !s.keys.Unlocked() {
			return fail
		}
		if r.Op == "delete" {
			if !v.Remove(r.Key) {
				return fail
			}
		} else {
			vals := r.Values
			if r.Op != "import" {
				vals = map[string]string{r.Key: r.Value}
			}
			for k, value := range vals {
				a, exists := v.Get(k)
				if exists != (r.Op == "overwrite") {
					return fail
				}
				packed, e := s.keys.Encrypt(k, []byte(value))
				if e != nil {
					return fail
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
		if s.vault.Save(v) != nil {
			return fail
		}
		return out
	}
	if t.identity.Role != "human" || t.approval != "approved" {
		return fail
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
