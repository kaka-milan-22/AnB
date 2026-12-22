package server

import (
	"bytes"
	"strings"
	"time"

	"github.com/kaka-milan-22/AnB/v3/internal/crypto"
	"github.com/kaka-milan-22/AnB/v3/internal/proto"
	"github.com/kaka-milan-22/AnB/v3/internal/strength"
)

// update never returns either plaintext. A legacy first revision is bound
// to its metadata when archived. New ciphertexts move to history unchanged.
func (s *Server) update(id string, r proto.Request) proto.Response {
	bad := proto.Response{Code: proto.CodeBadRequest, Error: "invalid revision request"}
	if (r.Packed == "") != (r.Revision == 0) || r.Revision == ^uint64(0) {
		return bad
	}
	if resp, ok := s.guard(id, []string{r.Key}, r.Op, ""); !ok {
		return resp
	}
	var old []byte
	archived := r.Packed
	rollback := r.Op == proto.OpRollback
	if r.Packed != "" {
		if resp, ok := s.rateLimit(id, r.Op); !ok {
			return resp
		}
		_, raw, _ := crypto.ParseVersion(r.Packed)
		h, _, err := crypto.SplitRevision(raw)
		if err != nil || (h != "" && h != crypto.RevisionHeader(r.Revision, r.PreviousAt)) || (h == "" && (r.Revision != 1 || len(r.PreviousAt) > 48 || strings.Contains(r.PreviousAt, "|"))) {
			return bad
		}
		old, _, _, err = s.store.Decrypt(r.Key, r.Packed)
		if err != nil {
			return cryptoErr(err)
		}
		defer crypto.Wipe(old)
		if !rollback && bytes.Equal(old, []byte(r.Plaintext)) {
			return proto.Response{OK: true, Unchanged: true}
		}
		if h == "" {
			archived, err = s.store.EncryptRevision(r.Key, old, crypto.RevisionHeader(1, r.PreviousAt))
			if err != nil {
				return cryptoErr(err)
			}
		}
	}
	value := []byte(r.Plaintext)
	if rollback {
		if r.TargetRevision == 0 || r.TargetRevision >= r.Revision {
			return bad
		}
		_, raw, _ := crypto.ParseVersion(r.Target)
		if !strings.HasPrefix(raw, strings.TrimSuffix(crypto.RevisionHeader(r.TargetRevision, ""), "|")) {
			return bad
		}
		pt, _, _, err := s.store.Decrypt(r.Key, r.Target)
		if err != nil {
			return cryptoErr(err)
		}
		value = pt
	}
	defer crypto.Wipe(value)
	at := time.Now().UTC().Format(time.RFC3339)
	packed, err := s.store.EncryptRevision(r.Key, value, crypto.RevisionHeader(r.Revision+1, at))
	if err != nil {
		return cryptoErr(err)
	}
	if rollback {
		s.audit("ROLLBACK_AUTHORIZED", "identity", id, "key", r.Key, "from", r.TargetRevision, "to", r.Revision+1)
	}
	return proto.Response{OK: true, Packed: packed, Archived: archived, UpdatedAt: at, LenBytes: len(value), EntropyBits: strength.EstimateBits(string(value))}
}
