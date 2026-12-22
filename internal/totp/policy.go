// Package totp owns Bob's per-certificate second factor. No seed or replay
// state is shared with clients. Only the local Bob admin can change policy.
package totp

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"github.com/kaka-milan-22/AnB/v3/internal/authz"
	"github.com/kaka-milan-22/AnB/v3/internal/crypto"
	"github.com/kaka-milan-22/AnB/v3/internal/proto"
	"github.com/kaka-milan-22/AnB/v3/internal/statefile"
)

// Operations maps command purposes to the only RPC each may issue.
// The purpose cannot attest to the actual behavior of a remote process.
var Operations = map[string]string{
	"get.reveal": proto.OpDecrypt, "status": proto.OpStatus,
	"exec": proto.OpDecryptMany, "shell": proto.OpDecryptMany, "template": proto.OpDecryptMany, "write": proto.OpDecryptMany,
	"read": proto.OpDecryptMany, "scan": proto.OpDecryptMany, "redact": proto.OpDecryptMany,
	"eth.address": proto.OpDecryptMany, "eth.show": proto.OpDecryptMany, "eth.reveal-mnemonic": proto.OpDecryptMany, "eth.list": proto.OpDecryptMany,
	"rekey": proto.OpDecryptMany, "backfill-meta": proto.OpDecryptMany,
	"set": proto.OpUpdate, "import": proto.OpUpdate, "eth.import": proto.OpUpdate, "eth.new": proto.OpUpdate,
	"rollback": proto.OpRollback,
	"history":  "", "history.prune": "", "get": "", "list": "", "has": "", "audit": "", "rekey-status": "", "desc": "", "rm": "",
	"enroll": "", "install-cert": "", "init": "", "gen": "", "allowlist-check": "", "completion": "", "__complete-keys": "",
}

type Rule struct {
	Required []string `json:"required"`
}
type Policy struct {
	Default    Rule            `json:"default"`
	Identities map[string]Rule `json:"identities"`
}

func Default() Policy {
	return Policy{Default: Rule{[]string{"get.reveal", "shell", "write", "template", "eth.new", "eth.reveal-mnemonic", "rollback", "history.prune"}}, Identities: map[string]Rule{}}
}

func (p Policy) Effective(id string) []string {
	if r, ok := p.Identities[id]; ok {
		return r.Required
	}
	return p.Default.Required
}

func (p Policy) Change(id, op string, add bool) error {
	if _, ok := Operations[op]; !ok {
		return errors.New("unknown operation")
	}
	ops := slices.Clone(p.Effective(id))
	i := slices.Index(ops, op)
	if add == (i >= 0) {
		return errors.New("operation already in requested state")
	}
	if add {
		ops = append(ops, op)
	} else {
		ops = slices.Delete(ops, i, i+1)
	}
	if id == "" {
		p.Default = Rule{ops}
	} else {
		p.Identities[id] = Rule{ops}
	}
	return nil
}

func validate(r Rule) error {
	if r.Required == nil {
		return errors.New("required must be an array")
	}
	for i, op := range r.Required {
		if _, ok := Operations[op]; !ok || slices.Contains(r.Required[:i], op) {
			return errors.New("unknown or duplicate operation")
		}
	}
	return nil
}

func (p Policy) Validate(az *authz.Policy) error {
	if err := validate(p.Default); err != nil {
		return err
	}
	if p.Identities == nil {
		return errors.New("identities must be an object")
	}
	for id, r := range p.Identities {
		if _, ok := az.Rules[id]; !ok || !authz.ValidIdentity(id) {
			return errors.New("identity missing from authz.json")
		}
		if err := validate(r); err != nil {
			return err
		}
	}
	return nil
}

func digest(b []byte) string             { return fmt.Sprintf("%x", sha256.Sum256(b)) }
func policyFile(dir, hash string) string { return filepath.Join(dir, "totp-policy-"+hash+".json") }

// Stage an immutable, content-addressed policy first. The only commit
// point is the atomic envelope replacement, including the policy pointer.
func (p Policy) Stage(dir string, az *authz.Policy) (string, error) {
	if err := p.Validate(az); err != nil {
		return "", err
	}
	b, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return "", err
	}
	hash := digest(b)
	return hash, statefile.Write(policyFile(dir, hash), b, 0600)
}

func LoadPolicy(dir string, f *crypto.EnvelopeFile, az *authz.Policy) (Policy, error) {
	if f.TOTP == nil {
		return Default(), nil
	}
	for id := range f.TOTP.Records {
		if _, ok := az.Rules[id]; !ok || !authz.ValidIdentity(id) {
			return Policy{}, errors.New("enrolled TOTP identity missing from authz.json")
		}
	}
	hash := f.TOTP.Policy
	if len(hash) != 64 || !asciiHex(hash) {
		return Policy{}, ErrState
	}
	b, err := os.ReadFile(policyFile(dir, hash))
	if err != nil || digest(b) != hash {
		return Policy{}, ErrState
	}
	return decodePolicy(b, az)
}
func asciiHex(s string) bool {
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func decodePolicy(b []byte, az *authz.Policy) (Policy, error) {
	var p Policy
	if json.Unmarshal(b, &p) != nil {
		return Policy{}, ErrState
	}
	// Only Bob's canonical encoding is accepted. This also rejects duplicate
	// members, case aliases, missing fields and unknown fields at any depth.
	canonical, err := json.MarshalIndent(p, "", "  ")
	if err != nil || !bytes.Equal(b, canonical) {
		return Policy{}, ErrState
	}
	return p, p.Validate(az)
}
