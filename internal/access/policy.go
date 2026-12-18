// Package access implements the v4 capability protocol. It never accepts ciphertext.
package access

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/kaka-milan-22/AnB/v5/internal/ca"
	"github.com/kaka-milan-22/AnB/v5/internal/keyname"
	"github.com/kaka-milan-22/AnB/v5/internal/statefile"
)

// Wire and policy generation = major * 100 + generation, independent of SemVer.
const Version = 401
const Role = "operator"

type Policy struct {
	Version    int                 `json:"version"`
	Revision   uint64              `json:"revision"`
	Default    string              `json:"default"`
	TTL        int                 `json:"ttl_seconds,omitempty"`
	Identities map[string]Identity `json:"identities"`
	Executors  map[string]Executor `json:"executors"`
	Revoked    []string            `json:"revoked"`
	LogKeys    bool                `json:"log_keys,omitempty"`
}
type Identity struct {
	Isolated    bool   `json:"isolated_console,omitempty"`
	Role        string `json:"role"`
	SPKI        string `json:"spki_sha256"`
	Fingerprint string `json:"sha256"`
	Approval    string `json:"approval_key,omitempty"`
	Rate        int    `json:"rate_limit"`
}
type Executor struct {
	Kind string `json:"kind"`
	Key  string `json:"key"`
	Repo string `json:"repo"`
}

var (
	invalid = errors.New("invalid v4 policy")
	denied  = errors.New("denied")
	fpRE    = regexp.MustCompile("^[0-9a-f]{64}$")
	repoRE  = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$")
	// Profile paths, identities and executor IDs keep their original grammar.
	nameRE = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$`)
)

func Digest(data []byte) string { h := sha256.Sum256(data); return hex.EncodeToString(h[:]) }
func Name(s string) bool        { return len(s) <= 64 && nameRE.MatchString(s) }
func validKey(k string) bool    { return keyname.ValidStored(k) }
func Public(s string) (*ecdsa.PublicKey, error) {
	b, e := hex.DecodeString(s)
	if e != nil {
		return nil, invalid
	}
	return ecdsa.ParseUncompressedPublicKey(elliptic.P256(), b)
}

// Decode rejects duplicates, case aliases, unknown members, nulls and trailing values.
func Decode(data []byte, v any) error {
	d := jsontext.NewDecoder(bytes.NewReader(data))
	for {
		tok, e := d.ReadToken()
		if e == io.EOF {
			break
		}
		if e != nil || tok.Kind() == 'n' {
			return denied
		}
	}
	return json.Unmarshal(data, v, json.RejectUnknownMembers(true))
}

func Parse(data []byte) (*Policy, error) {
	var p Policy
	if Decode(data, &p) != nil || p.Version != Version || p.Default != "deny" || p.Revision == 0 || p.Revision > 1<<53-1 || p.Identities == nil || len(p.Identities) > 1 || p.Executors == nil || len(p.Executors) > 128 || p.TTL < 0 || p.TTL > 120 {
		return nil, invalid
	}
	if p.TTL == 0 {
		p.TTL = 30
	}
	used := map[string]bool{}
	for _, f := range p.Revoked {
		if !fpRE.MatchString(f) {
			return nil, invalid
		}
		used[f] = true
	}
	for n, x := range p.Executors {
		if !Name(n) || x.Kind != "github-read" || !validKey(x.Key) || !repoRE.MatchString(x.Repo) {
			return nil, invalid
		}
	}
	for name, id := range p.Identities {
		if !Name(name) || !fpRE.MatchString(id.SPKI) || used[id.SPKI] || !fpRE.MatchString(id.Fingerprint) || used[id.Fingerprint] || id.Rate <= 0 || id.Rate > 10000 {
			return nil, invalid
		}
		used[id.Fingerprint] = true
		used[id.SPKI] = true
		if id.Role != Role {
			return nil, invalid
		}
		ap, e := Public(id.Approval)
		if e != nil || used[strings.ToLower(id.Approval)] {
			return nil, invalid
		}
		raw, e := x509.MarshalPKIXPublicKey(ap)
		if e != nil || used[Digest(raw)] {
			return nil, invalid
		}
		used[Digest(raw)] = true
		used[strings.ToLower(id.Approval)] = true
	}
	return &p, nil
}

func (p *Policy) peer(c *x509.Certificate, now time.Time) (Identity, bool) {
	id, ok := p.Identities[c.Subject.CommonName]
	if !ok || now.Before(c.NotBefore) || !now.Before(c.NotAfter) || c.IsCA || id.SPKI != Digest(c.RawSubjectPublicKeyInfo) || id.Fingerprint != Digest(c.Raw) || c.SignatureAlgorithm != x509.MLDSA65 {
		return Identity{}, false
	}
	if id.Role == Role && ca.OperatorLeaf(c) {
		pk, ok := c.PublicKey.(*ecdsa.PublicKey)
		a, e := Public(id.Approval)
		return id, ok && pk.Curve == elliptic.P256() && e == nil && !pk.Equal(a)
	}
	return Identity{}, false
}

func (p *Policy) allows(id Identity, r Request) bool {
	if id.Role != Role || !r.valid() {
		return false
	}
	rule, _ := Classify(r.Op)
	if rule.RequiresIsolation && !id.Isolated {
		return false
	}
	if rule.AllowlistOnly {
		_, ok := p.Executors[r.Executor]
		return ok
	}
	if r.Op == "create" {
		ns, _ := keyname.Split(r.Key)
		// Reserve case variants too, without changing the key or executor lookup.
		switch strings.ToLower(ns) {
		case "system", "sys", "admin", "anb", "executor", "internal", "policy", "root":
			return false
		}
		for _, x := range p.Executors {
			if x.Key == r.Key {
				return false
			}
		}
	}
	return true
}

// A protected checkpoint pins the exact bytes. Only offline administrator
// commands can advance it. A torn two-file update disables startup.
func checkpoint(dir string) ([]byte, error) {
	b, e := os.ReadFile(filepath.Join(dir, "policy.json"))
	if e != nil {
		return nil, e
	}
	pin, e := os.ReadFile(filepath.Join(dir, "policy.sha256"))
	if e != nil || string(pin) != Digest(b) {
		return nil, errors.New("missing or mismatched policy checkpoint")
	}
	return b, nil
}

func Load(dir string) (*Policy, error) {
	b, e := checkpoint(dir)
	if e != nil {
		return nil, e
	}
	return Parse(b)
}

// UpgradePolicy runs only under the offline administrator lock. The old
// checkpoint supplies revocation history, never executable capabilities.
func UpgradePolicy(dir string, data []byte) error {
	b, e := checkpoint(dir)
	if e != nil {
		return e
	}
	var old struct {
		Version    int                       `json:"version"`
		Revision   uint64                    `json:"revision"`
		Default    string                    `json:"default"`
		TTL        int                       `json:"ttl_seconds"`
		LogKeys    bool                      `json:"log_keys"`
		Policies   map[string]jsontext.Value `json:"policies"`
		Executors  map[string]jsontext.Value `json:"executors"`
		Revoked    []string                  `json:"revoked"`
		Identities map[string]struct {
			Identity
			Policy string `json:"policy"`
		} `json:"identities"`
	}
	if Decode(b, &old) != nil || old.Version != 4 || old.Default != "deny" || old.Revision == 0 || old.Identities == nil {
		return invalid
	}
	p, e := Parse(data)
	if e != nil || p.Revision <= old.Revision || len(p.Identities) != 1 {
		return invalid
	}
	for _, id := range old.Identities {
		if (id.Role != "agent" && id.Role != "human") || !fpRE.MatchString(id.SPKI) || !fpRE.MatchString(id.Fingerprint) {
			return invalid
		}
		old.Revoked = append(old.Revoked, id.Fingerprint, id.SPKI)
		if id.Role == "human" {
			ap, e := Public(id.Approval)
			if e != nil {
				return invalid
			}
			raw, e := x509.MarshalPKIXPublicKey(ap)
			if e != nil {
				return invalid
			}
			for _, next := range p.Identities {
				if next.SPKI == Digest(raw) || strings.EqualFold(next.Approval, id.Approval) {
					return invalid
				}
			}
		}
	}
	for _, f := range old.Revoked {
		if !slices.Contains(p.Revoked, f) {
			return errors.New("retain revoked pins and retire every old leaf and TLS SPKI")
		}
	}
	return install(dir, data)
}

func Apply(dir string, data []byte) error {
	p, e := Parse(data)
	if e != nil {
		return e
	}
	old, e := Load(dir)
	if e != nil {
		for _, n := range []string{"policy.json", "policy.sha256"} {
			if _, err := os.Lstat(filepath.Join(dir, n)); !os.IsNotExist(err) {
				return e
			}
		}
	} else {
		if old.Revision >= p.Revision {
			return invalid
		}
		for _, f := range old.Revoked {
			if !slices.Contains(p.Revoked, f) {
				return invalid
			}
		}
		for n, id := range old.Identities {
			next := p.Identities[n]
			if next.Fingerprint != id.Fingerprint && !slices.Contains(p.Revoked, id.Fingerprint) {
				return errors.New("retired leaf must be revoked")
			}
		}
	}
	return install(dir, data)
}
func install(dir string, data []byte) error {
	if e := statefile.Write(filepath.Join(dir, "policy.json"), data, 0600); e != nil {
		return e
	}
	return statefile.Write(filepath.Join(dir, "policy.sha256"), []byte(Digest(data)), 0600)
}
