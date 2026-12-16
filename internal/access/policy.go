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

	"github.com/kaka-milan-22/AnB/v4/internal/ca"
	"github.com/kaka-milan-22/AnB/v4/internal/keyname"
	"github.com/kaka-milan-22/AnB/v4/internal/statefile"
)

const Version = 4

type Policy struct {
	Version    int                 `json:"version"`
	Revision   uint64              `json:"revision"`
	Default    string              `json:"default"`
	TTL        int                 `json:"ttl_seconds,omitempty"`
	Identities map[string]Identity `json:"identities"`
	Policies   map[string]Scope    `json:"policies"`
	Executors  map[string]Executor `json:"executors"`
	Revoked    []string            `json:"revoked"`
	LogKeys    bool                `json:"log_keys,omitempty"`
}
type Identity struct {
	Isolated    bool   `json:"isolated_console,omitempty"`
	Role        string `json:"role"`
	SPKI        string `json:"spki_sha256"`
	Fingerprint string `json:"sha256"`
	Policy      string `json:"policy,omitempty"`
	Approval    string `json:"approval_key,omitempty"`
	Rate        int    `json:"rate_limit"`
}
type Scope struct {
	Namespaces []string `json:"namespaces"`
	Prefixes   []string `json:"key_prefixes"`
	Operations []string `json:"operations"`
	Executors  []string `json:"executors"`
}
type Executor struct {
	Approval bool   `json:"require_approval"`
	Kind     string `json:"kind"`
	Key      string `json:"key"`
	Repo     string `json:"repo"`
}

var (
	invalid  = errors.New("invalid v4 policy")
	denied   = errors.New("denied")
	fpRE     = regexp.MustCompile("^[0-9a-f]{64}$")
	prefixRE = regexp.MustCompile("^[a-z0-9][a-z0-9-]{0,126}$")
	repoRE   = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$")
)

func Digest(data []byte) string { h := sha256.Sum256(data); return hex.EncodeToString(h[:]) }
func Name(s string) bool        { return len(s) <= 64 && keyname.ValidNamespace(s) }
func validKey(k string) bool    { return len(k) <= 128 && keyname.Valid(k) && keyname.Canonical(k) == k }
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
	if Decode(data, &p) != nil || p.Version != Version || p.Default != "deny" || p.Revision == 0 || p.Revision > 1<<53-1 || p.Identities == nil || p.TTL < 0 || p.TTL > 120 {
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
	// Approval mode must be explicit. Dropping a boolean must never
	// convert a brokered action into an unattended one.
	var presence struct {
		Executors map[string]struct {
			Approval *bool `json:"require_approval"`
		} `json:"executors"`
	}
	if json.Unmarshal(data, &presence) != nil {
		return nil, invalid
	}
	for n, x := range p.Executors {
		if presence.Executors[n].Approval == nil {
			return nil, invalid
		}
		if !Name(n) || x.Kind != "github-read" || !validKey(x.Key) || !repoRE.MatchString(x.Repo) {
			return nil, invalid
		}
	}
	for n, s := range p.Policies {
		if !Name(n) || len(s.Namespaces) == 0 || len(s.Prefixes) == 0 || len(s.Operations) == 0 {
			return nil, invalid
		}
		for _, ns := range s.Namespaces {
			if !Name(ns) {
				return nil, invalid
			}
		}
		for _, pr := range s.Prefixes {
			if !prefixRE.MatchString(pr) {
				return nil, invalid
			}
		}
		for _, op := range s.Operations {
			switch op {
			case "metadata", "create", "exec":
			default:
				return nil, invalid
			}
		}
		if slices.Contains(s.Operations, "exec") != (len(s.Executors) > 0) {
			return nil, invalid
		}
		for _, id := range s.Executors {
			if !s.contains(p.Executors[id].Key) {
				return nil, invalid
			}
		}
	}
	for name, id := range p.Identities {
		if !Name(name) || !fpRE.MatchString(id.SPKI) || used[id.SPKI] || !fpRE.MatchString(id.Fingerprint) || used[id.Fingerprint] || id.Rate <= 0 || id.Rate > 10000 {
			return nil, invalid
		}
		used[id.Fingerprint] = true
		used[id.SPKI] = true
		switch id.Role {
		case "human":
			ap, e := Public(id.Approval)
			if e != nil || id.Policy != "" || used[strings.ToLower(id.Approval)] {
				return nil, invalid
			}
			raw, e := x509.MarshalPKIXPublicKey(ap)
			if e != nil || used[Digest(raw)] {
				return nil, invalid
			}
			used[Digest(raw)] = true
			used[strings.ToLower(id.Approval)] = true
		case "agent":
			if _, ok := p.Policies[id.Policy]; !ok || id.Isolated || id.Approval != "" {
				return nil, invalid
			}
		default:
			return nil, invalid
		}
	}
	return &p, nil
}

func (s Scope) contains(k string) bool {
	if !validKey(k) {
		return false
	}
	ns, short := keyname.Split(k)
	return slices.Contains(s.Namespaces, ns) && slices.ContainsFunc(s.Prefixes, func(p string) bool { return strings.HasPrefix(short, p) })
}

func (p *Policy) peer(c *x509.Certificate, now time.Time) (Identity, bool) {
	id, ok := p.Identities[c.Subject.CommonName]
	if !ok || now.Before(c.NotBefore) || !now.Before(c.NotAfter) || c.IsCA || id.SPKI != Digest(c.RawSubjectPublicKeyInfo) || id.Fingerprint != Digest(c.Raw) || c.SignatureAlgorithm != x509.MLDSA65 {
		return Identity{}, false
	}
	if id.Role == "human" {
		pk, ok := c.PublicKey.(*ecdsa.PublicKey)
		a, e := Public(id.Approval)
		return id, ok && pk.Curve == elliptic.P256() && e == nil && !pk.Equal(a)
	}
	return id, id.Role == "agent" && ca.CheckCertificate(c) == nil
}

func (p *Policy) allows(id Identity, r Request) bool {
	if !r.valid() {
		return false
	}
	if r.Op == "status" {
		return true
	}
	if r.Op == "exec" {
		if _, ok := p.Executors[r.Executor]; !ok {
			return false
		}
	}
	if id.Role == "human" {
		switch r.Op {
		case "template", "write", "shell", "run", "read", "scan", "redact":
			return id.Isolated
		}
		return true
	}
	s := p.Policies[id.Policy]
	switch r.Op {
	case "list", "audit", "has", "metadata":
		return slices.Contains(s.Operations, "metadata") && (r.Key == "" || s.contains(r.Key))
	case "create":
		// Reserve service credentials even after an operator deletes one.
		for _, x := range p.Executors {
			if x.Key == r.Key {
				return false
			}
		}
		return slices.Contains(s.Operations, "create") && s.contains(r.Key)
	case "exec":
		return slices.Contains(s.Operations, "exec") && slices.Contains(s.Executors, r.Executor) && s.contains(p.Executors[r.Executor].Key)
	}
	return false
}

// A protected checkpoint pins the exact bytes. Only offline administrator
// commands can advance it. A torn two-file update disables startup.
func Load(dir string) (*Policy, error) {
	b, e := os.ReadFile(filepath.Join(dir, "policy.json"))
	if e != nil {
		return nil, e
	}
	pin, e := os.ReadFile(filepath.Join(dir, "policy.sha256"))
	if e != nil || string(pin) != Digest(b) {
		return nil, errors.New("missing or mismatched policy checkpoint")
	}
	return Parse(b)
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
	if e = statefile.Write(filepath.Join(dir, "policy.json"), data, 0600); e != nil {
		return e
	}
	return statefile.Write(filepath.Join(dir, "policy.sha256"), []byte(Digest(data)), 0600)
}
