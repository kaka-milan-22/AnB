// Package authz maps an mTLS client identity (the cert CommonName) to the set
// of vault keys it may operate on. It is Bob's authorization layer — the thing
// that makes "which Alice" meaningful beyond "some valid cert".
//
// Policy is a small JSON file in Bob's state dir:
//
//	{
//	  "rules": { "alice-laptop": ["*"], "agent-ci": ["ci-", "deploy-"] },
//	  "rate_limits": { "default": 100, "alice-laptop": 500, "agent-ci": 20 }
//	}
//
// A rule value of "*" allows all keys; otherwise each entry is a key-name
// prefix. If no policy file exists, OpenOrDefault returns DefaultAllow=true to
// signal "unconfigured"; the serve path treats that as fail-closed (refuses to
// start) unless the operator explicitly opts into allow-all via
// --insecure-allow-all / ANB_BOB_ALLOW_ALL=1 (dev / single-user local).
//
// rate_limits caps per-identity decrypt operations per minute. The lookup is:
// explicit per-identity entry > rate_limits["default"] > the built-in
// DefaultRateLimit (100/min, defined in v2.5).
package authz

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"unicode"

	"github.com/kaka-milan-22/AnB/v3/internal/keyname"
)

// DefaultRateLimit is the built-in per-minute decrypt cap used when the
// policy file is absent or doesn't override it.
const DefaultRateLimit = 100

type Policy struct {
	Rules      map[string][]string `json:"rules"`
	RateLimits map[string]int      `json:"rate_limits,omitempty"`

	// DefaultAllow is true only for the implicit first-run policy (no file).
	DefaultAllow bool `json:"-"`
}

// A prefix may end in '-' or '_' or cover an entire explicit namespace ("stage.").
// Only "*" can span namespaces. An empty bare prefix is never intentional.
var validPrefix = regexp.MustCompile(`^(?:\*|` + keyname.ComponentPrefix + `|` +
	keyname.Component + `\.(?:` + keyname.ComponentPrefix + `)?)$`)

func ValidIdentity(id string) bool {
	return id != "" && strings.TrimSpace(id) == id && strings.IndexFunc(id, unicode.IsControl) == -1
}

// OpenOrDefault loads policy from path, or returns an allow-all policy if the
// file does not exist. A malformed file is a hard error (fail closed).
func OpenOrDefault(path string) (*Policy, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return &Policy{DefaultAllow: true}, nil
	}
	if err != nil {
		return nil, err
	}
	if err := rejectDuplicateKeys(b); err != nil {
		return nil, err
	}
	var p Policy
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil || !json.Valid(b) {
		return nil, errors.New("authz: invalid JSON policy")
	}
	if p.Rules == nil {
		return nil, errors.New("authz: rules must be an object (use {} to deny all)")
	}
	for id, prefixes := range p.Rules {
		if !ValidIdentity(id) || prefixes == nil {
			return nil, fmt.Errorf("authz: rules[%q] requires a valid identity and a prefix array", id)
		}
		for i, pre := range prefixes {
			if !validPrefix.MatchString(pre) {
				return nil, fmt.Errorf("authz: rules[%q][%d]: invalid key prefix", id, i)
			}
		}
	}
	for id, n := range p.RateLimits {
		if !ValidIdentity(id) {
			return nil, fmt.Errorf("authz: invalid rate_limits identity %q", id)
		}
		if n <= 0 {
			return nil, fmt.Errorf("authz: rate_limits[%q] = %d; must be positive", id, n)
		}
	}
	return &p, nil
}

// Limit returns the per-minute decrypt cap for identity. Resolution order:
// explicit entry > "default" entry > DefaultRateLimit (100).
func (p *Policy) Limit(identity string) int {
	if v, ok := p.RateLimits[identity]; ok {
		return v
	}
	if v, ok := p.RateLimits["default"]; ok {
		return v
	}
	return DefaultRateLimit
}

// Allowed reports whether identity may operate on key.
func (p *Policy) Allowed(identity, key string) bool {
	if p.DefaultAllow {
		return true
	}
	prefixes, ok := p.Rules[identity]
	if !ok || !ValidIdentity(identity) {
		return false
	}
	namespace, short := keyname.Split(key)
	for _, pre := range prefixes {
		if pre == "" {
			continue // guard even policies constructed without OpenOrDefault
		}
		if pre == "*" {
			return true
		}
		ns, prefix := keyname.Split(pre)
		if namespace == ns && strings.HasPrefix(short, prefix) {
			return true
		}
	}
	return false
}

// Prevent conflicting identity grants from being silently merged by JSON.
func rejectDuplicateKeys(b []byte) error {
	d := json.NewDecoder(bytes.NewReader(b))
	var value func() error
	value = func() error {
		tok, err := d.Token()
		if err != nil {
			return err
		}
		if tok != json.Delim('{') && tok != json.Delim('[') {
			return nil
		}
		seen := map[string]bool{}
		for d.More() {
			if tok == json.Delim('{') {
				member, err := d.Token()
				if err != nil {
					return err
				}
				name, ok := member.(string)
				if !ok || seen[name] {
					return errors.New("authz: duplicate or invalid member")
				}
				seen[name] = true
			}
			if err := value(); err != nil {
				return err
			}
		}
		_, err = d.Token()
		return err
	}
	return value()
}
