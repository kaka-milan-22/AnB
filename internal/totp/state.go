package totp

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"

	"github.com/kaka-milan-22/AnB/v3/internal/authz"
	"github.com/kaka-milan-22/AnB/v3/internal/crypto"
	"github.com/kaka-milan-22/AnB/v3/internal/keystore"
	"github.com/kaka-milan-22/AnB/v3/internal/statefile"
)

var (
	ErrState    = errors.New("TOTP state unavailable or invalid")
	ErrRequired = errors.New("TOTP required")
	ErrFailed   = errors.New("TOTP rejected")
	ErrReplay   = errors.New("TOTP already used or older than last accepted step")
	ErrLimit    = errors.New("TOTP rate limit exceeded")
)

type record struct {
	Seed     []byte
	Last     int64
	Window   int64
	Failures int
}

const domain = "\x00AnB/totp/v1/"

func aad(id string) string { return domain + "identity/" + id }

func (r record) save(s *keystore.Store, f *crypto.EnvelopeFile, id string) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	defer crypto.Wipe(b)
	packed, err := s.Encrypt(aad(id), b)
	if err != nil {
		return err
	}
	f.TOTP.Records[id] = packed
	return nil
}

// Bind the whole roster and policy digest too. Dropping a record must not
// turn a required operation into an unprotected one.
func roster(t crypto.TOTPState) string {
	t.Seal = ""
	b, _ := json.Marshal(t)
	return domain + "roster/" + digest(b)
}

func Validate(s *keystore.Store, f *crypto.EnvelopeFile) error {
	if f.TOTP == nil {
		return nil
	}
	err := s.Verify(roster(*f.TOTP), f.TOTP.Seal)
	if err != nil {
		return ErrState
	}
	return nil
}

func seal(s *keystore.Store, f *crypto.EnvelopeFile) error {
	packed, err := s.Encrypt(roster(*f.TOTP), nil)
	if err == nil {
		f.TOTP.Seal = packed
	}
	return err
}

func Enable(s *keystore.Store, f *crypto.EnvelopeFile, id string, seed []byte, code string, now time.Time) error {
	step := Match(seed, code, now)
	if len(seed) != 20 || step <= 0 {
		return ErrFailed
	}
	return (record{Seed: seed, Last: step}).save(s, f, id)
}

func Save(dir string, s *keystore.Store, f *crypto.EnvelopeFile, admin bool) error {
	if admin {
		f.TOTP.Generation = rand.Text()
	}
	if err := seal(s, f); err != nil {
		return err
	}
	b, err := crypto.MarshalEnvelopeFile(f)
	if err != nil {
		return err
	}
	return statefile.Write(filepath.Join(dir, "envelope.json"), b, 0600)
}

// Called before the old key is removed. Changes are staged in memory on
// the same envelope as the wrapped keys and committed in one rename.
func Rotate(f *crypto.EnvelopeFile, keys map[int][]byte) error {
	if f.TOTP == nil {
		return nil
	}
	s := keystore.New(nil)
	defer s.Zeroize()
	s.HoldMulti(keys, f.Current, 0)
	if err := Validate(s, f); err != nil {
		return err
	}
	for id, packed := range f.TOTP.Records {
		pt, rewrap, _, err := s.Decrypt(aad(id), packed)
		crypto.Wipe(pt)
		if err != nil {
			return ErrState
		}
		if rewrap != "" {
			f.TOTP.Records[id] = rewrap
		}
	}
	f.TOTP.Generation = rand.Text()
	return seal(s, f)
}

type Gate struct {
	Dir       string
	Store     *keystore.Store
	Authz     *authz.Policy
	Now       func() time.Time
	protected atomic.Bool
}

func (g *Gate) load() (*crypto.EnvelopeFile, Policy, error) {
	b, err := os.ReadFile(filepath.Join(g.Dir, "envelope.json"))
	if err != nil {
		return nil, Policy{}, ErrState
	}
	f, err := crypto.LoadEnvelopeFile(b)
	cur, ok := g.Store.CurrentVersion()
	if err != nil || (ok && cur != f.Current) || Validate(g.Store, f) != nil {
		return nil, Policy{}, ErrState
	}
	if f.TOTP != nil {
		g.protected.Store(true)
	} else if g.protected.Load() {
		return nil, Policy{}, ErrState
	}
	p, err := LoadPolicy(g.Dir, f, g.Authz)
	return f, p, err
}

func (g *Gate) Check() error { _, _, err := g.load(); return err }

// Authorize is linearized with admin changes, rotation and other attempts.
// A successful code is consumed durably before the RPC can proceed.
// Generation is only compared in-process on the current TLS connection.
func (g *Gate) Authorize(id, op, code string) (string, error) {
	if g == nil {
		return "", nil
	}
	lock, err := os.Open(g.Dir)
	if err != nil {
		return "", ErrState
	}
	defer lock.Close()
	// Do not let an unattended administrator prompt block every worker.
	deadline := time.Now().Add(2 * time.Second)
	for {
		err = unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			break
		}
		if !errors.Is(err, unix.EWOULDBLOCK) || time.Now().After(deadline) {
			return "", ErrState
		}
		time.Sleep(5 * time.Millisecond)
	}
	f, p, err := g.load()
	if err != nil {
		return "", ErrState
	}
	if f.TOTP == nil {
		if code != "" {
			return "", ErrFailed
		}
		return "", nil
	}
	gen := f.TOTP.Generation
	packed, enabled := f.TOTP.Records[id]
	if !enabled {
		if code != "" {
			return "", ErrFailed
		}
		return gen, nil
	}
	if op == "" {
		return "", ErrFailed
	}
	if !slices.Contains(p.Effective(id), op) {
		if code != "" {
			return "", ErrFailed
		}
		return gen, nil
	}
	if code == "" {
		return "", ErrRequired
	}
	pt, _, _, err := g.Store.Decrypt(aad(id), packed)
	if err != nil {
		return "", ErrState
	}
	defer crypto.Wipe(pt)
	var r record
	if json.Unmarshal(pt, &r) != nil || len(r.Seed) != 20 || r.Last <= 0 {
		return "", ErrState
	}
	defer crypto.Wipe(r.Seed)
	now := time.Now()
	if g.Now != nil {
		now = g.Now()
	}
	if now.Unix() >= r.Window+60 {
		r.Window = now.Unix()
		r.Failures = 0
	}
	if r.Failures >= 5 {
		return "", ErrLimit
	}
	step := Match(r.Seed, code, now)
	switch {
	case step <= 0:
		err = ErrFailed
	case step <= r.Last:
		err = ErrReplay
	default:
		r.Last = step
	}
	if err != nil {
		r.Failures++
	}
	if r.save(g.Store, f, id) != nil || Save(g.Dir, g.Store, f, false) != nil {
		return "", ErrState
	}
	return gen, err
}

func (g *Gate) Current(generation string) bool {
	if g == nil {
		return true
	}
	f, _, err := g.load()
	if err != nil {
		return false
	}
	if f.TOTP == nil {
		return generation == ""
	}
	return f.TOTP.Generation == generation
}
