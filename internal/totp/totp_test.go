package totp

import (
	"bytes"
	"encoding/base32"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/kaka-milan-22/AnB/v3/internal/authz"
	"github.com/kaka-milan-22/AnB/v3/internal/crypto"
	"github.com/kaka-milan-22/AnB/v3/internal/keystore"
)

func TestRFC6238(t *testing.T) {
	for at, want := range map[int64]string{59: "287082", 1111111109: "081804", 1111111111: "050471", 1234567890: "005924", 2000000000: "279037", 20000000000: "353130"} {
		if Code([]byte("12345678901234567890"), at/30) != want {
			t.Fatal(at)
		}
	}
}

func TestSkew(t *testing.T) {
	seed := []byte("12345678901234567890")
	now := time.Unix(1234567890, 0)
	for offset := int64(-2); offset <= 2; offset++ {
		step := now.Unix()/30 + offset
		if ok := Match(seed, Code(seed, step), now) == step; ok != (offset >= -1 && offset <= 1) {
			t.Fatal(offset)
		}
	}
	if !strings.HasPrefix(URI("mac book", seed), "otpauth://totp/AnB:mac%20book?") {
		t.Fatal("bad URI")
	}
}

func TestPolicy(t *testing.T) {
	p := Default()
	az := &authz.Policy{Rules: map[string][]string{"a": {"*"}, "b": {"*"}}}
	if len(p.Default.Required) != 8 || slices.Contains(p.Effective("a"), "exec") {
		t.Fatal("defaults")
	}
	if err := p.Change("a", "exec", true); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(p.Effective("a"), "exec") || slices.Contains(p.Effective("b"), "exec") {
		t.Fatal("override isolation")
	}
	if p.Change("a", "exec", true) == nil || p.Change("a", "typo", false) == nil {
		t.Fatal("invalid operation")
	}
	if err := p.Change("a", "exec", false); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(p.Default.Required, p.Effective("a")) {
		t.Fatal("remove")
	}
	p.Identities["a"] = Rule{[]string{}}
	if len(p.Effective("a")) != 0 || p.Validate(az) != nil {
		t.Fatal("empty override")
	}
	for _, bad := range []string{"{", "null", `{"default":{"required":[]},"identities":{},"extra":1}`, `{"default":{"required":[]},"identities":{"a":{"required":[]},"a":{"required":[]}}}`, `{"default":{"required":["exec","exec"]},"identities":{}}`, `{"default":{"required":["typo"]},"identities":{}}`, `{"default":{"required":[]},"identities":{"b":{}}}`, `{"default":{"required":[]},"identities":{"unknown":{"required":[]}}}`} {
		var b bytes.Buffer
		if json.Indent(&b, []byte(bad), "", "  ") != nil {
			b.WriteString(bad)
		}
		if _, err := decodePolicy(b.Bytes(), az); err == nil {
			t.Fatal("invalid policy accepted")
		}
	}
}

func fixture(t *testing.T) (*Gate, *crypto.EnvelopeFile, []byte, []byte) {
	t.Helper()
	az := &authz.Policy{Rules: map[string][]string{"a": {"*"}, "b": {"*"}}}
	dir := t.TempDir()
	hash, err := Default().Stage(dir, az)
	if err != nil {
		t.Fatal(err)
	}
	key, err := crypto.NewMasterKey()
	if err != nil {
		t.Fatal(err)
	}
	store := keystore.New(nil)
	store.Hold(key, 0)
	t.Cleanup(store.Zeroize)
	f := &crypto.EnvelopeFile{Current: 1, Keys: []crypto.Envelope{{ID: 1}}, TOTP: &crypto.TOTPState{Policy: hash, Records: map[string]string{}}}
	now := time.Unix(1234567890, 0)
	g := &Gate{Dir: dir, Store: store, Authz: az, Now: func() time.Time { return now }}
	a, b := []byte("12345678901234567890"), []byte("09876543210987654321")
	for id, seed := range map[string][]byte{"a": a, "b": b} {
		if err := Enable(store, f, id, seed, Code(seed, now.Unix()/30-1), now); err != nil {
			t.Fatal(err)
		}
	}
	if err := Save(dir, store, f, true); err != nil {
		t.Fatal(err)
	}
	return g, f, a, key
}

func TestIdentityEncryptionReplayRestart(t *testing.T) {
	g, f, a, key := fixture(t)
	now := g.Now()
	code := Code(a, now.Unix()/30)
	if _, err := g.Authorize("a", "exec", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := g.Authorize("a", "rollback", ""); err != ErrRequired {
		t.Fatal("no challenge")
	}
	if _, err := g.Authorize("b", "rollback", code); err != ErrFailed {
		t.Fatal("cross-identity acceptance")
	}
	if _, err := g.Authorize("a", "rollback", code); err != nil {
		t.Fatal(err)
	}
	if _, err := g.Authorize("a", "write", code); err != ErrReplay {
		t.Fatal("replay")
	}
	dir := t.TempDir()
	for _, file := range []string{"envelope.json", filepath.Base(policyFile(g.Dir, f.TOTP.Policy))} {
		data, err := os.ReadFile(filepath.Join(g.Dir, file))
		if err != nil || bytes.Contains(data, a) || bytes.Contains(data, []byte(base32.StdEncoding.EncodeToString(a))) {
			t.Fatal("bad encrypted state")
		}
		if err := os.WriteFile(filepath.Join(dir, file), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	fresh := keystore.New(nil)
	defer fresh.Zeroize()
	fresh.Hold(key, 0)
	other := &Gate{Dir: dir, Store: fresh, Authz: g.Authz, Now: g.Now}
	if _, err := other.Authorize("a", "get.reveal", code); err != ErrReplay {
		t.Fatal("restored state lost replay protection")
	}
	if _, err := other.Authorize("a", "get.reveal", Code(a, now.Unix()/30+1)); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := fresh.Decrypt(aad("b"), f.TOTP.Records["a"]); err == nil {
		t.Fatal("cross-identity substitution")
	}
	delete(f.TOTP.Records, "a")
	if Validate(fresh, f) == nil {
		t.Fatal("roster removal accepted")
	}
}

func TestConcurrentReplayAndRateLimit(t *testing.T) {
	g, _, seed, _ := fixture(t)
	var success atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Go(func() {
			_, err := g.Authorize("a", "get.reveal", Code(seed, g.Now().Unix()/30))
			if err == nil {
				success.Add(1)
			} else if err != ErrReplay && err != ErrLimit {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if success.Load() != 1 {
		t.Fatal("concurrent replay")
	}
	if _, err := g.Authorize("a", "get.reveal", "abc"); err != ErrLimit {
		t.Fatal("missing throttle")
	}
	if _, err := g.Authorize("b", "get.reveal", "abc"); err != ErrFailed {
		t.Fatal("cross-identity throttle")
	}
}

func TestCorruptOrMissingPolicy(t *testing.T) {
	g, f, _, _ := fixture(t)
	path := policyFile(g.Dir, f.TOTP.Policy)
	if err := os.WriteFile(path, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := g.Authorize("a", "exec", ""); err != ErrState {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := g.Check(); err == nil {
		t.Fatal("missing policy")
	}
}

func TestRotateResetAndDisable(t *testing.T) {
	g, f, a, key := fixture(t)
	fresh, err := crypto.NewMasterKey()
	if err != nil {
		t.Fatal(err)
	}
	f.Current = 2
	f.Keys = []crypto.Envelope{{ID: 2}}
	if err := Rotate(f, map[int][]byte{1: key, 2: fresh}); err != nil {
		t.Fatal(err)
	}
	g.Store.HoldMulti(map[int][]byte{2: fresh}, 2, 0)
	if err := Validate(g.Store, f); err != nil {
		t.Fatal(err)
	}
	if err := Save(g.Dir, g.Store, f, true); err != nil {
		t.Fatal(err)
	}
	now := g.Now()
	step := now.Unix() / 30
	if _, err := g.Authorize("a", "write", Code(a, step)); err != nil {
		t.Fatal(err)
	}
	b := []byte("abcdefghijABCDEFGHIJ")
	if !errors.Is(Enable(g.Store, f, "a", b, "bad", now), ErrFailed) {
		t.Fatal("invalid binding")
	}
	if err := Enable(g.Store, f, "a", b, Code(b, step), now); err != nil {
		t.Fatal(err)
	}
	if err := Save(g.Dir, g.Store, f, true); err != nil {
		t.Fatal(err)
	}
	if _, err := g.Authorize("a", "write", Code(a, step+1)); err != ErrFailed {
		t.Fatal("old seed accepted")
	}
	if _, err := g.Authorize("a", "write", Code(b, step+1)); err != nil {
		t.Fatal(err)
	}
	delete(f.TOTP.Records, "a")
	if err := Save(g.Dir, g.Store, f, true); err != nil {
		t.Fatal(err)
	}
	if _, err := g.Authorize("a", "write", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := g.Authorize("b", "write", ""); err != ErrRequired {
		t.Fatal(err)
	}
}

func TestVerifyLatency(t *testing.T) {
	g, _, a, _ := fixture(t)
	now := g.Now()
	var times []time.Duration
	for i := 0; i < 21; i++ {
		g.Now = func() time.Time { return now }
		start := time.Now()
		if _, err := g.Authorize("a", "write", Code(a, now.Unix()/30)); err != nil {
			t.Fatal(err)
		}
		times = append(times, time.Since(start))
		now = now.Add(30 * time.Second)
	}
	slices.Sort(times)
	t.Log("median verification + persistence", times[10])
}

func TestConcurrentPolicyChange(t *testing.T) {
	g, _, a, _ := fixture(t)
	gen, err := g.Authorize("a", "exec", "")
	if err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		<-start
		if _, err := g.Authorize("a", "write", Code(a, g.Now().Unix()/30)); err != nil {
			t.Error(err)
		}
	})
	wg.Go(func() {
		<-start
		lock, err := os.Open(g.Dir)
		if err != nil {
			t.Error(err)
			return
		}
		defer lock.Close()
		if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX); err != nil {
			t.Error(err)
			return
		}
		f, p, err := g.load()
		if err != nil {
			t.Error(err)
			return
		}
		if err := p.Change("a", "exec", true); err != nil {
			t.Error(err)
			return
		}
		f.TOTP.Policy, err = p.Stage(g.Dir, g.Authz)
		if err != nil {
			t.Error(err)
			return
		}
		if err := Save(g.Dir, g.Store, f, true); err != nil {
			t.Error(err)
		}
	})
	close(start)
	wg.Wait()
	if g.Current(gen) {
		t.Fatal("stale operation approval survived policy change")
	}
	if _, err := g.Authorize("a", "exec", ""); err != ErrRequired {
		t.Fatal(err)
	}
	if _, err := g.Authorize("a", "write", Code(a, g.Now().Unix()/30)); err != ErrReplay {
		t.Fatal("concurrent admin update rolled back counter")
	}
}
