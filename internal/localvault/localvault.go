// Package localvault is Alice's on-disk state: the vault.json holding
// ciphertext secret values + metadata (NO master key — that lives in Bob), the
// connection config (where Bob is, Alice's identity), and the paths of Alice's
// mTLS client cert/key + CA trust anchor. Plaintext never lands here.
package localvault

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"

	"golang.org/x/sys/unix"

	"github.com/kaka-milan-22/AnB/v3/internal/keyname"
	"github.com/kaka-milan-22/AnB/v3/internal/statefile"
)

// Version 38 prevents v3.7.1 writers from discarding revision history.
const Version = 38

// SecretEntry mirrors agent-vault's shape; Value is Bob-produced ciphertext.
// Legacy vaults receive revision 1 in memory until the first successful save.
type SecretEntry struct {
	Revision  uint64    `json:"revision"`
	History   []Archive `json:"history,omitempty"`
	Value     string    `json:"value"` // opaque versioned ciphertext from Bob
	Desc      string    `json:"desc,omitempty"`
	CreatedAt string    `json:"createdAt"`
	// UpdatedAt is the last time the VALUE changed (RFC3339 UTC). Empty means
	// the value hasn't changed since CreatedAt. Rewraps do NOT bump it — the
	// plaintext is unchanged, only the master-key version.
	UpdatedAt string `json:"updatedAt,omitempty"`
	// KeyEpoch is the MASTER-KEY version that sealed Value, parsed from its
	// "v<N>:" prefix — NOT the password-derived envelope KEK. Lets `list`
	// surface entries lagging the current master key. (Field name kept as
	// keyEpoch for on-disk compatibility; surfaced to users as "Master key".)
	KeyEpoch int `json:"keyEpoch,omitempty"`
	// LenBytes is the exact plaintext byte length. Not a side-channel: the
	// AES-GCM ciphertext in Value already reveals it (GCM adds no padding, so
	// len(ct) == len(plaintext)), so bucketing it would hide nothing. EntropyBits
	// is a charset-estimated, 8-bit-quantized strength figure — kept coarse
	// because charset composition is NOT recoverable from the ciphertext.
	LenBytes    int `json:"lenBytes,omitempty"`
	EntropyBits int `json:"entropyBits,omitempty"`
}

type Vault struct {
	// revision identifies the exact on-disk snapshot used by the caller.
	revision [sha256.Size]byte
	Version  int                    `json:"version"`
	Secrets  map[string]SecretEntry `json:"secrets"`
}

// Config is Alice's connection profile to Bob.
type Config struct {
	HistoryLimit *int   `json:"historyLimit,omitempty"`
	BobAddr      string `json:"bobAddr"`    // host:port
	ServerName   string `json:"serverName"` // SAN to verify on Bob's cert
	Identity     string `json:"identity"`   // CN baked into the client cert
}

type Store struct{ Dir string }

// DefaultDir is ~/.anb/alice, overridable via $ANB_ALICE_DIR.
func DefaultDir() string {
	if d := os.Getenv("ANB_ALICE_DIR"); d != "" {
		return d
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".anb", "alice")
}

func Open(dir string) *Store {
	if dir == "" {
		dir = DefaultDir()
	}
	return &Store{Dir: dir}
}

func (s *Store) VaultPath() string      { return filepath.Join(s.Dir, "vault.json") }
func (s *Store) ConfigPath() string     { return filepath.Join(s.Dir, "config.json") }
func (s *Store) ClientCertPath() string { return filepath.Join(s.Dir, "client.crt") }
func (s *Store) ClientKeyPath() string  { return filepath.Join(s.Dir, "client.key") }
func (s *Store) CSRPath() string        { return filepath.Join(s.Dir, "client.csr") }
func (s *Store) CAPath() string         { return filepath.Join(s.Dir, "ca.crt") }

func (s *Store) VaultExists() bool {
	_, err := os.Stat(s.VaultPath())
	return err == nil
}

// Load reads vault.json, or returns an empty vault if none exists.
func (s *Store) Load() (*Vault, error) {
	v, err := s.LoadRequired()
	if os.IsNotExist(err) {
		return &Vault{Version: Version, Secrets: map[string]SecretEntry{}}, nil
	}
	return v, err
}

// LoadRequired reads one snapshot without treating missing state as an
// initialized empty vault. Output filters must never silently lose coverage.
func (s *Store) LoadRequired() (*Vault, error) {
	b, err := os.ReadFile(s.VaultPath())
	if err != nil {
		return nil, err
	}
	var v Vault
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, err
	}
	if (v.Version != Version && v.Version != 1) || v.Secrets == nil {
		return nil, errors.New("invalid vault version or secrets map")
	}
	for key, e := range v.Secrets {
		if v.Version == 1 {
			if e.Revision != 0 || e.History != nil {
				return nil, errors.New("mixed vault schemas")
			}
			e.Revision = 1
			v.Secrets[key] = e
		}
		if err := e.validate(); err != nil {
			return nil, err
		}
	}
	v.revision = sha256.Sum256(b)
	return &v, nil
}

// Save atomically writes vault.json (0600) via temp file + rename.
func (s *Store) Save(v *Vault) error {
	if err := os.MkdirAll(s.Dir, 0700); err != nil {
		return err
	}
	// Lock a stable sibling: Write replaces the vault inode on every save.
	lock, err := os.OpenFile(filepath.Join(s.Dir, "vault.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX); err != nil {
		return err
	}
	current, err := s.Load()
	if err != nil {
		return err
	}
	if current.revision != v.revision {
		return errors.New("vault changed concurrently; retry the operation")
	}
	v.Version = Version
	if v.Secrets == nil {
		v.Secrets = map[string]SecretEntry{}
	}
	for _, e := range v.Secrets {
		if err := e.validate(); err != nil {
			return err
		}
	}
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if err := s.writeAtomic(s.VaultPath(), data, 0600); err != nil {
		return err
	}
	v.revision = sha256.Sum256(data)
	return nil
}

func (s *Store) LoadConfig() (*Config, error) {
	b, err := os.ReadFile(s.ConfigPath())
	if err != nil {
		return nil, err
	}
	var c Config
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, err
	}
	return &c, nil
}

func (s *Store) SaveConfig(c *Config) error {
	return s.writeAtomic(s.ConfigPath(), mustJSON(c), 0o600)
}

func (s *Store) WriteFile(name string, data []byte, mode os.FileMode) error {
	return s.writeAtomic(filepath.Join(s.Dir, name), data, mode)
}

func (s *Store) writeAtomic(path string, data []byte, mode os.FileMode) error {
	return statefile.Write(path, data, mode)
}

func mustJSON(v any) []byte {
	b, _ := json.MarshalIndent(v, "", "  ")
	return b
}

// --- Vault helpers ---

type Listing struct {
	Key         string `json:"key"`
	Desc        string `json:"desc,omitempty"`
	KeyEpoch    int    `json:"keyEpoch,omitempty"`
	LenBytes    int    `json:"lenBytes,omitempty"`
	EntropyBits int    `json:"entropyBits,omitempty"`
}

func (v *Vault) Has(key string) bool { _, ok := v.Secrets[key]; return ok }

func (v *Vault) Get(key string) (SecretEntry, bool) { e, ok := v.Secrets[key]; return e, ok }

func (v *Vault) Set(key string, e SecretEntry) {
	if e.Revision == 0 {
		e.Revision = 1
	}
	v.Secrets[key] = e
}

func (v *Vault) Remove(key string) bool {
	if _, ok := v.Secrets[key]; !ok {
		return false
	}
	delete(v.Secrets, key)
	return true
}

// List returns key listings sorted by name.
func (v *Vault) List() []Listing {
	return v.ListNamespace("")
}

// ListNamespace returns sorted short names, or all canonical names for an empty namespace.
func (v *Vault) ListNamespace(namespace string) []Listing {
	out := make([]Listing, 0)
	for k, e := range v.Secrets {
		if namespace != "" {
			ns, short := keyname.Split(k)
			if ns != namespace {
				continue
			}
			k = short
		}
		out = append(out, Listing{Key: k, Desc: e.Desc, KeyEpoch: e.KeyEpoch, LenBytes: e.LenBytes, EntropyBits: e.EntropyBits})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}
