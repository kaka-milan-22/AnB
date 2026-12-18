// Internal codec for vault.sh. No network, shell, or general tar extraction.
package main

import (
	"archive/tar"
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json/v2"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/kaka-milan-22/AnB/v5/internal/access"
	"github.com/kaka-milan-22/AnB/v5/internal/approval"
	"github.com/kaka-milan-22/AnB/v5/internal/ca"
	"github.com/kaka-milan-22/AnB/v5/internal/crypto"
	"github.com/kaka-milan-22/AnB/v5/internal/keyname"
	"github.com/kaka-milan-22/AnB/v5/internal/localvault"
	"github.com/kaka-milan-22/AnB/v5/internal/version"
	"golang.org/x/sys/unix"
)

const limit = 256 << 20
const manifestName = "MANIFEST.json"

var files = map[string][]string{
	"bob":      {"ca.crt", "server.crt", "server.key", "envelope.json", "policy.json", "policy.sha256", "vault.json"},
	"offline":  {"ca.crt", "ca.key", "envelope.json"},
	"operator": {"ca.crt", "client.crt", "profile.json"},
}

type snapshot map[string][]byte
type manifest struct {
	Format  string
	Kind    string
	Created time.Time
	SHA256  map[string]string
}

var invalid = errors.New("invalid or incomplete v4 snapshot")

func hexSize(value string, n int) bool {
	if len(value) != 2*n {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func validate(kind string, s snapshot) error {
	if len(files[kind]) == 0 || len(s) != len(files[kind]) {
		return invalid
	}
	for _, n := range files[kind] {
		if len(s[n]) == 0 {
			return invalid
		}
	}
	block, rest := pem.Decode(s["ca.crt"])
	if block == nil || len(bytes.TrimSpace(rest)) != 0 {
		return invalid
	}
	root, e := x509.ParseCertificate(block.Bytes)
	if e != nil || !root.IsCA || root.CheckSignatureFrom(root) != nil || ca.CheckCertificate(root) != nil {
		return errors.New("invalid CA")
	}
	if kind == "offline" || kind == "bob" {
		env, e := crypto.LoadEnvelopeFile(s["envelope.json"])
		if e != nil || env.FindKey(env.Current) == nil {
			return errors.New("invalid envelope")
		}
		for _, k := range env.Keys {
			salt, err := base64.StdEncoding.DecodeString(k.Salt)
			if err != nil || len(salt) != 16 || (k.KDF != "" && k.KDF != "argon2id") ||
				!hexSize(k.IV, 12) || !hexSize(k.Tag, 16) || !hexSize(k.Wrapped, crypto.MasterKeyLen) {
				return errors.New("malformed wrapped key")
			}
		}
		if kind == "offline" {
			if _, e = ca.LoadCA(s["ca.crt"], s["ca.key"]); e != nil {
				return errors.New("CA key mismatch")
			}
			return nil
		}
		p, e := access.Parse(s["policy.json"])
		if e != nil || access.Digest(s["policy.json"]) != string(s["policy.sha256"]) {
			return errors.New("invalid policy or checkpoint mismatch")
		}
		var v localvault.Vault
		if access.Decode(s["vault.json"], &v) != nil || v.Version != localvault.Version || v.Secrets == nil {
			return errors.New("invalid vault")
		}
		for name, item := range v.Secrets {
			epoch, _, err := crypto.ParseVersion(item.Value)
			if err != nil || !keyname.ValidStored(name) || env.FindKey(epoch) == nil || (item.KeyEpoch != 0 && item.KeyEpoch != epoch) {
				return errors.New("invalid vault entry or missing epoch")
			}
		}
		fmt.Fprintf(os.Stderr, "policy revision=%d checkpoint=%s epochs=%d vault-sha256=%s\n", p.Revision, s["policy.sha256"], len(env.Keys), access.Digest(s["vault.json"]))
	}
	role := "client"
	if kind == "bob" {
		role = "server"
	}
	leafBlock, rest := pem.Decode(s[role+".crt"])
	if leafBlock == nil || len(bytes.TrimSpace(rest)) != 0 {
		return invalid
	}
	leaf, e := x509.ParseCertificate(leafBlock.Bytes)
	if e != nil || leaf.CheckSignatureFrom(root) != nil || leaf.IsCA {
		return errors.New("invalid certificate chain")
	}
	usage := x509.ExtKeyUsageClientAuth
	if kind == "bob" {
		usage = x509.ExtKeyUsageServerAuth
	}
	if !slices.Contains(leaf.ExtKeyUsage, usage) {
		return errors.New("wrong certificate usage")
	}
	if kind == "operator" {
		if !ca.OperatorLeaf(leaf) {
			return errors.New("expected wire 401 operator certificate")
		}
		var profile struct {
			Version  int           `json:"version"`
			Identity string        `json:"identity"`
			Address  string        `json:"address"`
			Server   string        `json:"server"`
			Label    string        `json:"label"`
			Provider string        `json:"provider"`
			Mode     approval.Mode `json:"approval_mode,omitempty"`
			Sealed   string        `json:"sealed_sha256"`
		}
		if access.Decode(s["profile.json"], &profile) != nil || profile.Version != access.Version ||
			profile.Identity != leaf.Subject.CommonName || !access.Name(profile.Identity) ||
			!access.Name(profile.Label) || profile.Address == "" || profile.Server == "" ||
			(profile.Provider != "cryptokit" && profile.Provider != "cryptokit-local-acl") ||
			!hexSize(profile.Sealed, 32) || strings.ToLower(profile.Sealed) != profile.Sealed {
			return errors.New("invalid operator profile")
		}
	} else if _, e = tls.X509KeyPair(s["server.crt"], s["server.key"]); e != nil || ca.CheckCertificate(leaf) != nil {
		return errors.New("invalid server certificate or key mismatch")
	}
	if time.Now().After(leaf.NotAfter) || time.Now().After(root.NotAfter) {
		fmt.Fprintln(os.Stderr, "WARNING: certificate expired; renew before use")
	}
	return nil
}

func readDir(kind, dir string) (snapshot, error) {
	return readSnapshot(kind, dir, false)
}

// Bob commits take an exclusive lock briefly. Wait only for live
// snapshots and only before opening any member. Never retry the write.
func snapshotLock(lock *os.File, live bool) error {
	deadline := time.Now().Add(500 * time.Millisecond)
	for {
		err := unix.Flock(int(lock.Fd()), unix.LOCK_SH|unix.LOCK_NB)
		if !errors.Is(err, unix.EWOULDBLOCK) {
			return err
		}
		if !live || !time.Now().Before(deadline) {
			return errors.New("policy busy")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func readSnapshot(kind, dir string, live bool) (snapshot, error) {
	if live && kind != "bob" {
		return nil, invalid
	}
	st, e := os.Lstat(dir)
	if e != nil || !st.IsDir() {
		return nil, errors.New("expected a real source directory")
	}
	d, e := os.OpenFile(dir, os.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if e != nil {
		return nil, e
	}
	defer d.Close()
	checkDir := func() error { return unix.Flock(int(d.Fd()), unix.LOCK_SH|unix.LOCK_NB) }
	if err := checkDir(); live {
		if !errors.Is(err, unix.EWOULDBLOCK) {
			return nil, errors.New("live snapshot requires Bob's exclusive directory lock")
		}
	} else if err != nil {
		return nil, errors.New("state busy; stop writers before backup")
	}
	openMember := func(n string) (*os.File, error) {
		fd, err := unix.Openat(int(d.Fd()), n, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if err != nil {
			return nil, err
		}
		return os.NewFile(uintptr(fd), n), nil
	}
	var policyLock *os.File
	if kind == "bob" {
		if _, e = os.Lstat(filepath.Join(dir, "ca.key")); !os.IsNotExist(e) {
			return nil, errors.New("CA private key must be offline")
		}
		lock, e := openMember("policy.lock")
		if e == nil {
			defer lock.Close()
			policyLock = lock
			if info, err := lock.Stat(); err != nil || !info.Mode().IsRegular() || info.Sys().(*syscall.Stat_t).Nlink != 1 {
				return nil, invalid
			}
			if err := snapshotLock(lock, live); err != nil {
				return nil, err
			}
		} else if live || !os.IsNotExist(e) {
			return nil, e
		}
	}
	// Bob keeps the envelope and TLS material fixed while serving. Policy
	// changes take policy.lock exclusively. Open vault.json last: Bob
	// atomically replaces it, so subsequent writes leave our inode intact.
	type member struct {
		f    *os.File
		size int64
	}
	var pinned []member
	total := int64(16 << 10)
	for _, n := range files[kind] {
		f, err := openMember(n)
		if err != nil {
			return nil, fmt.Errorf("cannot open required %s", n)
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > limit-total {
			return nil, invalid
		}
		// A concurrent atomic vault rename can unlink the pinned inode
		// between openat and fstat. Its bytes remain available until close.
		links := info.Sys().(*syscall.Stat_t).Nlink
		if links != 1 && !(live && n == "vault.json" && links == 0) {
			return nil, invalid
		}
		total += info.Size()
		pinned = append(pinned, member{f, info.Size()})
	}
	if live {
		if !errors.Is(checkDir(), unix.EWOULDBLOCK) {
			return nil, errors.New("Bob released state during snapshot")
		}
		if err := unix.Flock(int(policyLock.Fd()), unix.LOCK_UN); err != nil {
			return nil, err
		}
	}
	s := snapshot{}
	for _, m := range pinned {
		b, err := io.ReadAll(io.LimitReader(m.f, m.size+1))
		if err != nil || int64(len(b)) != m.size {
			return nil, invalid
		}
		s[m.f.Name()] = b
	}
	return s, validate(kind, s)
}

func pack(w io.Writer, kind string, s snapshot) error {
	m := manifest{"anb-v4/1", kind, time.Now().UTC(), map[string]string{}}
	tw := tar.NewWriter(w)
	add := func(n string, b []byte) error {
		if e := tw.WriteHeader(&tar.Header{Name: n, Mode: 0600, Size: int64(len(b)), Typeflag: tar.TypeReg}); e != nil {
			return e
		}
		_, e := tw.Write(b)
		return e
	}
	for _, n := range files[kind] {
		m.SHA256[n] = access.Digest(s[n])
		if e := add(n, s[n]); e != nil {
			return e
		}
	}
	b, e := json.Marshal(m)
	if e != nil {
		return e
	}
	if e = add(manifestName, b); e != nil {
		return e
	}
	return tw.Close()
}

func unpack(kind string, raw []byte) (snapshot, error) {
	buf := bytes.NewReader(raw)
	r := tar.NewReader(buf)
	s := snapshot{}
	var m manifest
	for _, n := range append(files[kind], manifestName) {
		h, e := r.Next()
		if e != nil || h.Typeflag != tar.TypeReg || h.Name != n || h.Size <= 0 || h.Size > limit || len(h.PAXRecords) != 0 {
			return nil, invalid
		}
		b, e := io.ReadAll(r)
		if e != nil {
			return nil, invalid
		}
		if n == manifestName {
			if access.Decode(b, &m) != nil || m.Format != "anb-v4/1" || m.Kind != kind || m.Created.IsZero() || len(m.SHA256) != len(s) {
				return nil, invalid
			}
		} else {
			s[n] = b
		}
	}
	if _, e := r.Next(); e != io.EOF || buf.Len() != 0 {
		return nil, invalid
	}
	for n, b := range s {
		if m.SHA256[n] != access.Digest(b) {
			return nil, invalid
		}
	}
	// Require the canonical tar footer as tar.Reader also accepts a missing footer.
	if len(raw) < 1024 || !bytes.Equal(raw[len(raw)-1024:], make([]byte, 1024)) {
		return nil, invalid
	}
	return s, validate(kind, s)
}

// Buffer until age authenticates the complete stream. Never write a partial restore.
func decrypt(args []string) ([]byte, error) {
	cmd := exec.Command("age", append([]string{"-d"}, args...)...)
	cmd.Stdin = os.Stdin
	cmd.Stderr = os.Stderr
	pipe, e := cmd.StdoutPipe()
	if e != nil {
		return nil, e
	}
	if e = cmd.Start(); e != nil {
		return nil, e
	}
	b, e := io.ReadAll(io.LimitReader(pipe, limit+1))
	if e != nil || len(b) > limit {
		cmd.Process.Kill()
		cmd.Wait()
		return nil, invalid
	}
	if cmd.Wait() != nil {
		return nil, errors.New("age authentication failed")
	}
	return b, nil
}

func install(s snapshot, dir string, volume bool) error {
	if volume {
		entries, e := os.ReadDir(dir)
		if e != nil || len(entries) != 0 {
			return errors.New("destination must be empty")
		}
		if e = os.Chmod(dir, 0700); e != nil {
			return e
		}
	} else if e := os.Mkdir(dir, 0700); e != nil {
		return e
	}
	for n, b := range s {
		f, e := os.OpenFile(filepath.Join(dir, n), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if e != nil {
			return e
		}
		_, e = f.Write(b)
		if e == nil {
			e = f.Sync()
		}
		if e == nil && volume {
			e = f.Chown(65532, 65532)
		}
		ce := f.Close()
		if e != nil {
			return e
		}
		if ce != nil {
			return ce
		}
	}
	if volume {
		return os.Chown(dir, 65532, 65532)
	}
	return nil
}

func run(a []string) error {
	if len(a) < 2 || len(files[a[1]]) == 0 {
		return invalid
	}
	kind := a[1]
	switch a[0] {
	case "pack", "pack-live":
		if st, e := os.Stdout.Stat(); len(a) != 3 || e != nil || st.Mode()&os.ModeCharDevice != 0 {
			return invalid
		}
		s, e := readSnapshot(kind, a[2], a[0] == "pack-live")
		if e != nil {
			return e
		}
		return pack(os.Stdout, kind, s)
	case "volume":
		if kind != "bob" {
			return invalid
		}
		raw, e := io.ReadAll(io.LimitReader(os.Stdin, limit+1))
		if e != nil || len(raw) > limit {
			return invalid
		}
		s, e := unpack(kind, raw)
		if e != nil {
			return e
		}
		return install(s, "/state", true)
	case "verify", "restore", "send":
		if len(a) < 3 {
			return invalid
		}
		raw, e := decrypt(a[3:])
		if e != nil {
			return e
		}
		s, e := unpack(kind, raw)
		if e != nil {
			return e
		}
		switch a[0] {
		case "verify":
			return nil
		case "restore":
			return install(s, a[2], false)
		case "send":
			st, e := os.Stdout.Stat()
			if e != nil || kind != "bob" || st.Mode()&os.ModeNamedPipe == 0 {
				return invalid
			}
			_, e = os.Stdout.Write(raw)
			return e
		}
	}
	return invalid
}

func main() {
	if len(os.Args) == 2 && os.Args[1] == "version" {
		version.Print(os.Stdout, "anb-codec")
		return
	}
	if e := run(os.Args[1:]); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
