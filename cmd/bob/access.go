package main

import (
	"crypto/x509"
	"encoding/hex"
	"encoding/json/v2"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"github.com/kaka-milan-22/AnB/v4/internal/access"
	"github.com/kaka-milan-22/AnB/v4/internal/aclrules"
	"github.com/kaka-milan-22/AnB/v4/internal/ca"
	"github.com/kaka-milan-22/AnB/v4/internal/crypto"
	"github.com/kaka-milan-22/AnB/v4/internal/keystore"
	"github.com/kaka-milan-22/AnB/v4/internal/localvault"
	"github.com/kaka-milan-22/AnB/v4/internal/term"
)

// Administrative operations are deliberately absent from the network protocol.
// Run from a protected console with a separate OS identity and offline credentials.
func operator(dir, action string) error {
	if !term.StdinIsTTY() || !term.StdoutIsTTY() || !term.IsTTY(os.Stderr) {
		return errors.New("protected administrator console required")
	}
	b, e := readFile(dir, "envelope.json")
	if e != nil {
		return e
	}
	env, e := crypto.LoadEnvelopeFile(b)
	if e != nil {
		return e
	}
	pw, e := term.ReadPassword("Administrator master password: ")
	if e != nil {
		return e
	}
	cur := env.FindKey(env.Current)
	if cur == nil {
		return errors.New("missing current key")
	}
	key, e := crypto.Unwrap(cur, pw)
	if e != nil {
		return e
	}
	crypto.Wipe(key)
	ok, e := term.Confirm(action, false)
	if e != nil || !ok {
		return errors.New("administrative action cancelled")
	}
	return nil
}

func cmdAccess(kind string, args []string) error {
	fs := newFlags(kind)
	dir := fs.String("dir", "", "protected Bob directory")
	pin := fs.String("spki", "", "independently verified SHA-256 of human TLS SPKI")
	out := fs.String("out", "", "certificate output")
	pos := parse(fs, args)
	d := bobDir(*dir)
	if len(pos) != 1 {
		return fmt.Errorf("bob %s requires one input", kind)
	}
	if kind == "review-rules" {
		rules, e := aclrules.LoadFile(pos[0])
		if e != nil {
			return errors.New("invalid v3 rules file")
		}
		for _, rule := range rules {
			fmt.Printf("line=%d env_count=%d any_env=%t decision=DENY requires_manual_mapping=true\n", rule.LineNo, len(rule.EnvAllow), rule.EnvAny)
		}
		return nil
	}
	if kind == "revoke" || kind == "policy-apply" {
		var e error
		var b []byte
		if kind == "revoke" {
			p, e := access.Load(d)
			if e != nil {
				return e
			}
			id, ok := p.Identities[pos[0]]
			if !ok {
				return errors.New("unknown identity")
			}
			delete(p.Identities, pos[0])
			p.Revoked = append(p.Revoked, id.Fingerprint)
			p.Revision++
			b, e = json.Marshal(p, json.Deterministic(true))
			if e != nil {
				return e
			}
		} else {
			b, e = os.ReadFile(pos[0])
			if e != nil {
				return e
			}
		}
		p, e := access.Parse(b)
		if e != nil {
			return e
		}
		display, _ := json.Marshal(p, json.Deterministic(true))
		fmt.Fprintf(os.Stderr, "Review trusted policy and both human keys out of band:\n%s\n", display)
		if e = operator(d, fmt.Sprintf("Install revision %d (%s)?", p.Revision, access.Digest(b))); e != nil {
			return e
		}
		lock, e := access.Lock(d, true)
		if e != nil {
			return e
		}
		defer lock.Close()
		return access.Apply(d, b)
	}
	if kind == "migrate-v4" {
		lock, e := lockState(d)
		if e != nil {
			return e
		}
		defer lock.Close()
		if exists(d, "vault.json") {
			return errors.New("destination already exists")
		}
		env, pass, e := loadAndUnwrapEnvelope(d, "Migration master password: ")
		if e != nil {
			return e
		}
		keys, e := unwrapAll(env, pass)
		if e != nil {
			return e
		}
		store := keystore.New(nil)
		store.HoldMulti(keys, env.Current, 0)
		defer store.Zeroize()
		for _, k := range keys {
			crypto.Wipe(k)
		}
		src := localvault.Open(pos[0])
		b, e := os.ReadFile(src.VaultPath())
		if e != nil {
			return e
		}
		tmp, e := os.MkdirTemp(d, ".stage-")
		if e != nil {
			return e
		}
		defer os.RemoveAll(tmp)
		if e = writeFile(tmp, "vault.json", b, 0600); e != nil {
			return e
		}
		if e = access.CheckVault(localvault.Open(tmp), store); e != nil {
			return e
		}
		fmt.Printf("Authenticated vault SHA-256 %s\n", access.Digest(b))
		return os.Link(filepath.Join(tmp, "vault.json"), filepath.Join(d, "vault.json"))
	}
	b, e := os.ReadFile(pos[0])
	if e != nil {
		return e
	}
	switch kind {
	case "policy-check":
		_, e = access.Parse(b)
		return e
	case "inspect":
		blk, _ := pem.Decode(b)
		if blk == nil {
			return errors.New("certificate required")
		}
		c, e := x509.ParseCertificate(blk.Bytes)
		if e != nil {
			return e
		}
		fmt.Printf("CN=%q sha256=%s spki_sha256=%s expires=%s\n", c.Subject.CommonName, access.Digest(c.Raw), access.Digest(c.RawSubjectPublicKeyInfo), c.NotAfter.UTC())
		return nil
	case "sign-human":
		raw, e := hex.DecodeString(*pin)
		if e != nil || len(raw) != 32 || *out == "" {
			return errors.New("supply --spki and --out")
		}
		caCert, e := readFile(d, "ca.crt")
		if e != nil {
			return e
		}
		caKey, e := readFile(d, "ca.key")
		if e != nil {
			return e
		}
		authority, e := ca.LoadCA(caCert, caKey)
		if e != nil {
			return e
		}
		if e = operator(d, "Verified Secure Enclave enrollment and independent SPKI "+*pin+"?"); e != nil {
			return e
		}
		cert, e := authority.SignHuman(b, [32]byte(raw), 90*24*time.Hour)
		if e != nil {
			return e
		}
		return writeOrStdout(out, cert)
	}
	return errors.New("unknown administration command")
}

// These checks catch common deployment mistakes. OS isolation (including
// parent directories, ACLs and the service manager) is still a prerequisite.
func checkServiceDir(dir string, agentUID int) error {
	if (runtime.GOOS == "darwin" && agentUID < 0) || agentUID == os.Geteuid() {
		return errors.New("use a separate service account and specify the workstation --agent-uid")
	}
	if _, err := os.Lstat(filepath.Join(dir, "ca.key")); !os.IsNotExist(err) {
		return errors.New("keep the CA signing key offline, outside the service directory")
	}
	for _, n := range []string{"", "vault.json", "envelope.json", "server.key", "ca.crt", "server.crt", "policy.json", "policy.sha256"} {
		info, e := os.Lstat(filepath.Join(dir, n))
		if e != nil {
			return e
		}
		if n == "" && !info.IsDir() || n != "" && !info.Mode().IsRegular() || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) || info.Mode().Perm()&0022 != 0 || n == "" && info.Mode().Perm()&0077 != 0 {
			return fmt.Errorf("unsafe ownership, permissions or type: %s", filepath.Join(dir, n))
		}
	}
	return nil
}
