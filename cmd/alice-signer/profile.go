package main

import (
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json/v2"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strings"

	"github.com/kaka-milan-22/AnB/v5/internal/access"
	"github.com/kaka-milan-22/AnB/v5/internal/approval"
	"github.com/kaka-milan-22/AnB/v5/internal/ca"
	"github.com/kaka-milan-22/AnB/v5/internal/hardware"
	"github.com/kaka-milan-22/AnB/v5/internal/mtls"
	"github.com/kaka-milan-22/AnB/v5/internal/signeripc"
	"github.com/kaka-milan-22/AnB/v5/internal/statefile"
)

type profile struct {
	Version    int           `json:"version"`
	Identity   string        `json:"identity"`
	Address    string        `json:"address"`
	Server     string        `json:"server"`
	Label      string        `json:"label,omitempty"`
	Provider   string        `json:"provider,omitempty"`
	Mode       approval.Mode `json:"approval_mode,omitempty"`
	SealedHash string        `json:"sealed_sha256,omitempty"`
}

func profiles() string {
	u, e := user.Current()
	if e != nil || !filepath.IsAbs(u.HomeDir) {
		return ""
	}
	return filepath.Join(u.HomeDir, ".anb-v4", "profiles")
}

// Only the administrator-installed profile supplies the Keychain item pin.
func (p profile) validProvider() bool {
	if p.Version != access.Version || !access.Name(p.Label) || p.Provider != hardware.StorageProvider() || !p.Mode.Stored().Valid() {
		return false
	}
	_, err := hex.DecodeString(p.SealedHash)
	return len(p.SealedHash) == 64 && err == nil && strings.ToLower(p.SealedHash) == p.SealedHash
}

func config(name string) (profile, *tls.Config, *hardware.Device, error) {
	var p profile
	bad := errProfile
	if !access.Name(name) {
		return p, nil, nil, bad
	}
	dir := filepath.Join(signeripc.Base, "profiles", name)
	if signeripc.ProtectedDir(filepath.Dir(dir)) != nil {
		return p, nil, nil, bad
	}
	if _, e := os.Lstat(dir); errors.Is(e, os.ErrNotExist) {
		return p, nil, nil, errNoProfile
	}
	if signeripc.Protected(filepath.Join(dir, "profile.json"), filepath.Join(dir, "ca.crt"), filepath.Join(dir, "client.crt")) != nil {
		return p, nil, nil, bad
	}
	read := func(n string) ([]byte, error) { return os.ReadFile(filepath.Join(dir, n)) }
	b, e := read("profile.json")
	if e != nil {
		return p, nil, nil, bad
	}
	if access.Decode(b, &p) != nil || !access.Name(p.Identity) || !safeField(p.Address) || !safeField(p.Server) || !p.validProvider() {
		return p, nil, nil, bad
	}
	roots, e := read("ca.crt")
	if e != nil {
		return p, nil, nil, bad
	}
	cert, e := read("client.crt")
	if e != nil {
		return p, nil, nil, bad
	}
	blk, _ := pem.Decode(cert)
	if blk == nil {
		return p, nil, nil, bad
	}
	leaf, e := x509.ParseCertificate(blk.Bytes)
	if e != nil || !ca.OperatorLeaf(leaf) || leaf.Subject.CommonName != p.Identity {
		return p, nil, nil, bad
	}
	device, e := hardware.Native().LoadDevice(p.SealedHash, name, p.Mode.Stored())
	if errors.Is(e, hardware.ErrModeMismatch) {
		return p, nil, nil, errProfile
	}
	if e != nil {
		return p, nil, nil, errKeychain
	}
	cfg, e := mtls.SignerClient(leaf, device.TLS(), roots, p.Server)
	if e != nil {
		return p, nil, nil, bad
	}
	return p, cfg, device, nil
}

func enroll(profileName string, args []string) error {
	if !access.Name(profileName) || profiles() == "" || !exportTTY() {
		return errProfile
	}
	opts, e := signeripc.ParseEnrollment(args)
	if e != nil {
		return e
	}
	if !safeField(opts.Address) || !safeField(opts.Server) {
		return errProfile
	}
	provider := hardware.Native()
	if e = provider.CheckApproval(opts.Mode); e != nil {
		return e
	}
	roots, e := os.ReadFile(opts.CA)
	if e != nil {
		return e
	}
	blk, _ := pem.Decode(roots)
	if blk == nil {
		return errors.New("invalid CA")
	}
	root, e := x509.ParseCertificate(blk.Bytes)
	if e != nil || !root.IsCA || ca.CheckCertificate(root) != nil || root.CheckSignatureFrom(root) != nil {
		return errors.New("invalid AnB CA")
	}
	dir := filepath.Join(profiles(), profileName)
	if e = os.MkdirAll(profiles(), 0700); e != nil {
		return e
	}
	if e = os.Mkdir(dir, 0700); e != nil {
		return e
	}
	cfg := profile{Version: access.Version, Provider: hardware.StorageProvider(), Identity: opts.Name, Address: opts.Address, Server: opts.Server, Label: opts.Label, Mode: opts.Mode}
	d, pin, e := provider.Enroll(opts.Label, opts.Mode)
	cfg.SealedHash = pin
	if e != nil {
		// No staged files yet. Only remove this enrollment's empty directory.
		_ = os.Remove(dir)
		return e
	}
	der, e := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: opts.Name}}, d.TLS())
	if e != nil {
		return e
	}
	csr := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
	ap, e := d.ApprovalPublic()
	if e != nil {
		return e
	}
	spki, e := x509.MarshalPKIXPublicKey(d.TLS().Public())
	if e != nil {
		return e
	}
	summary := fmt.Sprintf("Identity %s\nApproval mode %s\nTLS SPKI SHA-256 %s\nApproval public key %s\nCA SHA-256 %s", cfg.Identity, cfg.Mode, access.Digest(spki), hex.EncodeToString(ap), access.Digest(root.Raw))
	summary += "\nBob " + cfg.Address + "\nServer " + cfg.Server + "\nProvider " + cfg.Provider + "\nSealed pair SHA-256 " + cfg.SealedHash
	if e = hardware.Display("AnB — Verify on the administrator console", summary); e != nil {
		return e
	}
	fmt.Println(summary)
	b, e := json.Marshal(cfg)
	if e != nil {
		return e
	}
	for n, data := range map[string][]byte{"profile.json": b, "client.csr": csr, "ca.crt": roots} {
		if e = statefile.Write(filepath.Join(dir, n), data, 0600); e != nil {
			return e
		}
	}
	fmt.Println("Staged CSR only. Administrator registration required:", dir)
	return nil
}
