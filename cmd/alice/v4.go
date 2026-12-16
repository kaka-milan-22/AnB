//go:build !anb_v3_test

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
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"

	"github.com/kaka-milan-22/AnB/v4/internal/access"
	"github.com/kaka-milan-22/AnB/v4/internal/ca"
	"github.com/kaka-milan-22/AnB/v4/internal/hardware"
	"github.com/kaka-milan-22/AnB/v4/internal/keyname"
	"github.com/kaka-milan-22/AnB/v4/internal/mtls"
	"github.com/kaka-milan-22/AnB/v4/internal/pwgen"
	"github.com/kaka-milan-22/AnB/v4/internal/statefile"
	"github.com/kaka-milan-22/AnB/v4/internal/term"
	"github.com/kaka-milan-22/AnB/v4/internal/version"
)

const help4 = `alice [--profile agent|human|NAME] COMMAND       AnB protocol v4
ANB_PROFILE selects credentials only (default agent -> agent-default).
  identity enroll --role agent|human --name NAME --bob HOST:PORT --ca FILE [--label LABEL] [--provider secure-enclave|cryptokit]
  identity list | identity current | identity inspect | doctor | approval status
  status | list | has KEY | get KEY | audit | policy check | gen
  set KEY (--stdin | --from-env NAME | --generate)     create only
  approve TICKET                                      human approval for a brokered request
  exec --operation ID                                 fixed Bob capability
Human approval required:
  set KEY --force (replace only) | rm KEY | import JSON_FILE (insert only)
  get KEY --reveal (native display)
  template SRC DST | write DST [--content TEXT] | read FILE | redact | scan FILE
  shell ENV KEY /absolute/path [args...] | run ENV KEY /absolute/path [args...]
File and process exports require an isolated operator console.
Registration and revocation are protected Bob administrator operations.
No local allowlist, v3 fallback or caller-supplied ciphertext.`

func init() { runtime.LockOSThread() }
func main() {
	if e := v4(os.Args[1:]); e != nil {
		fmt.Fprintln(os.Stderr, "alice:", e)
		os.Exit(1)
	}
}

type profile struct {
	Identity   string `json:"identity"`
	Address    string `json:"address"`
	Server     string `json:"server"`
	Label      string `json:"label,omitempty"`
	Provider   string `json:"provider,omitempty"`
	SealedHash string `json:"sealed_sha256,omitempty"`
}

func profiles() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".anb-v4", "profiles")
}
func isHuman(name string) bool { return name == "human" || strings.HasPrefix(name, "human-") }

// The administrator-installed profile pins the whole pair. Device-bound
// blocks stay in the operator's 0600 file, never in a public profile.
func (p profile) validProvider(human bool) bool {
	if !human {
		return p.Label == "" && p.Provider == "" && p.SealedHash == ""
	}
	if !access.Name(p.Label) {
		return false
	}
	switch p.Provider {
	case "", "secure-enclave":
		return p.SealedHash == ""
	case "cryptokit":
		_, err := hex.DecodeString(p.SealedHash)
		return len(p.SealedHash) == 64 && err == nil && strings.ToLower(p.SealedHash) == p.SealedHash
	}
	return false
}

func (p profile) device(name string) (*hardware.Device, error) {
	if !isHuman(name) || !access.Name(name) || !p.validProvider(true) {
		return nil, errors.New("invalid human provider")
	}
	if p.Provider != "cryptokit" {
		return hardware.Open(p.Label, false)
	}
	if !hardware.CryptoKitEnabled {
		return nil, hardware.ErrNoCryptoKit
	}
	data, e := readSealed(filepath.Join(profiles(), name, "cryptokit.sealed"), p.SealedHash)
	if e != nil {
		return nil, e
	}
	return hardware.RestoreCryptoKit(data)
}

func readSealed(path, pin string) ([]byte, error) {
	f, e := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return nil, errors.New("expected operator-owned 0600 CryptoKit state")
	}
	const limit = 64 << 10
	b, e := io.ReadAll(io.LimitReader(f, limit+1))
	if e != nil || len(b) == 0 || len(b) > limit || access.Digest(b) != pin {
		return nil, errors.New("CryptoKit state failed profile pin check")
	}
	return b, nil
}

func config(name string) (profile, *tls.Config, access.Provider, error) {
	var p profile
	bad := errors.New("invalid or unenrolled v4 profile")
	dir := filepath.Join(profiles(), name)
	if isHuman(name) {
		dir = filepath.Join("/Library/AnB/profiles", name)
	}
	read := func(n string) ([]byte, error) {
		path := filepath.Join(dir, n)
		if isHuman(name) {
			for a := path; a != "/"; a = filepath.Dir(a) {
				st, e := os.Lstat(a)
				if e != nil || st.Sys().(*syscall.Stat_t).Uid != 0 || st.Mode()&os.ModeSymlink != 0 || st.Mode().Perm()&0022 != 0 {
					return nil, errors.New("human profile must be administrator protected")
				}
			}
		}
		return os.ReadFile(path)
	}
	b, e := read("profile.json")
	if e != nil {
		return p, nil, nil, e
	}
	if access.Decode(b, &p) != nil || !access.Name(p.Identity) || p.Address == "" || p.Server == "" || !p.validProvider(isHuman(name)) {
		return p, nil, nil, bad
	}
	roots, e := read("ca.crt")
	if e != nil {
		return p, nil, nil, e
	}
	cert, e := read("client.crt")
	if e != nil {
		return p, nil, nil, e
	}
	blk, _ := pem.Decode(cert)
	if blk == nil {
		return p, nil, nil, bad
	}
	leaf, e := x509.ParseCertificate(blk.Bytes)
	if e != nil || leaf.Subject.CommonName != p.Identity {
		return p, nil, nil, bad
	}
	if isHuman(name) {
		device, e := p.device(name)
		if e != nil {
			return p, nil, nil, e
		}
		cfg, e := mtls.SignerClient(leaf, device.TLS(), roots, p.Server)
		return p, cfg, device, e
	}
	key, e := read("client.key")
	if e != nil {
		return p, nil, nil, e
	}
	cfg, e := mtls.ClientConfig(cert, key, roots, p.Server)
	return p, cfg, nil, e
}
func enroll(profileName string, args []string) error {
	fs := flag.NewFlagSet("identity enroll", flag.ContinueOnError)
	role := fs.String("role", "agent", "agent or human")
	name := fs.String("name", "agent-default", "certificate CN")
	label := fs.String("label", "", "new hardware key label")
	provider := fs.String("provider", "secure-enclave", "human provider")
	addr := fs.String("bob", "", "host:port")
	server := fs.String("server-name", "localhost", "Bob SAN")
	trust := fs.String("ca", "", "trusted CA certificate")
	if e := fs.Parse(args); e != nil {
		return e
	}
	human := *role == "human"
	if fs.NArg() != 0 || !access.Name(*name) || *addr == "" || *server == "" || (*provider != "secure-enclave" && !(human && *provider == "cryptokit")) || human != isHuman(profileName) || (!human && (*role != "agent" || *label != "")) {
		return errors.New(help4)
	}
	if *provider == "cryptokit" && !hardware.CryptoKitEnabled {
		return hardware.ErrNoCryptoKit
	}
	roots, e := os.ReadFile(*trust)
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
	var csr, key []byte
	cfg := profile{Identity: *name, Address: *addr, Server: *server}
	if human {
		if *label == "" {
			*label = *name
		}
		if !access.Name(*label) {
			return errors.New("invalid hardware label")
		}
		cfg.Label = *label
		var d *hardware.Device
		var sealed []byte
		if *provider == "cryptokit" {
			cfg.Provider = *provider
			d, sealed, e = hardware.CreateCryptoKit(*label)
			cfg.SealedHash = access.Digest(sealed)
		} else {
			d, e = hardware.Open(*label, true)
		}
		if e != nil {
			return e
		}
		der, e := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: *name}}, d.TLS())
		if e != nil {
			return e
		}
		csr = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
		ap, e := d.ApprovalPublic()
		if e != nil {
			return e
		}
		spki, e := x509.MarshalPKIXPublicKey(d.TLS().Public())
		if e != nil {
			return e
		}
		summary := fmt.Sprintf("Identity %s\nTLS SPKI SHA-256 %s\nApproval public key %s\nCA SHA-256 %s", *name, access.Digest(spki), hex.EncodeToString(ap), access.Digest(root.Raw))
		if cfg.Provider == "cryptokit" {
			summary += "\nProvider cryptokit\nSealed pair SHA-256 " + cfg.SealedHash
		}
		if e = hardware.Display("AnB — Verify on the administrator console", summary); e != nil {
			return e
		}
		if cfg.Provider == "cryptokit" {
			if e = statefile.Write(filepath.Join(dir, "cryptokit.sealed"), sealed, 0600); e != nil {
				return e
			}
		}
		fmt.Println(summary)
	} else {
		csr, key, e = ca.GenerateCSR(*name)
		if e != nil {
			return e
		}
		if e = statefile.Write(filepath.Join(dir, "client.key"), key, 0600); e != nil {
			return e
		}
	}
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

func v4(args []string) error {
	name := os.Getenv("ANB_PROFILE")
	if len(args) >= 2 && args[0] == "--profile" {
		name = args[1]
		args = args[2:]
	}
	if name == "" || name == "agent" {
		name = "agent-default"
	}
	if !access.Name(name) {
		return errors.New("invalid profile")
	}
	if len(args) == 0 {
		fmt.Println(help4)
		return nil
	}
	cmd, a := args[0], args[1:]
	switch cmd {
	case "--help", "-h", "help":
		fmt.Println(help4)
		return nil
	case "version", "-V", "--version":
		version.Print(os.Stdout, "alice")
		return nil
	case "gen":
		return cmdGen(a)
	case "identity":
		if len(a) == 0 {
			return errors.New(help4)
		}
		switch a[0] {
		case "enroll":
			return enroll(name, a[1:])
		case "list":
			for _, d := range []string{profiles(), "/Library/AnB/profiles"} {
				dirs, _ := os.ReadDir(d)
				for _, x := range dirs {
					if x.IsDir() && access.Name(x.Name()) {
						fmt.Println(d, x.Name())
					}
				}
			}
			return nil
		case "inspect", "current":
			cmd = "status"
			a = nil
		case "revoke":
			return errors.New("use bob revoke ID at the protected administrator console")
		default:
			return errors.New(help4)
		}
	case "doctor", "approval":
		if cmd == "approval" && (len(a) != 1 || a[0] != "status") {
			return errors.New(help4)
		}
		fmt.Printf("Touch ID hardware capability: %t; experimental CryptoKit build: %t\n", hardware.Available(), hardware.CryptoKitEnabled)
		cmd = "status"
		a = nil
	case "policy":
		if len(a) != 1 || a[0] != "check" {
			return errors.New(help4)
		}
		cmd = "status"
		a = nil
	}
	r, e := operation(cmd, a)
	if e != nil {
		return e
	}
	p, cfg, provider, e := config(name)
	if e != nil {
		return e
	}
	out, e := access.Call(p.Address, cfg, r, provider)
	if e != nil {
		return e
	}
	if out.Identity != p.Identity || out.Role == "human" && provider == nil {
		return errors.New("profile mismatch")
	}
	switch r.Op {
	case "reveal":
		return hardware.Display("AnB — "+r.Key, out.Plaintext)
	case "template", "write":
		return atomicWriteFile(r.Target, []byte(out.Plaintext), 0600)
	case "shell", "run":
		return syscall.Exec(r.Args[1], r.Args[1:], []string{"PATH=/usr/bin:/bin", r.Args[0] + "=" + out.Plaintext})
	case "read", "redact", "scan":
		fmt.Print(out.Plaintext)
		return nil
	default:
		out.Plaintext = ""
		b, e := json.Marshal(out)
		if e != nil {
			return e
		}
		fmt.Println(string(b))
		return nil
	}
}

func operation(cmd string, a []string) (access.Request, error) {
	r := access.Request{Version: access.Version, Op: cmd}
	bad := errors.New(help4)
	switch cmd {
	case "list", "audit", "status":
		if len(a) > 1 || len(a) == 1 && a[0] != "--json" {
			return r, bad
		}
	case "get", "has", "rm":
		if len(a) < 1 || len(a) > 2 {
			return r, bad
		}
		r.Key = keyname.Canonical(a[0])
		if cmd == "get" {
			r.Op = "metadata"
			if len(a) == 2 && a[1] == "--reveal" {
				r.Op = "reveal"
				requireExportTTY("alice get --reveal")
			} else if len(a) == 2 && a[1] != "--json" {
				return r, bad
			}
		} else if len(a) != 1 {
			return r, bad
		} else if cmd == "rm" {
			r.Op = "delete"
		}
	case "set":
		fs := newFS("set")
		stdin := fs.Bool("stdin", false, "read stdin")
		env := fs.String("from-env", "", "environment name")
		gen := fs.Bool("generate", false, "generate password")
		overwrite := fs.Bool("force", false, "approved replacement")
		keys := parse(fs, a)
		if len(keys) != 1 {
			return r, bad
		}
		r.Op = "create"
		if *overwrite {
			r.Op = "overwrite"
		}
		r.Key = keyname.Canonical(keys[0])
		switch {
		case *stdin && !*gen && *env == "":
			b, e := io.ReadAll(io.LimitReader(os.Stdin, 65538))
			if e != nil {
				return r, e
			}
			r.Value = strings.TrimSuffix(string(b), "\n")
		case *gen && !*stdin && *env == "":
			v, e := pwgen.Generate(pwgen.Full, 32)
			if e != nil {
				return r, e
			}
			r.Value = v
		case *env != "" && !*stdin && !*gen:
			r.Value = os.Getenv(*env)
		case !*stdin && !*gen && *env == "" && term.StdinIsTTY():
			v, e := term.ReadNewPassword("New secret: ")
			if e != nil {
				return r, e
			}
			r.Value = v
		default:
			return r, bad
		}
	case "approve":
		if len(a) != 1 {
			return r, bad
		}
		r.Ticket = a[0]
	case "exec":
		if len(a) != 2 || a[0] != "--operation" {
			return r, bad
		}
		r.Executor = a[1]
	case "shell", "run":
		requireExportTTY("alice " + cmd)
		if len(a) < 3 {
			return r, bad
		}
		r.Key = keyname.Canonical(a[1])
		r.Args = append([]string{a[0]}, a[2:]...)
	case "write", "template":
		requireExportTTY("alice " + cmd)
		if len(a) == 0 {
			return r, bad
		}
		dst := a[0]
		switch {
		case cmd == "template" && len(a) == 2:
			b, e := os.ReadFile(a[0])
			if e != nil {
				return r, e
			}
			r.Value = string(b)
			dst = a[1]
		case cmd == "write" && len(a) == 1:
			b, e := io.ReadAll(io.LimitReader(os.Stdin, 1<<20))
			if e != nil {
				return r, e
			}
			r.Value = string(b)
		case cmd == "write" && len(a) == 3 && a[1] == "--content":
			r.Value = a[2]
		default:
			return r, bad
		}
		path, e := filepath.Abs(dst)
		if e != nil {
			return r, e
		}
		r.Target = path
	case "read", "scan", "import", "redact":
		var b []byte
		var e error
		if cmd == "redact" && len(a) == 0 {
			b, e = io.ReadAll(io.LimitReader(os.Stdin, 1<<20))
		} else if len(a) == 1 {
			b, e = os.ReadFile(a[0])
		} else {
			return r, bad
		}
		if e != nil {
			return r, e
		}
		if cmd == "import" {
			if access.Decode(b, &r.Values) != nil {
				return r, errors.New("expected key/value JSON")
			}
		} else {
			r.Value = string(b)
		}
	default:
		return r, bad
	}
	return r, nil
}
