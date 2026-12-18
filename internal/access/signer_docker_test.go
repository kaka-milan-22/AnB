//go:build anb_docker_test && darwin && arm64

package access

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kaka-milan-22/AnB/v5/internal/ca"
	"github.com/kaka-milan-22/AnB/v5/internal/keystore"
	"github.com/kaka-milan-22/AnB/v5/internal/localvault"
	"github.com/kaka-milan-22/AnB/v5/internal/mtls"
)

func TestSplitDocker(t *testing.T) {
	base := os.Getenv("ANB_SPLIT_FIXTURE")
	if base == "" {
		t.Skip("run scripts/signer-acceptance/check.py")
	}
	if !strings.HasPrefix(base, "/private/tmp/anb-split-") || filepath.Dir(base) != "/private/tmp" {
		t.Fatal("fixture root")
	}
	read := func(name string) []byte { b, e := os.ReadFile(filepath.Join(base, name)); must(t, e); return b }
	h := &rig{p: &Policy{Version: Version, Revision: 2, Default: "deny", TTL: 30, Identities: map[string]Identity{}, Executors: map[string]Executor{}}}
	store := keystore.New(nil)
	store.Hold(make([]byte, 32), 0)
	defer store.Zeroize()
	h.s = &Service{vault: localvault.Open(t.TempDir())}
	data, e := h.s.vault.Load()
	must(t, e)
	packed, e := store.Encrypt("dev.hidden", []byte("synthetic-value"))
	must(t, e)
	data.Set("dev.hidden", localvault.SecretEntry{Value: packed})
	must(t, h.s.vault.Save(data))
	authority, e := ca.NewCA("split-test", time.Hour)
	must(t, e)
	h.roots = authority.CertPEM
	sc, sk, e := authority.IssueServer([]string{"localhost"}, time.Hour)
	must(t, e)
	h.server, e = mtls.ServerConfig(sc, sk, h.roots)
	must(t, e)
	csr := read("fixture.csr")
	block, _ := pem.Decode(csr)
	req, e := x509.ParseCertificateRequest(block.Bytes)
	must(t, e)
	leaf, e := authority.SignOperator(csr, sha256.Sum256(req.RawSubjectPublicKeyInfo), time.Hour)
	must(t, e)
	cert, _ := pem.Decode(leaf)
	parsed, e := x509.ParseCertificate(cert.Bytes)
	must(t, e)
	id := pins(parsed, Role)
	id.Approval = string(read("approval"))
	h.p.Identities["operator"] = id

	dir := filepath.Join(base, "profiles", "test")
	must(t, os.MkdirAll(dir, 0700))
	write := func(n string, b []byte) { must(t, os.WriteFile(filepath.Join(dir, n), b, 0600)) }
	write("ca.crt", h.roots)
	write("client.crt", leaf)
	testBobDocker(t, h, func(t *testing.T, addr string) {
		write("profile.json", encode(t, map[string]any{"version": Version, "identity": "operator", "address": addr, "server": "localhost", "label": "fixture", "provider": "cryptokit-local-acl", "sealed_sha256": string(read("pin"))}))
		sha := Digest(read("bin/alice-signer"))
		var times []time.Duration
		for phase, cli := range []string{"A", "B", "A"} {
			if cli == "B" {
				build := exec.Command("uv", "run", "--no-project", "python", "scripts/signer-acceptance/check.py", "B", base)
				build.Dir = "../.."
				build.Stdout = os.Stdout
				build.Stderr = os.Stderr
				must(t, build.Run())
			}
			if phase > 0 {
				args := []string{"cli", filepath.Join(base, cli), Digest(read(cli))}
				if phase == 2 {
					args = []string{"rollback", Digest(read(cli))}
				}
				must(t, exec.Command(filepath.Join(base, "install.sh"), args...).Run())
			}
			if strings.TrimSpace(string(read("cli.sha256"))) != Digest(read(cli)) {
				t.Fatal("CLI manifest mismatch")
			}
			must(t, exec.Command(filepath.Join(base, "bin/alice"), "doctor", "--installation").Run())
			run := func(ok bool, args ...string) []byte {
				cmd := exec.Command(filepath.Join(base, "bin/alice"), append([]string{"--profile", "test"}, args...)...)
				cmd.Env = []string{"PATH=/invalid", "ANB_SIGNER=/invalid", "ANB_PROFILE=prod"}
				start := time.Now()
				out, e := cmd.CombinedOutput()
				if args[0] == "status" {
					times = append(times, time.Since(start))
				}
				if (e == nil) != ok || bytes.Contains(out, []byte("synthetic-value")) {
					for _, marker := range []string{"untrusted", "stopped", "invalid", "unavailable", "refused", "denied", "unknown"} {
						if bytes.Contains(out, []byte(marker)) {
							t.Log(marker)
						}
					}
					t.Fatalf("%s %s: unexpected result (%v)", cli, args[0], e)
				}
				return out
			}
			for range 3 {
				var result Response
				must(t, Decode(run(true, "status"), &result))
				if result.Fingerprint != id.Fingerprint || result.Revision != 2 || result.Version != Version || result.Identity != "operator" || result.Status != "ok" {
					t.Fatal("identity drift")
				}
			}
			run(true, "policy", "check")
			if !bytes.Contains(run(true, "doctor"), []byte("Secure Enclave: true")) {
				t.Fatal("hardware capability")
			}
			if len(run(true, "list")) != 0 {
				t.Fatal("expected an empty default namespace")
			}
			if string(run(true, "list", "-a")) != "dev.hidden\n" {
				t.Fatal("unexpected all-namespace listing")
			}
			var listed Response
			must(t, Decode(run(true, "list", "--all", "--json"), &listed))
			if len(listed.Entries) != 1 || listed.Entries[0].Key != "dev.hidden" {
				t.Fatal("invalid list JSON")
			}
			run(true, "has", "dev.hidden")
			run(true, "get", "dev.hidden")
			run(true, "audit")
			if !bytes.Contains(run(false, "exec", "--operation", "unknown"), []byte("executor not allowed")) {
				t.Fatal("exec bypass")
			}
			if !bytes.Contains(run(false, "set", "dev.hidden", "--generate"), []byte("key already exists")) {
				t.Fatal("duplicate create")
			}
			for _, op := range []string{"has", "get", "rm"} {
				if string(run(false, op, "dev.missing")) != "alice: key not found: dev.missing\n" {
					t.Fatalf("missing target classification for %s", op)
				}

			}
			run(false, "get", "dev.hidden", "--reveal")
			run(false, "--profile", "../prod", "list")
			if Digest(read("bin/alice-signer")) != sha {
				t.Fatal("signer changed")
			}
			t.Logf("CLI %s PASS fingerprint=%s revision=2", cli, id.Fingerprint)
		}
		t.Log("status times", times)
	}, "default")
}
