package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json/v2"
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kaka-milan-22/AnB/v5/internal/access"
	"github.com/kaka-milan-22/AnB/v5/internal/ca"
	"github.com/kaka-milan-22/AnB/v5/internal/crypto"
	"github.com/kaka-milan-22/AnB/v5/internal/keystore"
	"github.com/kaka-milan-22/AnB/v5/internal/localvault"
	"github.com/kaka-milan-22/AnB/v5/internal/mtls"
	"github.com/kaka-milan-22/AnB/v5/internal/statefile"
	"golang.org/x/sys/unix"
)

func must(t *testing.T, e error) {
	t.Helper()
	if e != nil {
		t.Fatal(e)
	}
}
func fixture(t *testing.T) map[string]snapshot {
	f, _ := withOperator(t)
	return f
}
func withOperator(t *testing.T) (map[string]snapshot, *ecdsa.PrivateKey) {
	c, e := ca.NewCA("fixture", time.Hour)
	must(t, e)
	ck, e := c.MarshalKey()
	must(t, e)
	sc, sk, e := c.IssueServer([]string{"localhost"}, time.Hour)
	must(t, e)
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, e)
	csr, e := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "test-operator"}}, key)
	must(t, e)
	spki, e := x509.MarshalPKIXPublicKey(key.Public())
	must(t, e)
	hc, e := c.SignOperator(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr}), sha256.Sum256(spki), time.Hour)
	must(t, e)
	k, e := crypto.NewMasterKey()
	must(t, e)
	env, e := crypto.Wrap(k, "fixture")
	must(t, e)
	env.ID = 1
	envelope, e := crypto.MarshalEnvelopeFile(&crypto.EnvelopeFile{Keys: []crypto.Envelope{*env}, Current: 1})
	must(t, e)
	ks := keystore.New(nil)
	ks.Hold(k, 0)
	defer ks.Zeroize()
	entries := make(map[string]localvault.SecretEntry)
	for _, name := range []string{"dev.test", "OPENAI_API_KEY", "openai_api_key", "Dev_Team.Api-Key_2"} {
		value, err := ks.Encrypt(name, []byte("synthetic-"+name))
		must(t, err)
		entries[name] = localvault.SecretEntry{KeyEpoch: 1, Value: value}
	}
	v, e := json.Marshal(localvault.Vault{Version: 1, Secrets: entries})
	must(t, e)
	p := []byte(`{"version":401,"revision":7,"default":"deny","identities":{},"executors":{},"revoked":[]}`)
	return map[string]snapshot{
		"bob":      {"ca.crt": c.CertPEM, "server.crt": sc, "server.key": sk, "envelope.json": envelope, "policy.json": p, "policy.sha256": []byte(access.Digest(p)), "vault.json": v},
		"offline":  {"ca.crt": c.CertPEM, "ca.key": ck, "envelope.json": envelope},
		"operator": {"ca.crt": c.CertPEM, "client.crt": hc, "profile.json": []byte(`{"version":401,"identity":"test-operator","server":"localhost","address":"localhost:1234","label":"fixture","provider":"cryptokit-local-acl","sealed_sha256":"` + access.Digest(v) + `"}`)},
	}, key
}
func TestArchive(t *testing.T) {
	for kind, s := range fixture(t) {
		t.Run(kind, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "original")
			must(t, install(s, dir, false))
			_, e := readDir(kind, dir)
			must(t, e)
			var buf bytes.Buffer
			must(t, pack(&buf, kind, s))
			got, e := unpack(kind, buf.Bytes())
			must(t, e)
			for n, b := range s {
				if !bytes.Equal(got[n], b) {
					t.Fatal(n)
				}
			}
			if install(got, dir, false) == nil {
				t.Fatal("overwrote existing directory")
			}
			raw := buf.Bytes()
			for _, bad := range [][]byte{raw[:len(raw)-1], append(bytes.Clone(raw), 1), bytes.Replace(raw, []byte("ca.crt"), []byte("../bad"), 1)} {
				if _, e := unpack(kind, bad); e == nil {
					t.Fatal("accepted malformed archive")
				}
			}
			raw[512] ^= 1
			if _, e := unpack(kind, raw); e == nil {
				t.Fatal("tamper accepted")
			}
			if kind == "bob" {
				lock, e := os.Open(dir)
				must(t, e)
				defer lock.Close()
				must(t, unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB))
				if _, e := readDir(kind, dir); e == nil {
					t.Fatal("writer lock ignored")
				}
				must(t, unix.Flock(int(lock.Fd()), unix.LOCK_UN))
				must(t, os.Symlink("ca.crt", filepath.Join(dir, "ca.key")))
				if _, e := readDir(kind, dir); e == nil {
					t.Fatal("CA in service directory")
				}
				s["policy.sha256"] = []byte("wrong")
				if validate(kind, s) == nil {
					t.Fatal("checkpoint mismatch")
				}
				s["policy.sha256"] = []byte(access.Digest(s["policy.json"]))
				s["vault.json"] = []byte(`{"version":1,"secrets":{"dev.test":{"value":"v2:dummy"}}}`)
				if validate(kind, s) == nil {
					t.Fatal("missing epoch")
				}
			}
		})
	}
}

// Opt-in. Use only newly generated fixture identities and anonymous volumes.
func TestCLI(t *testing.T) {
	if os.Getenv("ANB_TEST_V4_CLI") != "1" {
		t.Skip("set ANB_TEST_V4_CLI=1")
	}
	dir := t.TempDir()
	script, e := filepath.Abs("../vault.sh")
	if external := os.Getenv("ANB_TEST_PACKAGED_SCRIPT"); external != "" {
		script = external
	}
	must(t, e)
	command := func(ok bool, name string, args ...string) string {
		t.Helper()
		cmd := exec.Command(name, args...)
		b, e := cmd.CombinedOutput()
		if (e == nil) != ok {
			t.Fatalf("%s: %v: %s", name, e, b)
		}
		return strings.TrimSpace(string(b))
	}
	identity := filepath.Join(dir, "id")
	command(true, "age-keygen", "-o", identity)
	t.Setenv("ANB_AGE_RECIPIENT", command(true, "age-keygen", "-y", identity))
	t.Setenv("ANB_AGE_IDENTITY", identity)
	t.Setenv("ANB_V4_BACKUP_DIR", dir)
	t.Setenv("ANB_BACKUP_REMOTE", "") // Never contact a configured remote during fixture tests.
	other := filepath.Join(dir, "wrong")
	command(true, "age-keygen", "-o", other)
	fixtures, key := withOperator(t)
	for kind, s := range fixtures {
		if kind != "bob" {
			src := filepath.Join(dir, kind)
			must(t, install(s, src, false))
			out := filepath.Join(dir, kind+"-archive")
			command(true, script, "backup", kind, "--dir", src, "-o", out)
			archive := command(true, script, "list", "-o", out)
			raw, err := os.ReadFile(archive)
			must(t, err)
			target := src + "-restore"
			command(true, script, "restore", kind, archive, "--sha256", access.Digest(raw), "--dir", target)
			for n, b := range s {
				got, err := os.ReadFile(filepath.Join(target, n))
				must(t, err)
				if !bytes.Equal(got, b) {
					t.Fatal(n)
				}
			}
			continue
		}
		block, _ := pem.Decode(fixtures["operator"]["client.crt"])
		leaf, err := x509.ParseCertificate(block.Bytes)
		must(t, err)
		cfg, err := mtls.SignerClient(leaf, key, s["ca.crt"], "localhost")
		must(t, err)
		ap, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		must(t, err)
		pub, err := ap.PublicKey.Bytes()
		must(t, err)
		s["policy.json"] = []byte(fmt.Sprintf(`{"version":401,"revision":7,"default":"deny","identities":{"test-operator":{"role":"operator","sha256":"%s","spki_sha256":"%s","approval_key":"%x","rate_limit":5000}},"executors":{},"revoked":[]}`, access.Digest(leaf.Raw), access.Digest(leaf.RawSubjectPublicKeyInfo), pub))
		s["policy.sha256"] = []byte(access.Digest(s["policy.json"]))
		src := filepath.Join(dir, "source")
		must(t, install(s, src, false))
		command(false, script, "backup", kind, "--dir", src, "-r", "age1classic")
		command(true, script, "backup", kind, "--dir", src)
		archive := command(true, script, "list")
		data, e := os.ReadFile(archive)
		must(t, e)
		hash := access.Digest(data)
		command(true, script, "verify", kind, archive)
		command(true, script, "verify", kind, archive, "-i", other, "-i", identity)
		if !strings.Contains(command(true, "age-inspect", "--json", archive), "mlkem768x25519") {
			t.Fatal("expected PQ stanza")
		}
		command(false, script, "verify", kind, archive, "-i", other)
		command(false, script, "verify", "offline", archive)
		dest := filepath.Join(dir, "out")
		command(false, script, "restore", kind, archive, "--sha256", "bad", "--dir", dest)
		command(true, script, "restore", kind, archive, "--sha256", hash, "--dir", dest)
		command(false, script, "restore", kind, archive, "--sha256", hash, "--dir", dest)
		for n, b := range s {
			v, e := os.ReadFile(filepath.Join(dest, n))
			must(t, e)
			if !bytes.Equal(v, b) {
				t.Fatal(n)
			}
		}
		truncated := filepath.Join(dir, "truncated")
		must(t, os.WriteFile(truncated, data[:len(data)-1], 0600))
		command(false, script, "restore", kind, truncated, "--sha256", access.Digest(data[:len(data)-1]), "--dir", dest+"bad")
		if _, e := os.Stat(dest + "bad"); !os.IsNotExist(e) {
			t.Fatal("wrote before authentication")
		}
		if d := os.Getenv("ANB_V4_DOCKER"); d != "" {
			restoreVolume := func(archive, hash string) string {
				out := command(true, script, "restore", kind, archive, "--sha256", hash, "--new-volume")
				_, tail, ok := strings.Cut(out, "Quarantined volume: ")
				if !ok {
					t.Fatal(out)
				}
				vol := strings.Fields(tail)[0]
				if len(vol) != 64 || command(true, d, "volume", "inspect", "--format", `{{index .Labels "anb.restore"}}`, vol) != "quarantine" {
					t.Fatal("unexpected volume")
				}
				return vol
			}
			vol := restoreVolume(archive, hash)
			defer command(true, d, "volume", "rm", vol)
			image := os.Getenv("ANB_V4_BACKUP_IMAGE")
			if image == "" {
				t.Fatal("pin ANB_V4_BACKUP_IMAGE")
			}
			platform := command(true, d, "image", "inspect", "--format", "{{.Os}}/{{.Architecture}}", image)
			withBob := func(vol string, verify func(string)) {
				cid := command(true, d, "run", "-d", "--platform", platform, "-p", "127.0.0.1::8443", "--pull=never", "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--user", "65532:65532", "--mount", "type=volume,src="+vol+",dst=/state,volume-nocopy", "-e", "ANB_BOB_PASSWORD=fixture", image, "serve", "--dir", "/state", "--addr", ":8443")

				defer command(true, d, "container", "rm", cid)
				defer command(true, d, "stop", "-t", "3", cid)
				until := time.Now().Add(15 * time.Second)
				for !strings.Contains(command(true, d, "logs", cid), `"SERVING"`) {
					if time.Now().After(until) {
						t.Fatal("restored fixture failed to serve")
					}
					time.Sleep(200 * time.Millisecond)
				}
				verify(cid)
			}
			total := 0
			var initial localvault.Vault
			must(t, access.Decode(s["vault.json"], &initial))
			originalCount := len(initial.Secrets)
			checkVault := func(data []byte, exact int) {
				var after localvault.Vault
				must(t, access.Decode(data, &after))
				if len(after.Secrets) <= originalCount || (exact > 0 && len(after.Secrets) != exact) {
					t.Fatal("inconsistent snapshot")
				}
				for k, entry := range initial.Secrets {
					if after.Secrets[k].Value != entry.Value {
						t.Fatal("changed entry", k)
					}
				}
				for i := 0; i < len(after.Secrets)-originalCount; i++ {
					if after.Secrets[fmt.Sprintf("dev.test-%d", i)].Value == "" {
						t.Fatal("missing write")
					}
				}
			}
			withBob(vol, func(cid string) {
				start := func() string {
					return command(true, d, "container", "inspect", "--format", "{{.State.Status}} {{.State.StartedAt}}", cid)
				}
				before := start()
				t.Setenv("ANB_V4_BACKUP_IMAGE", "sha256:"+strings.Repeat("0", 64))
				command(false, script, "backup", "bob", "--container", cid)
				t.Setenv("ANB_V4_BACKUP_IMAGE", image)
				if os.Getenv("ANB_TEST_DEFAULT_PINS") == "1" {
					t.Setenv("ANB_V4_BACKUP_IMAGE", "")
				}
				command(false, script, "backup", "bob", "--volume", vol)
				command(false, script, "backup", "bob", "--container", cid, "--volume", vol)
				hot := filepath.Join(dir, "hot")
				addr := command(true, d, "port", cid, "8443/tcp")
				if !strings.HasPrefix(addr, "127.0.0.1:") {
					t.Fatal("expected loopback")
				}
				create := func(i int) error {
					_, err := access.Call(addr, cfg, access.Request{Version: access.Version, Op: "create", Key: fmt.Sprintf("dev.test-%d", i), Value: "fixture"}, nil)
					return err
				}
				must(t, create(0))
				stop := make(chan struct{})
				done := make(chan error, 1)
				go func() {
					for i := 1; ; i++ {
						select {
						case <-stop:
							done <- nil
							return
						case <-time.After(15 * time.Millisecond):
						}
						if err := create(i); err != nil {
							done <- err
							return
						}
					}
				}()
				func() {
					defer func() { close(stop); must(t, <-done) }()
					command(true, script, "backup", "bob", "--container", cid, "-o", hot)
				}()
				out, err := access.Call(addr, cfg, access.Request{Version: access.Version, Op: "list"}, nil)
				must(t, err)
				total = len(out.Entries)
				if total < originalCount+2 {
					t.Fatal("no concurrent writes")
				}
				t.Logf("source has %d entries after concurrent writes", len(out.Entries))
				a := command(true, script, "list", "-o", hot)
				raw, err := os.ReadFile(a)
				must(t, err)
				digest := access.Digest(raw)
				command(true, script, "verify", "bob", a, "--sha256", digest)
				target := filepath.Join(dir, "hot-restore")
				command(true, script, "restore", "bob", a, "--sha256", digest, "--dir", target)
				for name, want := range s {
					got, err := os.ReadFile(filepath.Join(target, name))
					must(t, err)
					if name == "vault.json" {
						checkVault(got, 0)
					} else if !bytes.Equal(want, got) {
						t.Fatal("live restore mismatch", name)
					}
				}
				restored := restoreVolume(a, digest)
				defer command(true, d, "volume", "rm", restored)
				withBob(restored, func(id string) {
					if id == cid || before != start() {
						t.Fatal("source Bob changed during live backup")
					}
					dst := command(true, d, "port", id, "8443/tcp")
					restored, err := access.Call(dst, cfg, access.Request{Version: access.Version, Op: "list"}, nil)
					must(t, err)
					if len(restored.Entries) <= originalCount || len(restored.Entries) > len(out.Entries) {
						t.Fatal("invalid snapshot size")
					}
					for k := range initial.Secrets {
						_, err := access.Call(dst, cfg, access.Request{Version: access.Version, Op: "has", Key: k}, nil)
						must(t, err)
					}
					for i := 0; i < len(restored.Entries)-originalCount; i++ {
						if _, err := access.Call(dst, cfg, access.Request{Version: access.Version, Op: "has", Key: fmt.Sprintf("dev.test-%d", i)}, nil); err != nil {
							t.Fatal("snapshot gap", i, err)
						}
					}
					t.Log("live backup restored to a second serving Bob, source uninterrupted")
				})
			})
			another := filepath.Join(dir, "docker")
			command(true, script, "backup", "bob", "--volume", vol, "-o", another)
			b := command(true, script, "list", "-o", another)
			command(true, script, "verify", "bob", b)
			raw, e := os.ReadFile(b)
			must(t, e)
			command(true, script, "restore", "bob", b, "--sha256", access.Digest(raw), "--dir", dest+"2")
			for n, want := range s {
				v, e := os.ReadFile(filepath.Join(dest+"2", n))
				must(t, e)
				if n == "vault.json" {
					checkVault(v, total)
				} else if !bytes.Equal(want, v) {
					t.Fatal(n)
				}
			}
		}
	}
}

func TestLiveSnapshot(t *testing.T) {
	s := fixture(t)["bob"]
	dir := filepath.Join(t.TempDir(), "service")
	must(t, install(s, dir, false))
	reject := func() {
		t.Helper()
		if _, err := readSnapshot("bob", dir, true); err == nil {
			t.Fatal("accepted unsafe snapshot")
		}
	}
	reject()
	owner, err := os.Open(dir)
	must(t, err)
	defer owner.Close()
	must(t, unix.Flock(int(owner.Fd()), unix.LOCK_EX))
	reject() // missing policy lock
	admin, err := access.Lock(dir, true)
	must(t, err)
	reject()
	// A short concurrent commit can complete while the backup waits.
	released := make(chan error, 1)
	go func() {
		time.Sleep(25 * time.Millisecond)
		released <- admin.Close()
	}()
	_, err = readSnapshot("bob", dir, true)
	must(t, <-released)
	must(t, err)
	normal, err := access.Lock(dir, false)
	must(t, err)
	defer normal.Close()
	if _, err := readDir("bob", dir); err == nil {
		t.Fatal("offline backup ignored live owner")
	}
	if _, err := readSnapshot("offline", dir, true); err == nil {
		t.Fatal("accepted non-Bob source")
	}
	a := s["vault.json"]
	b := append(bytes.Clone(a), bytes.Repeat([]byte(" "), 65536)...)
	done := make(chan error, 1)
	stop := make(chan struct{})
	defer func() { close(stop); must(t, <-done) }()
	go func() {
		for i := 0; ; i++ {
			select {
			case <-stop:
				done <- nil
				return
			default:
			}
			if err := statefile.Write(filepath.Join(dir, "vault.json"), [][]byte{a, b}[i%2], 0600); err != nil {
				done <- err
				return
			}
		}
	}()
	for i := 0; i < 20; i++ {
		got, err := readSnapshot("bob", dir, true)
		must(t, err)
		v := got["vault.json"]
		if !bytes.Equal(v, a) && !bytes.Equal(v, b) {
			t.Fatal("torn vault")
		}
	}
}

func TestOperatorProfile401(t *testing.T) {
	s := fixture(t)["operator"]
	original := s["profile.json"]
	must(t, validate("operator", s))
	for _, mode := range []string{`"touch-id"`, `"device-password"`, `""`, `null`, `false`, `"password"`, `"device-password","approval_mode":"touch-id"`} {
		s["profile.json"] = bytes.Replace(original, []byte("{"), []byte(`{"approval_mode":`+mode+","), 1)
		want := mode == `"touch-id"` || mode == `"device-password"`
		if (validate("operator", s) == nil) != want {
			t.Fatalf("wrong decision for %s", mode)
		}
	}
	s["profile.json"] = bytes.Replace(original, []byte("cryptokit-local-acl"), []byte("cryptokit"), 1)
	must(t, validate("operator", s))
	for _, change := range [][2]string{{"401", "4"}, {"cryptokit-local-acl", "secure-enclave"}, {"test-operator", "wrong-name"}, {"sealed_sha256", "unknown"}} {
		s["profile.json"] = bytes.Replace(original, []byte(change[0]), []byte(change[1]), 1)
		if validate("operator", s) == nil {
			t.Fatalf("accepted invalid profile field %s", change[0])
		}
	}
	s["profile.json"] = original
	s["client.key"] = []byte("fixture")
	if validate("operator", s) == nil {
		t.Fatal("accepted extra file")
	}
}
