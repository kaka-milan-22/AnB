// Package e2e drives the whole stack at the library level: a real Bob oracle
// over loopback mTLS, a real Alice client, the local vault, and the redaction
// engine — exercising set / read / write / locked exactly as the
// CLI does, minus the TTY plumbing. It is the authoritative correctness proof
// of the Alice↔Bob system.
package e2e

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/kaka-milan-22/AnB/v3/internal/aclrules"
	"github.com/kaka-milan-22/AnB/v3/internal/authz"
	"github.com/kaka-milan-22/AnB/v3/internal/ca"
	"github.com/kaka-milan-22/AnB/v3/internal/client"
	"github.com/kaka-milan-22/AnB/v3/internal/crypto"
	"github.com/kaka-milan-22/AnB/v3/internal/keystore"
	"github.com/kaka-milan-22/AnB/v3/internal/localvault"
	"github.com/kaka-milan-22/AnB/v3/internal/mtls"
	"github.com/kaka-milan-22/AnB/v3/internal/redact"
	"github.com/kaka-milan-22/AnB/v3/internal/server"
	"github.com/kaka-milan-22/AnB/v3/internal/totp"
)

type bob struct {
	authority *ca.CA
	addr      string
}

func startBob(t *testing.T, store *keystore.Store, policy *authz.Policy) *bob {
	return startBobWithGate(t, store, policy, nil, func(string, ...any) {})
}

func startBobWithGate(t *testing.T, store *keystore.Store, policy *authz.Policy, gate *totp.Gate, audit server.Emitter) *bob {
	t.Helper()
	authority, err := ca.NewCA("e2e-ca", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	srvCert, srvKey, _ := authority.IssueServer([]string{"localhost", "127.0.0.1"}, time.Hour)
	sc, _ := mtls.ServerConfig(srvCert, srvKey, authority.CertPEM)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", sc)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	srv := server.New(store, policy, audit)
	srv.Gate = gate
	go srv.Serve(ln)
	return &bob{authority: authority, addr: ln.Addr().String()}
}

// aliceClient enrolls an identity by minting a client cert (the CSR→sign flow,
// compressed) and returns a connected client.
func (b *bob) aliceClient(t *testing.T, identity string) *client.Client {
	t.Helper()
	csr, key, err := ca.GenerateCSR(identity)
	if err != nil {
		t.Fatal(err)
	}
	cert, gotID, err := b.authority.SignCSR(csr, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if gotID != identity {
		t.Fatalf("identity mismatch %q", gotID)
	}
	cl, err := client.New(b.addr, "localhost", cert, key, b.authority.CertPEM)
	if err != nil {
		t.Fatal(err)
	}
	return cl
}

func unlockedStore(t *testing.T) *keystore.Store {
	mk, _ := crypto.NewMasterKey()
	s := keystore.New(nil)
	s.Hold(mk, 0)
	return s
}

// TestFullFlow walks set → read (redact) → write (restore) through real mTLS.
func TestFullFlow(t *testing.T) {
	b := startBob(t, unlockedStore(t), &authz.Policy{DefaultAllow: true})
	cl := b.aliceClient(t, "alice")
	store := localvault.Open(t.TempDir())

	// set: Bob encrypts, Alice stores ciphertext.
	const secret = "sk-live-abcdefghijklmnop0123456789"
	packed, err := cl.Encrypt("stripe-key", secret)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	v, _ := store.Load()
	v.Set("stripe-key", localvault.SecretEntry{Value: packed, CreatedAt: "now"})
	if err := store.Save(v); err != nil {
		t.Fatal(err)
	}

	// read: decrypt all via Bob, redact a file mentioning the secret.
	file := filepath.Join(store.Dir, "config.env")
	os.WriteFile(file, []byte("STRIPE="+secret+"\n"), 0o644)

	v, _ = store.Load()
	vals := decryptAll(t, cl, v)
	redacted := redact.Redact(readFile(t, file), vals)
	if strings.Contains(redacted, secret) {
		t.Fatalf("secret leaked through redaction: %q", redacted)
	}
	if !strings.Contains(redacted, "<agent-vault:stripe-key>") {
		t.Fatalf("expected placeholder, got %q", redacted)
	}

	// write: restore the placeholder back to the real value.
	res := redact.Restore("STRIPE=<agent-vault:stripe-key>\n", func(k string) (string, bool) {
		e, ok := v.Get(k)
		if !ok {
			return "", false
		}
		pt, _, derr := cl.Decrypt(k, e.Value)
		if derr != nil {
			t.Fatalf("decrypt %s: %v", k, derr)
		}
		return pt, true
	})
	if len(res.Missing) != 0 || !strings.Contains(res.Content, secret) {
		t.Fatalf("restore failed: %+v", res)
	}
}

func TestLockedBobRefuses(t *testing.T) {
	b := startBob(t, keystore.New(nil), &authz.Policy{DefaultAllow: true}) // never unlocked
	cl := b.aliceClient(t, "alice")
	if _, err := cl.Encrypt("k", "v"); err != client.ErrLocked {
		t.Fatalf("want ErrLocked, got %v", err)
	}
}

// --- helpers ---

func decryptAll(t *testing.T, cl *client.Client, v *localvault.Vault) map[string]string {
	t.Helper()
	var keys, packed []string
	for k, e := range v.Secrets {
		keys = append(keys, k)
		packed = append(packed, e.Value)
	}
	pts, _, err := cl.DecryptMany(keys, packed)
	if err != nil {
		t.Fatalf("decryptMany: %v", err)
	}
	m := map[string]string{}
	for i := range keys {
		m[pts[i]] = keys[i]
	}
	return m
}

func readFile(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestPairingEnrollEndToEnd(t *testing.T) {
	// Stand up a fresh CA (mirrors what `bob ca init` writes to disk).
	authority, err := ca.NewCA("e2e-ca", time.Hour)
	if err != nil {
		t.Fatalf("NewCA: %v", err)
	}

	// Alice side: generate keypair + CSR.
	csrPEM, _, err := ca.GenerateCSR("e2e-alice")
	if err != nil {
		t.Fatalf("GenerateCSR: %v", err)
	}

	// Bob side: derive the pubkey fingerprint from the CSR, mint a code,
	// commit, and sign.
	code, err := ca.NewPairingCode()
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode(csrPEM)
	csr, err := x509.ParseCertificateRequest(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	fp := sha256.Sum256(csr.RawSubjectPublicKeyInfo)
	commit := ca.PairingCommit(code, fp[:])
	certPEM, ident, err := authority.SignCSRWithPairing(csrPEM, time.Hour, ca.Pairing{
		Commit:    commit,
		ExpiresAt: time.Now().Add(10 * time.Minute),
	})
	if err != nil {
		t.Fatalf("SignCSRWithPairing: %v", err)
	}
	if ident != "e2e-alice" {
		t.Fatalf("identity: got %q want %q", ident, "e2e-alice")
	}

	// Alice side: parse cert, verify pairing with the right code, wrong code,
	// and expired window.
	certBlk, _ := pem.Decode(certPEM)
	cert, err := x509.ParseCertificate(certBlk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if err := ca.VerifyPairing(cert, code, time.Now()); err != nil {
		t.Fatalf("happy path: %v", err)
	}
	if err := ca.VerifyPairing(cert, "00000000", time.Now()); !errors.Is(err, ca.ErrPairingMismatch) {
		t.Fatalf("wrong code: got %v want ErrPairingMismatch", err)
	}
	future := time.Now().Add(11 * time.Minute)
	if err := ca.VerifyPairing(cert, code, future); !errors.Is(err, ca.ErrPairingExpired) {
		t.Fatalf("expired: got %v want ErrPairingExpired", err)
	}
}

// --- alice exec e2e (subprocess) ---

// execHarness holds everything the alice exec subprocess tests need: a running
// Bob, the alice state directory seeded with cert/key/CA/config, and the path
// to a freshly-built alice binary. Subprocess invocation is required because
// cmdExec terminates via syscall.Exec — calling it in-process would kill the
// test runner.
type execHarness struct {
	tmpDir    string
	aliceDir  string
	alicePath string
	cl        *client.Client
	vault     *localvault.Store
	caPEM     []byte
	bobAddr   string
}

// newExecHarness spins up Bob, mints an Alice identity, writes all disk state
// the alice subprocess needs, and builds the alice binary. The caller must
// defer h.cleanup() (but t.Cleanup also covers Bob's listener).
func newExecHarness(t *testing.T) *execHarness {
	t.Helper()

	store := unlockedStore(t)
	b := startBob(t, store, &authz.Policy{DefaultAllow: true})
	return harnessFor(t, b)
}
func harnessFor(t *testing.T, b *bob) *execHarness {
	tmpDir := t.TempDir()
	aliceDir := filepath.Join(tmpDir, "alice-state")
	if err := os.MkdirAll(aliceDir, 0o700); err != nil {
		t.Fatalf("mkdir aliceDir: %v", err)
	}

	// Mint a client cert directly via the test CA (no CSR round-trip needed).
	csrPEM, keyPEM, err := ca.GenerateCSR("e2e-exec-alice")
	if err != nil {
		t.Fatalf("GenerateCSR: %v", err)
	}
	certPEM, _, err := b.authority.SignCSR(csrPEM, time.Hour)
	if err != nil {
		t.Fatalf("SignCSR: %v", err)
	}

	// Write the disk state that loadClient expects.
	lv := localvault.Open(aliceDir)
	if err := os.WriteFile(lv.ClientCertPath(), certPEM, 0o600); err != nil {
		t.Fatalf("write client.crt: %v", err)
	}
	if err := os.WriteFile(lv.ClientKeyPath(), keyPEM, 0o600); err != nil {
		t.Fatalf("write client.key: %v", err)
	}
	if err := os.WriteFile(lv.CAPath(), b.authority.CertPEM, 0o600); err != nil {
		t.Fatalf("write ca.crt: %v", err)
	}
	cfg := localvault.Config{
		BobAddr:    b.addr,
		ServerName: "localhost",
		Identity:   "e2e-exec-alice",
	}
	cfgBytes, _ := json.Marshal(cfg)
	if err := os.WriteFile(lv.ConfigPath(), cfgBytes, 0o600); err != nil {
		t.Fatalf("write config.json: %v", err)
	}

	// Build an in-process client to seed secrets.
	cl, err := client.New(b.addr, "localhost", certPEM, keyPEM, b.authority.CertPEM)
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}

	// Build the alice binary.
	alicePath := buildAlice(t, tmpDir)

	return &execHarness{
		tmpDir:    tmpDir,
		aliceDir:  aliceDir,
		alicePath: alicePath,
		cl:        cl,
		vault:     lv,
		caPEM:     b.authority.CertPEM,
		bobAddr:   b.addr,
	}
}

// seedSecret encrypts plaintext via Bob and stores the ciphertext in Alice's
// vault, mirroring what `alice set` does.
func (h *execHarness) seedSecret(t *testing.T, key, plaintext string) {
	t.Helper()
	packed, err := h.cl.Encrypt(key, plaintext)
	if err != nil {
		t.Fatalf("encrypt %q: %v", key, err)
	}
	v, _ := h.vault.Load()
	v.Set(key, localvault.SecretEntry{Value: packed, CreatedAt: "now"})
	if err := h.vault.Save(v); err != nil {
		t.Fatalf("vault.Save: %v", err)
	}
}

// cleanup is a no-op (t.TempDir already registers cleanup with t.Cleanup).
func (h *execHarness) cleanup() {}

// seedAllowlist writes exec-allowlist.rules under h.aliceDir with the given
// rule lines (plain-text regex rules). Overwrites any existing file.
func (h *execHarness) seedAllowlist(t *testing.T, lines ...string) {
	t.Helper()
	body := strings.Join(lines, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(h.aliceDir, "exec-allowlist.rules"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

// buildAlice compiles cmd/alice into dstDir and returns the binary path.
func buildAlice(t *testing.T, dstDir string) string {
	t.Helper()
	// Locate the repo root from this test file's path at compile time.
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	repoRoot := filepath.Join(filepath.Dir(thisFile), "..")

	alicePath := filepath.Join(dstDir, "alice")
	cmd := exec.Command("go", "build", "-o", alicePath, "./cmd/alice")
	cmd.Dir = repoRoot
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("build alice: %v", err)
	}
	return alicePath
}

func TestAliceExecHappyPath(t *testing.T) {
	h := newExecHarness(t)
	defer h.cleanup()

	h.seedSecret(t, "smoke-key", "the-secret-value")

	outFile := filepath.Join(h.tmpDir, "exec-out.txt")
	// Use aclrules.LiteralRule to generate the exact rule line that matches
	// this invocation's canonical form. Byte-identical to what alice would
	// auto-bless via the TTY prompt.
	ruleLine := aclrules.LiteralRule(
		"/bin/sh",
		[]string{"-c", `printf '%s' "$FOO" > "$1"`, "_", outFile},
		[]string{"FOO=smoke-key"},
		"happy path test",
	)
	h.seedAllowlist(t, ruleLine)

	cmd := exec.Command(h.alicePath,
		"exec",
		"--env", "FOO=<agent-vault:smoke-key>",
		"--",
		"/bin/sh", "-c", `printf '%s' "$FOO" > "$1"`, "_", outFile,
	)
	cmd.Env = append(os.Environ(), "ANB_ALICE_DIR="+h.aliceDir)
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("alice exec: %v", err)
	}
	got, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatalf("read outfile: %v", err)
	}
	if string(got) != "the-secret-value" {
		t.Fatalf("outfile = %q, want %q", string(got), "the-secret-value")
	}
}

func TestAliceRedactStdin(t *testing.T) {
	h := newExecHarness(t)
	defer h.cleanup()
	h.seedSecret(t, "redact-key", "super-secret-value-123")

	cmd := exec.Command(h.alicePath, "redact")
	cmd.Env = append(os.Environ(), "ANB_ALICE_DIR="+h.aliceDir)
	cmd.Stdin = strings.NewReader("config: token=super-secret-value-123 end\n")
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("alice redact: %v", err)
	}
	got := string(out)
	if strings.Contains(got, "super-secret-value-123") {
		t.Errorf("redact leaked the secret value: %q", got)
	}
	if !strings.Contains(got, "<agent-vault:redact-key>") {
		t.Errorf("redact should insert the placeholder; got %q", got)
	}
}

func TestAliceStatusJSON(t *testing.T) {
	h := newExecHarness(t)
	defer h.cleanup()

	cmd := exec.Command(h.alicePath, "status", "--json")
	cmd.Env = append(os.Environ(), "ANB_ALICE_DIR="+h.aliceDir)
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("alice status --json: %v", err)
	}
	var st struct {
		Enrolled     bool   `json:"enrolled"`
		Identity     string `json:"identity"`
		BobReachable bool   `json:"bob_reachable"`
		BobUnlocked  bool   `json:"bob_unlocked"`
	}
	if err := json.Unmarshal(out, &st); err != nil {
		t.Fatalf("status --json not valid JSON: %v\noutput: %s", err, out)
	}
	if !st.Enrolled {
		t.Errorf("expected enrolled=true; got %+v", st)
	}
	if st.Identity != "e2e-exec-alice" {
		t.Errorf("identity: got %q want e2e-exec-alice", st.Identity)
	}
	if !st.BobReachable || !st.BobUnlocked {
		t.Errorf("expected bob reachable+unlocked; got %+v", st)
	}
}

func TestAliceExecFailClosedOnMissingKey(t *testing.T) {
	h := newExecHarness(t)
	defer h.cleanup()

	// Do NOT seed the key — alice exec must fail before running the child.
	// Seed an allowlist that matches this invocation so the gate passes and
	// the test genuinely exercises the vault-missing-key path.
	outFile := filepath.Join(h.tmpDir, "should-not-exist.txt")
	ruleLine := aclrules.LiteralRule(
		"/bin/sh",
		[]string{"-c", `printf '%s' "$FOO" > "$1"`, "_", outFile},
		[]string{"FOO=nonexistent-key"},
		"fail closed test",
	)
	h.seedAllowlist(t, ruleLine)

	cmd := exec.Command(h.alicePath,
		"exec",
		"--env", "FOO=<agent-vault:nonexistent-key>",
		"--",
		"/bin/sh", "-c", `printf '%s' "$FOO" > "$1"`, "_", outFile,
	)
	cmd.Env = append(os.Environ(), "ANB_ALICE_DIR="+h.aliceDir)
	stderr := &bytes.Buffer{}
	cmd.Stderr = stderr
	err := cmd.Run()
	if err == nil {
		t.Fatal("expected alice exec to fail when --env references a missing key")
	}
	// Confirm the child never ran — outfile must not exist.
	if _, statErr := os.Stat(outFile); !os.IsNotExist(statErr) {
		t.Fatalf("child should NOT have run; outFile exists or stat error: statErr=%v", statErr)
	}
	// Sanity-check: stderr should mention the missing key.
	if !strings.Contains(stderr.String(), "vault has no key") {
		t.Logf("stderr was: %s", stderr.String())
		// Don't Fatal — exit code + missing outfile are the real assertions.
	}
}

func TestAliceEnrollScaffoldsRules(t *testing.T) {
	h := newExecHarness(t)
	defer h.cleanup()

	// newExecHarness sets up Alice's state dir by writing files directly
	// (no cmdEnroll call). We need a FRESH state dir to test the scaffold
	// side-effect of alice enroll.
	freshDir := filepath.Join(h.tmpDir, "fresh-enroll")
	if err := os.MkdirAll(freshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	caPath := filepath.Join(h.tmpDir, "enroll-ca.crt")
	if err := os.WriteFile(caPath, h.caPEM, 0o644); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command(h.alicePath,
		"enroll",
		"--dir", freshDir,
		"--identity", "scaffold-test",
		"--bob", h.bobAddr,
		"--server-name", "localhost",
		"--ca", caPath,
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("alice enroll: %v\noutput: %s", err, out)
	}

	rulesFile := filepath.Join(freshDir, "exec-allowlist.rules")
	st, err := os.Stat(rulesFile)
	if err != nil {
		t.Fatalf("exec-allowlist.rules should exist after enroll: %v", err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("exec-allowlist.rules mode = %o, want 0o600", st.Mode().Perm())
	}
	body, err := os.ReadFile(rulesFile)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(body), "# AnB exec-allowlist rules") {
		t.Fatalf("exec-allowlist.rules should start with header comment; got %q", string(body))
	}
	// File should parse cleanly with zero rules (header-only scaffold).
	rules, errs := aclrules.Parse(strings.NewReader(string(body)))
	if len(errs) != 0 {
		t.Fatalf("scaffold file has parse errors: %v", errs)
	}
	if len(rules) != 0 {
		t.Fatalf("scaffold file should have zero rules; got %d", len(rules))
	}
}

func TestAliceExecDeniedWhenRulesMissing(t *testing.T) {
	h := newExecHarness(t)
	defer h.cleanup()

	// IMPORTANT: do NOT seed any rules. The harness does not call
	// cmdEnroll's scaffold path, so the file doesn't exist by default —
	// but be defensive and remove it in case the harness changes.
	_ = os.Remove(filepath.Join(h.aliceDir, "exec-allowlist.rules"))

	outFile := filepath.Join(h.tmpDir, "should-not-exist.txt")
	cmd := exec.Command(h.alicePath,
		"exec",
		"--env", "FOO=<agent-vault:any>",
		"--",
		"/bin/sh", "-c", `printf '%s' "$FOO" > "$1"`, "_", outFile,
	)
	cmd.Env = append(os.Environ(), "ANB_ALICE_DIR="+h.aliceDir)
	stderr := &bytes.Buffer{}
	cmd.Stderr = stderr
	err := cmd.Run()
	if err == nil {
		t.Fatal("expected alice exec to fail without an allowlist rules file")
	}
	if !strings.Contains(stderr.String(), "no allowlist rules") {
		t.Logf("stderr was: %s", stderr.String())
		t.Fatal("expected 'no allowlist rules' in stderr")
	}
	if _, err := os.Stat(outFile); !os.IsNotExist(err) {
		t.Fatal("child should NOT have run; outFile exists")
	}
}

func TestAliceExecDeniedWhenNoMatch(t *testing.T) {
	h := newExecHarness(t)
	defer h.cleanup()

	// Seed an allowlist with a rule that does NOT match what we'll invoke.
	h.seedAllowlist(t, `^/usr/bin/true$`)

	outFile := filepath.Join(h.tmpDir, "should-not-exist.txt")
	cmd := exec.Command(h.alicePath,
		"exec",
		"--env", "FOO=<agent-vault:any>",
		"--",
		"/bin/sh", "-c", `printf '%s' "$FOO" > "$1"`, "_", outFile,
	)
	cmd.Env = append(os.Environ(), "ANB_ALICE_DIR="+h.aliceDir)
	stderr := &bytes.Buffer{}
	cmd.Stderr = stderr
	err := cmd.Run()
	if err == nil {
		t.Fatal("expected alice exec to fail with no-match")
	}
	out := stderr.String()
	if !strings.Contains(out, "invocation not in allowlist.rules") {
		t.Logf("stderr was: %s", out)
		t.Fatal("expected 'invocation not in allowlist.rules' in stderr")
	}
	// Confirm the suggested literal rule line is present in the deny output.
	if !strings.Contains(out, "/bin/sh") {
		t.Logf("stderr was: %s", out)
		t.Fatal("expected suggested rule with /bin/sh to be in stderr")
	}
	if _, err := os.Stat(outFile); !os.IsNotExist(err) {
		t.Fatal("child should NOT have run; outFile exists")
	}
}

func TestAliceMigratesLegacyAllowlist(t *testing.T) {
	h := newExecHarness(t)
	defer h.cleanup()

	// Seed a v2.x .json file in alice's state dir.
	jsonBody := `{"allow":[{"cmd":"/bin/echo","args":["hi"],"env":["TEST"],"label":"echo hi"}]}`
	jsonPath := filepath.Join(h.aliceDir, "exec-allowlist.json")
	if err := os.WriteFile(jsonPath, []byte(jsonBody), 0o600); err != nil {
		t.Fatal(err)
	}
	// Make sure no .rules exists yet (harness doesn't create one by default;
	// be defensive in case harness changes).
	_ = os.Remove(filepath.Join(h.aliceDir, "exec-allowlist.rules"))

	// An authorized status invocation migrates legacy rules in this profile.
	cmd := exec.Command(h.alicePath, "status")
	cmd.Env = append(os.Environ(), "ANB_ALICE_DIR="+h.aliceDir)
	out, _ := cmd.CombinedOutput()
	t.Logf("status output: %s", out)

	// Verify .rules exists with the migrated rule.
	body, err := os.ReadFile(filepath.Join(h.aliceDir, "exec-allowlist.rules"))
	if err != nil {
		t.Fatalf("read .rules: %v", err)
	}
	// The migrated rule should be a literal regex for "/bin/echo hi".
	// LiteralRule("/bin/echo", ["hi"], ["TEST"], "echo hi") produces:
	//   ^/bin/echo\ hi$\tTEST\t# echo hi
	if !strings.Contains(string(body), `/bin/echo`) {
		t.Errorf("expected migrated rule containing '/bin/echo'; got %q", body)
	}

	// Verify .json was renamed to .json.bak.
	if _, err := os.Stat(jsonPath); !os.IsNotExist(err) {
		t.Error(".json should be renamed after migration")
	}
	if _, err := os.Stat(jsonPath + ".bak"); err != nil {
		t.Errorf(".json.bak should exist: %v", err)
	}
}

func TestAliceKeySpelling(t *testing.T) {
	h := newExecHarness(t)
	for key, value := range map[string]string{
		"api_key": "fixture-lower", "API_KEY": "fixture-upper",
		"apiKey": "fixture-mixed", "Team_1.apiKey": "fixture-team",
	} {
		h.run(t, value, "set", key, "--stdin")
		h.run(t, "", "get", key, "--json")
		if got := h.run(t, value, "redact"); got != "<agent-vault:"+key+">" {
			t.Fatalf("redact lost the spelling of %q", key)
		}
	}
	if got := strings.TrimSpace(h.run(t, "", "list", "-ns", "Team_1")); got != "apiKey" {
		t.Fatalf("unexpected namespace listing %q", got)
	}
	if _, _, err := h.cl.Decrypt("api_key", h.entry(t, "API_KEY").Value); !errors.Is(err, client.ErrDecryptFailed) {
		t.Fatalf("wrong-case key should fail AAD verification, got %v", err)
	}
	const child = "/usr/bin/env"
	h.seedAllowlist(t, aclrules.LiteralRule(child, nil, []string{"TOKEN=API_KEY"}, "fixture"))
	run := func(key string) ([]byte, error) {
		return h.command(t, "exec", "--env", "TOKEN=<agent-vault:"+key+">", "--", child).Output()
	}
	if out, err := run("default.API_KEY"); err != nil || string(out) != "TOKEN=fixture-upper\n" {
		t.Fatalf("exact binding failed: %v", err)
	}
	if out, err := run("api_key"); err == nil || len(out) != 0 {
		t.Fatal("binding allowed a different case")
	}
}

func TestImportPreserveNames(t *testing.T) {
	h := newExecHarness(t)
	path := filepath.Join(h.tmpDir, "variables")
	if err := os.WriteFile(path, []byte("API_KEY=fixture-upper\n"), 0600); err != nil {
		t.Fatal(err)
	}
	h.run(t, "", "import", path, "--yes")
	if got := strings.TrimSpace(h.run(t, "", "list")); got != "api-key" {
		t.Fatalf("default import changed: %q", got)
	}
	if err := os.WriteFile(path, []byte("API_KEY=fixture-new\napi_key=fixture-lower\napiKey=fixture-mixed\n"), 0600); err != nil {
		t.Fatal(err)
	}
	h.run(t, "", "import", path, "--preserve-names", "--yes")
	if err := os.WriteFile(path, []byte("API_KEY=fixture-overwrite\n_INVALID=fixture-invalid\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := h.command(t, "import", path, "--preserve-names", "--yes").Run(); err == nil {
		t.Fatal("import accepted a leading underscore")
	}
	for key, want := range map[string]string{
		"api-key": "fixture-upper", "API_KEY": "fixture-new", "api_key": "fixture-lower", "apiKey": "fixture-mixed",
	} {
		if got, _, err := h.cl.Decrypt(key, h.entry(t, key).Value); err != nil || got != want {
			t.Errorf("wrong imported value for %q: %v", key, err)
		}
	}
}

func TestAliceKeyNamespaces(t *testing.T) {
	h := newExecHarness(t)
	h.seedSecret(t, "eth", "legacy fixture")
	run := func(success bool, args ...string) string {
		t.Helper()
		cmd := exec.Command(h.alicePath, args...)
		cmd.Env = append(os.Environ(), "ANB_ALICE_DIR="+h.aliceDir)
		cmd.Stdin = strings.NewReader("namespace fixture")
		out, err := cmd.CombinedOutput()
		if (err == nil) != success {
			t.Fatalf("%v: %v, output %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}

	run(true, "set", "kaka.eth", "--stdin")
	run(true, "set", "default.old", "--stdin")
	run(true, "set", "new-key", "--stdin")
	for _, invalid := range []string{"kaka.a.b", ".eth", "kaka.", "default.kaka.eth"} {
		run(false, "set", invalid, "--stdin")
	}
	for _, tc := range []struct {
		flags []string
		want  string
	}{
		{nil, "eth\nnew-key\nold"},
		{[]string{"-ns", "default"}, "eth\nnew-key\nold"},
		{[]string{"-ns", "kaka"}, "eth"},
		{[]string{"-a"}, "eth\nkaka.eth\nnew-key\nold"},
		{[]string{"-a", "kaka.*"}, "kaka.eth"},
		{[]string{"-ns", "missing"}, ""},
	} {
		if got := run(true, append([]string{"list"}, tc.flags...)...); got != tc.want {
			t.Errorf("list %v = %q, want %q", tc.flags, got, tc.want)
		}
	}
	run(false, "list", "-ns", "kaka", "-a")
	run(false, "list", "-ns", "kaka.eth")
	run(true, "get", "default.eth", "--json")
	run(true, "get", "kaka.eth", "--json")
	run(true, "has", "default.eth", "eth", "kaka.eth")
	if got := run(true, "list", "-ns", "kaka", "-l"); !strings.Contains(got, "eth") || strings.Contains(got, "kaka.eth") {
		t.Fatalf("long list did not use short names: %s", got)
	}
	// Resolve a pre-namespace ciphertext and the new ciphertext in one batch.
	path := filepath.Join(h.tmpDir, "rendered")
	h.interactive(t, "", "write", path, "--content", "<agent-vault:default.eth>|<agent-vault:kaka.eth>")
	if got := readFile(t, path); got != "legacy fixture|namespace fixture" {
		t.Fatalf("placeholder round-trip = %q", got)
	}
	// Bob must bind the named ciphertext to the qualified key through AAD.
	v, err := h.vault.Load()
	if err != nil {
		t.Fatal(err)
	}
	e, ok := v.Get("kaka.eth")
	if !ok {
		t.Fatal("missing canonical key")
	}
	if _, _, err := h.cl.Decrypt("eth", e.Value); !errors.Is(err, client.ErrDecryptFailed) {
		t.Fatalf("decrypt with the wrong namespace: %v", err)
	}
	run(true, "rm", "*", "--yes")
	if got := run(true, "list", "-a"); got != "kaka.eth" {
		t.Fatalf("default rm removed named key: %q", got)
	}
	run(true, "rm", "kaka.*", "--yes")
	if got := run(true, "list", "-a"); got != "" {
		t.Fatalf("remaining keys: %q", got)
	}
}

func TestAliceExecLiteralRulePathsAndArguments(t *testing.T) {
	h := newExecHarness(t)
	h.seedAllowlist(t, aclrules.LiteralRule("/bin/echo", []string{"ok"}, nil, ""))
	alias := filepath.Join(t.TempDir(), "echo")
	if err := os.Symlink("/bin/echo", alias); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{alias, "ok"}, {"/bin/echo", "changed"}, {"/bin/sh", "-c", "true"}, {"echo", "ok"}} {
		cmd := exec.Command(h.alicePath, append([]string{"exec", "--"}, args...)...)
		cmd.Env = []string{"HOME=" + h.tmpDir, "PATH=/usr/bin:/bin", "ANB_ALICE_DIR=" + h.aliceDir}
		if err := cmd.Run(); err == nil {
			t.Fatalf("unexpected admission for %q", args[0])
		}
	}
}
