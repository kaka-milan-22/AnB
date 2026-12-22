package e2e

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kaka-milan-22/AnB/v3/internal/authz"
	"github.com/kaka-milan-22/AnB/v3/internal/crypto"
	"github.com/kaka-milan-22/AnB/v3/internal/localvault"
)

func (h *execHarness) run(t *testing.T, input string, args ...string) string {
	t.Helper()
	cmd := h.command(t, args...)
	cmd.Stdin = strings.NewReader(input)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s: %v: %s", args[0], err, out)
	}
	return string(out)
}
func (h *execHarness) entry(t *testing.T, key string) localvault.SecretEntry {
	t.Helper()
	v, err := h.vault.LoadRequired()
	if err != nil {
		t.Fatal(err)
	}
	e, ok := v.Get(key)
	if !ok {
		t.Fatal("missing entry")
	}
	return e
}

func TestHistoryLifecycle(t *testing.T) {
	h := newExecHarness(t)
	const k = "github.token"
	set := func(n int) { h.run(t, fmt.Sprintf("synth-%03d", n), "set", k, "--stdin", "--force") }
	set(1)
	if e := h.entry(t, k); e.Revision != 1 || len(e.History) != 0 {
		t.Fatal("initial history")
	}
	for i := 2; i <= 12; i++ {
		set(i)
	}
	set(12)
	h.run(t, "", "desc", k, "new description")
	e := h.entry(t, k)
	if e.Revision != 12 || len(e.History) != 10 || e.History[9].Revision != 2 {
		t.Fatal("retention or duplicate")
	}
	for _, out := range []string{h.run(t, "", "history", k), h.run(t, "", "history", k, "--json")} {
		if strings.Contains(out, e.Value) || strings.Contains(out, "synth-") || !strings.Contains(out, "ARCHIVED") {
			t.Fatal("history disclosure")
		}
	}
	for _, r := range []string{"0", "-1", "1", "12", "99"} {
		if h.command(t, "rollback", k, "--revision", r).Run() == nil {
			t.Fatal("invalid rollback", r)
		}
	}
	if out := h.run(t, "", "rollback", k, "--revision", "5"); strings.Contains(out, "synth-") {
		t.Fatal("rollback leaked")
	}
	e = h.entry(t, k)
	pt, _, err := h.cl.Decrypt(k, e.Value)
	if err != nil || pt != "synth-005" || e.Revision != 13 || e.History[0].Revision != 12 {
		t.Fatal("wrong rollback")
	}
	if h.command(t, "history", k, "--prune", "--keep", "0").Run() == nil {
		t.Fatal("no confirmation")
	}
	h.interactive(t, "yes\n", "history", k, "--prune", "--keep", "2")
	if e = h.entry(t, k); e.Revision != 13 || len(e.History) != 2 {
		t.Fatal("prune")
	}
	cfg, err := h.vault.LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	disabled := 0
	cfg.HistoryLimit = &disabled
	if err := h.vault.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	set(14)
	if e = h.entry(t, k); e.Revision != 14 || len(e.History) != 2 {
		t.Fatal("history disabled")
	}
	limit := 1
	cfg.HistoryLimit = &limit
	if err := h.vault.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	if len(h.entry(t, k).History) != 2 {
		t.Fatal("implicit prune")
	}
	set(15)
	if e = h.entry(t, k); len(e.History) != 1 || e.History[0].Revision != 14 {
		t.Fatal("limit")
	}
	h.interactive(t, "yes\n", "history", k, "--prune", "--keep", "0")
	if e = h.entry(t, k); e.Revision != 15 || len(e.History) != 0 {
		t.Fatal("active pruned")
	}
	set(16)
	h.run(t, "", "rm", k, "--yes")
	if h.command(t, "history", k).Run() == nil || h.command(t, "rollback", k, "--revision", "15").Run() == nil {
		t.Fatal("history survived rm")
	}
}

func TestLegacyHistoryRekeyAndRedaction(t *testing.T) {
	ks := unlockedStore(t)
	h := harnessFor(t, startBob(t, ks, &authz.Policy{DefaultAllow: true}))
	const old = "old-synthetic-credential"
	p, err := h.cl.Encrypt("sample", old)
	if err != nil {
		t.Fatal(err)
	}
	legacy := fmt.Sprintf(`{"version":1,"secrets":{"sample":{"value":%q,"createdAt":"2026-01-01T00:00:00Z"}}}`, p)
	if err := os.WriteFile(h.vault.VaultPath(), []byte(legacy), 0600); err != nil {
		t.Fatal(err)
	}
	if e := h.entry(t, "sample"); e.Revision != 1 || len(e.History) != 0 {
		t.Fatal("migration")
	}
	path := filepath.Join(h.tmpDir, "fixture")
	if err := os.WriteFile(path, []byte("SAMPLE=another-synthetic-credential\n"), 0600); err != nil {
		t.Fatal(err)
	}
	h.run(t, "", "import", path, "--yes")
	h.run(t, "", "import", path, "--yes")
	if e := h.entry(t, "sample"); e.Revision != 2 || len(e.History) != 1 {
		t.Fatal("import")
	}
	if err := os.WriteFile(path, []byte(`{"value":"`+old+`"}`), 0600); err != nil {
		t.Fatal(err)
	}
	marker := "<agent-vault:HISTORY:sample:1>"
	for _, out := range []string{h.run(t, "", "read", path), h.run(t, old, "redact"), h.run(t, "", "scan", path, "--json")} {
		if strings.Contains(out, old) || !strings.Contains(out, "HISTORY:sample:1") {
			t.Fatal("missing archived match")
		}
	}
	if err := os.WriteFile(path, []byte(marker), 0600); err != nil {
		t.Fatal(err)
	}
	dest := path + ".out"
	h.interactive(t, "", "write", dest, "--content", marker)
	if b, _ := os.ReadFile(dest); bytes.Contains(b, []byte(old)) {
		t.Fatal("implicit history restoration")
	}
	key, err := crypto.NewMasterKey()
	if err != nil {
		t.Fatal(err)
	}
	ks.AddKey(2, key)
	// The entire snapshot still uses K1. No lazy rekey has exposed K2 yet.
	if out := h.run(t, "", "audit"); !strings.Contains(out, "revision 1") || !strings.Contains(out, "2 stale") {
		t.Fatal("audit missed pre-rekey dependencies")
	}
	h.interactive(t, "", "get", "sample", "--reveal")
	e := h.entry(t, "sample")
	if e.KeyEpoch != 2 || e.Revision != 2 || e.History[0].KeyEpoch != 1 {
		t.Fatal("lazy rekey")
	}
	if !strings.Contains(h.run(t, "", "rekey-status"), "v1") || !strings.Contains(h.run(t, "", "audit"), "revision 1") {
		t.Fatal("hidden stale dependency")
	}
	h.interactive(t, "", "rekey")
	e = h.entry(t, "sample")
	if e.Revision != 2 || e.History[0].KeyEpoch != 2 {
		t.Fatal("eager rekey")
	}
	if err := ks.RemoveKey(1); err != nil {
		t.Fatal(err)
	}
	h.run(t, "", "rollback", "sample", "--revision", "1")
	if pt, _, err := h.cl.Decrypt("sample", h.entry(t, "sample").Value); err != nil || pt != old {
		t.Fatal("rollback after retirement")
	}
}

func TestHistoryTamperingAndNamespace(t *testing.T) {
	h := newExecHarness(t)
	for _, k := range []string{"dev.token", "prod.token"} {
		for _, val := range []string{"previous", "current"} {
			h.run(t, val+k, "set", k, "--stdin", "--force")
		}
	}
	path := h.vault.VaultPath()
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"key", "metadata", "duplicate", "aad", "active"} {
		var v localvault.Vault
		if err := json.Unmarshal(original, &v); err != nil {
			t.Fatal(err)
		}
		e := v.Secrets["dev.token"]
		switch kind {
		case "key":
			e.History = v.Secrets["prod.token"].History
		case "metadata":
			e.History[0].CreatedAt = "changed"
		case "duplicate":
			e.History = append(e.History, e.History[0])
		case "aad":
			a := &e.History[0]
			a.Value = strings.Replace(a.Value, a.CreatedAt, "2020-01-02T00:00:00Z", 1)
			a.CreatedAt = "2020-01-02T00:00:00Z"
		case "active":
			e.Revision = 0
		}
		v.Secrets["dev.token"] = e
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, b, 0600); err != nil {
			t.Fatal(err)
		}
		if h.command(t, "rollback", "dev.token", "--revision", "1").Run() == nil {
			t.Fatal(kind)
		}
		if after, _ := os.ReadFile(path); !bytes.Equal(b, after) {
			t.Fatal("modified on failure")
		}
	}
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}
	b := startBob(t, unlockedStore(t), &authz.Policy{Rules: map[string][]string{"e2e-exec-alice": {"dev."}}})
	denied := harnessFor(t, b)
	if err := os.WriteFile(denied.vault.VaultPath(), original, 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := denied.command(t, "rollback", "prod.token", "--revision", "1").CombinedOutput(); err == nil || !strings.Contains(string(out), "not authorized") {
		t.Fatal("unauthorized rollback")
	}
}

func TestEtherHistoryAndCLIUtilities(t *testing.T) {
	h := newExecHarness(t)
	h.run(t, "", "init")
	h.interactive(t, "", "eth", "new", "--words", "12", "--name", "wallet")
	if h.entry(t, "wallet").Revision != 1 {
		t.Fatal("eth.new")
	}
	// Public BIP-39 test vector, never use for a real account.
	const words = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
	for range 2 {
		h.interactive(t, "yes\n"+words+"\n", "eth", "import", "--name", "wallet")
	}
	if e := h.entry(t, "wallet"); e.Revision != 2 || len(e.History) != 1 {
		t.Fatal("eth.import")
	}
	h.interactive(t, "", "eth", "show", "--name", "wallet", "--reveal-mnemonic")
	for _, args := range [][]string{{"eth", "address", "--name", "wallet"}, {"eth", "list"}, {"eth", "ls", "--no-addr"}, {"eth", "show", "--name", "wallet"}, {"completion", "zsh"}, {"completion", "bash"}, {"__complete-keys"}, {"gen"}, {"backfill-meta"}, {"version"}} {
		if out := h.run(t, "", args...); strings.Contains(out, words) {
			t.Fatal("mnemonic leaked")
		}
	}
	if h.entry(t, "wallet").Revision != 2 {
		t.Fatal("backfill changed revision")
	}
}

func TestBobDownAndKilledPrune(t *testing.T) {
	h := newExecHarness(t)
	for _, v := range []string{"a", "b"} {
		h.run(t, v, "set", "x", "--stdin", "--force")
	}
	before := readFile(t, h.vault.VaultPath())
	m, s := terminal(t)
	cmd := h.command(t, "history", "x", "--prune", "--keep", "0")
	cmd.Stdin, cmd.Stdout, cmd.Stderr = s, s, s
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	ready := make(chan error, 1)
	go func() { _, err := bufio.NewReader(m).ReadString('?'); ready <- err }()
	select {
	case err := <-ready:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(8 * time.Second):
		t.Fatal("prune did not reach prompt")
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	if cmd.Wait() == nil {
		t.Fatal("process survived kill")
	}
	cfg, err := h.vault.LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	cfg.BobAddr = "127.0.0.1:0"
	if err := h.vault.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"rm", "x", "--yes"}, {"rollback", "x", "--revision", "1"}, {"list"}, {"history", "x"}} {
		if h.command(t, args...).Run() == nil {
			t.Fatal("offline bypass", args[0])
		}
	}
	if before != readFile(t, h.vault.VaultPath()) {
		t.Fatal("failed operations modified vault")
	}
}
