//go:build performance

// Run with -tags performance -count=1 -v. ARCHIVES=10 adds ten archives per entry.
package e2e

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/kaka-milan-22/AnB/v3/internal/aclrules"
	"github.com/kaka-milan-22/AnB/v3/internal/authz"
	"github.com/kaka-milan-22/AnB/v3/internal/crypto"
	"github.com/kaka-milan-22/AnB/v3/internal/localvault"
	"github.com/kaka-milan-22/AnB/v3/internal/totp"
)

func TestPairedPerf(t *testing.T) {
	for _, n := range []int{1000, 10000} {
		benchStore := unlockedStore(t)
		var calls atomic.Int64
		az := &authz.Policy{DefaultAllow: true, RateLimits: map[string]int{"default": 10000}}
		gate := &totp.Gate{Dir: t.TempDir(), Store: benchStore, Authz: az}
		f := &crypto.EnvelopeFile{Current: 1, Keys: []crypto.Envelope{{ID: 1}}}
		data, err := crypto.MarshalEnvelopeFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(gate.Dir, "envelope.json"), data, 0600); err != nil {
			t.Fatal(err)
		}
		h := harnessFor(t, startBobWithGate(t, benchStore, az, gate, func(kind string, _ ...any) {
			if kind == "ALLOW" || kind == "CHECK" {
				calls.Add(1)
			}
		}))
		h.seedAllowlist(t, aclrules.LiteralRule("/bin/sh", []string{"-c", "test -n \"$VAL\""}, []string{"VAL=k00000"}, "bench"))
		v, err := h.vault.Load()
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < n; i++ {
			k := fmt.Sprintf("k%05d", i)
			p, err := benchStore.Encrypt(k, []byte(fmt.Sprintf("value-%06d", i)))
			if err != nil {
				t.Fatal(err)
			}
			e := localvault.SecretEntry{Value: p, CreatedAt: "2026-12-01T00:00:00Z", UpdatedAt: "2026-12-01T00:00:00Z", LenBytes: 12, KeyEpoch: 1, EntropyBits: 48}
			if os.Getenv("ARCHIVES") == "10" {
				e.Revision = 11
				e.Value, err = benchStore.EncryptRevision(k, []byte(fmt.Sprintf("value-%06d", i)), crypto.RevisionHeader(11, e.CreatedAt))
				if err != nil {
					t.Fatal(err)
				}
				for j := 10; j >= 1; j-- {
					packed, err := benchStore.EncryptRevision(k, []byte(fmt.Sprintf("%06d%06d", j, i)), crypto.RevisionHeader(uint64(j), e.CreatedAt))
					if err != nil {
						t.Fatal(err)
					}
					e.History = append(e.History, localvault.Archive{Revision: uint64(j), CreatedAt: e.CreatedAt, KeyEpoch: 1, Value: packed})
				}
			}

			v.Set(k, e)
		}
		if err := h.vault.Save(v); err != nil {
			t.Fatal(err)
		}
		fi, err := os.Stat(h.vault.VaultPath())
		if err != nil {
			t.Fatal(err)
		}
		fmt.Printf("perf %d bytes %d\n", n, fi.Size())
		path := h.tmpDir + "/sample"
		if err := os.WriteFile(path, []byte("name=value-000005\n"), 0600); err != nil {
			t.Fatal(err)
		}
		for _, args := range [][]string{{"load"}, {"save"}, {"get", "k00000"}, {"list"}, {"exec", "--env", "VAL=<agent-vault:k00000>", "--", "/bin/sh", "-c", "test -n \"$VAL\""}, {"read", path}, {"scan", path}, {"set", "k00000", "--stdin", "--force"}} {
			var dur []float64
			var rss int64
			for j := 0; j < 5; j++ {
				calls.Store(0)
				st := time.Now()
				switch args[0] {
				case "load":
					if _, err := h.vault.Load(); err != nil {
						t.Fatal(err)
					}
				case "save":
					if err := h.vault.Save(v); err != nil {
						t.Fatal(err)
					}
				default:
					c := exec.Command(h.alicePath, args...)
					c.Env = []string{"HOME=" + h.tmpDir, "PATH=/bin:/usr/bin", "ANB_ALICE_DIR=" + h.aliceDir}
					c.Stdin = strings.NewReader(fmt.Sprintf("change-%05d", j))
					if b, err := c.CombinedOutput(); err != nil {
						t.Fatalf("%s: %s %v", args[0], b, err)
					}
					r := c.ProcessState.SysUsage().(*syscall.Rusage).Maxrss
					if runtime.GOOS == "darwin" {
						r /= 1024
					}
					if r > rss {
						rss = r
					}
				}
				dur = append(dur, float64(time.Since(st).Microseconds())/1000)
			}
			sort.Float64s(dur)
			switch args[0] {
			case "get", "list":
				if calls.Load() != 1 {
					t.Fatal("unexpected decrypt")
				}
			case "exec":
				if calls.Load() != 2 {
					t.Fatal("unexpected exec RPC count")
				}
			case "read", "scan":
				if calls.Load() > 40 {
					t.Fatal("too many batches")
				}
			}
			fmt.Printf("perf %d %s %.3f ms %d KiB %d requests\n", n, args[0], dur[2], rss, calls.Load())
		}
	}
}
