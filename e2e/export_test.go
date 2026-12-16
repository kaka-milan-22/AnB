package e2e

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/creack/pty"
)

func (h *execHarness) command(t *testing.T, args ...string) *exec.Cmd {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	t.Cleanup(cancel)
	cmd := exec.CommandContext(ctx, h.alicePath, args...)
	cmd.Env = []string{"HOME=" + h.tmpDir, "ANB_ALICE_DIR=" + h.aliceDir, "TEST_VALUE=from-env-fixture"}
	return cmd
}

func terminal(t *testing.T) (*os.File, *os.File) {
	t.Helper()
	master, slave, err := pty.Open()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { slave.Close(); master.Close() })
	return master, slave
}

// Keep the slave open until a marker has drained the terminal output.
// Reading a closed PTY has different EOF semantics on Darwin and Linux.
func transcript(t *testing.T, master, slave *os.File) string {
	t.Helper()
	if _, err := slave.Write([]byte{0}); err != nil {
		t.Fatal(err)
	}
	result := make(chan string, 1)
	go func() {
		defer close(result)
		line, err := bufio.NewReader(master).ReadString(0)
		if err == nil {
			result <- strings.TrimSuffix(line, "\x00")
		}
	}()
	select {
	case out, ok := <-result:
		if !ok {
			t.Fatal("PTY read failed")
		}
		return out
	case <-time.After(3 * time.Second):
		t.Fatal("PTY read timeout")
		return ""
	}
}

func (h *execHarness) interactive(t *testing.T, input string, args ...string) string {
	t.Helper()
	m, s := terminal(t)
	cmd := h.command(t, args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = s, s, s
	if input != "" {
		if _, err := io.WriteString(m, input+"\x04"); err != nil {
			t.Fatal(err)
		}
	}
	err := cmd.Run()
	out := transcript(t, m, s)
	if err != nil {
		t.Fatalf("%v: %v %s", args, err, out)
	}
	return out
}

const placeholder = "<agent-vault:sample>"
const fixture = "test-only-Secret-579"

func TestExportRefusal(t *testing.T) {
	h := newExecHarness(t)
	h.seedSecret(t, "sample", fixture)
	// Replace Bob with a TCP tripwire. Even a TLS handshake would leave
	// a connection in the accept queue. Keep the real test credentials.
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	cfg, err := h.vault.LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	cfg.BobAddr = ln.Addr().String()
	if err := h.vault.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(h.tmpDir, "input")
	if err := os.WriteFile(src, []byte(placeholder), 0600); err != nil {
		t.Fatal(err)
	}
	for _, redirect := range []string{"pipe", "file", "stdout", "stderr", "all"} {
		t.Run(redirect, func(t *testing.T) {
			dst := filepath.Join(t.TempDir(), "out")
			for _, args := range [][]string{
				{"template", src, dst, "--mode", "0600"},
				{"write", dst},
				{"write", dst, "--quiet", "--content", placeholder},
				{"get", "sample", "--reveal=true"},
				{"shell", "--env", "K=" + placeholder, "--", "/bin/sh", "-c", "echo $K"},
				{"eth", "show", "--name", "sample", "--reveal-mnemonic"},
				{"eth", "new", "--name", "fresh"},
			} {
				t.Run(args[0], func(t *testing.T) {
					for _, existing := range []bool{false, true} {
						if existing {
							if err := os.WriteFile(dst, []byte("unchanged"), 0600); err != nil {
								t.Fatal(err)
							}
							if err := os.Chmod(dst, 0640); err != nil {
								t.Fatal(err)
							}
						}
						cmd := h.command(t, args...)
						m, s := terminal(t)
						em, es := terminal(t)
						cmd.Stdin, cmd.Stdout, cmd.Stderr = s, s, es
						var stdout, stderr bytes.Buffer
						switch redirect {
						case "pipe":
							cmd.Stdin = strings.NewReader(placeholder)
						case "file":
							f, err := os.Open(src)
							if err != nil {
								t.Fatal(err)
							}
							defer f.Close()
							cmd.Stdin = f
						case "stdout":
							cmd.Stdout = &stdout
						case "stderr":
							cmd.Stderr = &stderr
						case "all":
							cmd.Stdin, cmd.Stdout, cmd.Stderr = nil, &stdout, &stderr
						}
						err := cmd.Run()
						var exit *exec.ExitError
						if !errors.As(err, &exit) || exit.ExitCode() != 1 {
							t.Fatalf("%v: expected exit 1, got %v", args, err)
						}
						out := stdout.String() + transcript(t, m, s)
						diag := stderr.String() + transcript(t, em, es)
						if out != "" || !strings.Contains(diag, "Human-only") || strings.Contains(diag, fixture) {
							t.Fatalf("stdout=%q stderr=%q", out, diag)
						}
						info, err := os.Lstat(dst)
						if existing {
							if err != nil || info.Mode().Perm() != 0640 || readFile(t, dst) != "unchanged" {
								t.Fatal("changed existing target")
							}
							if err := os.Remove(dst); err != nil {
								t.Fatal(err)
							}
						} else if !errors.Is(err, os.ErrNotExist) {
							t.Fatal("created target")
						}
					}
				})
			}
		})
	}
	if err := ln.SetDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if conn, err := ln.Accept(); err == nil {
		conn.Close()
		t.Fatal("contacted mock Bob")
	} else if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal(err)
	}
}

func TestInteractiveExports(t *testing.T) {
	h := newExecHarness(t)
	h.seedSecret(t, "sample", fixture)
	dst := filepath.Join(h.tmpDir, "out")
	src := filepath.Join(h.tmpDir, "src")
	if err := os.WriteFile(src, []byte(placeholder), 0600); err != nil {
		t.Fatal(err)
	}
	h.interactive(t, placeholder+"\n", "write", dst)
	if got := readFile(t, dst); got != fixture+"\n" {
		t.Fatalf("write: %q", got)
	}
	info, err := os.Stat(dst)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("private write: %v %v", info, err)
	}
	h.interactive(t, "", "template", src, dst, "--mode", "0640")
	after, err := os.Stat(dst)
	if err != nil || after.Mode().Perm() != 0640 || os.SameFile(info, after) || readFile(t, dst) != fixture {
		t.Fatal("expected atomic replacement with requested mode")
	}
	if !strings.Contains(h.interactive(t, "", "get", "sample", "--reveal"), fixture) {
		t.Fatal("missing reveal")
	}
	h.interactive(t, "", "shell", "--env", "K="+placeholder, "--", "/bin/sh", "-c", `test "$K" = "`+fixture+`" && test "$ALICE_SHELL" = 1`)
}

func TestNonInteractiveAgentCommands(t *testing.T) {
	h := newExecHarness(t)
	path := filepath.Join(h.tmpDir, "sample.txt")
	if err := os.WriteFile(path, []byte(fixture), 0600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"set", "sample", "--stdin"}, {"set", "env", "--from-env", "TEST_VALUE"}, {"set", "random", "--generate"},
		{"list"}, {"has", "sample", "env", "random"}, {"status", "--json"}, {"get", "sample"}, {"get", "sample", "--json"},
		{"audit"}, {"scan", path, "--json"}, {"read", path},
	} {
		cmd := h.command(t, args...)
		cmd.Stdin = strings.NewReader(fixture)
		out, err := cmd.CombinedOutput()
		if err != nil || bytes.Contains(out, []byte(fixture)) || bytes.Contains(out, []byte("from-env-fixture")) {
			t.Fatalf("%v: %v %s", args, err, out)
		}
		if args[0] == "read" && !bytes.Contains(out, []byte(placeholder)) {
			t.Fatalf("unmasked read: %s", out)
		}
	}
}
