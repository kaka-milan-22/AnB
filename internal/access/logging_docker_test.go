//go:build anb_docker_test

package access

import (
	"archive/tar"
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/creack/pty"
	"github.com/kaka-milan-22/AnB/v5/internal/crypto"
)

func TestBobLookupDocker(t *testing.T) {
	h := setup(t)
	testBobDocker(t, h, func(t *testing.T, addr string) {
		for _, op := range []string{"has", "metadata"} {
			r := Request{Version: Version, Op: op, Key: "dev.test"}
			if _, err := Call(addr, h.operator, r, nil); !errors.Is(err, ErrKeyNotFound) {
				t.Fatal("missing classification")
			}
			r.Key = "dev.hidden"
			out, err := Call(addr, h.operator, r, nil)
			if err != nil || len(out.Entries) != 1 || out.Entries[0].Key != r.Key || out.Plaintext != "" || out.RevealBytes != nil {
				t.Fatal("invalid public lookup")
			}
		}
	}, "default")
}

// Use only an explicitly selected local image, anonymous volume, random host
// port and disposable credentials. Never attach to a pre-existing container.
func TestBobLoggingDocker(t *testing.T) {
	testBobDocker(t, setup(t), nil, "default", "debug", "warn", "error")
}

func testBobDocker(t *testing.T, h *rig, exercise func(*testing.T, string), levels ...string) {
	image := os.Getenv("ANB_TEST_IMAGE")
	if image == "" {
		t.Fatal("set ANB_TEST_IMAGE")
	}
	const password = "synthetic-only-test-401"
	env, e := crypto.Wrap(make([]byte, 32), password)
	must(t, e)
	env.ID = 1
	envelope, e := crypto.MarshalEnvelopeFile(&crypto.EnvelopeFile{Current: 1, Keys: []crypto.Envelope{*env}})
	must(t, e)
	pair := h.server.Certificates[0]
	key, e := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	must(t, e)
	policy := encode(t, h.p)
	vault, e := os.ReadFile(h.s.vault.VaultPath())
	must(t, e)
	var buf bytes.Buffer
	ar := tar.NewWriter(&buf)
	must(t, ar.WriteHeader(&tar.Header{Name: "fixture/", Mode: 0700, Uid: 65532, Gid: 65532, Typeflag: tar.TypeDir}))
	for name, b := range map[string][]byte{
		"ca.crt": h.roots, "server.crt": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.Certificate[0]}),
		"server.key":    pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}),
		"envelope.json": envelope, "vault.json": vault, "policy.json": policy, "policy.sha256": []byte(Digest(policy)),
	} {
		must(t, ar.WriteHeader(&tar.Header{Name: "fixture/" + name, Mode: 0600, Uid: 65532, Gid: 65532, Size: int64(len(b))}))
		_, e = ar.Write(b)
		must(t, e)
	}
	must(t, ar.Close())
	docker := func(args ...string) string {
		t.Helper()
		c := exec.Command("docker", args...)
		b, e := c.CombinedOutput()
		if e != nil {
			t.Fatalf("docker %s: %v %s", args[0], e, b)
		}
		return strings.TrimSpace(string(b))
	}
	for _, level := range levels {
		t.Run(level, func(t *testing.T) {
			args := []string{"create", "-it", "--pull=never", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges", "-v", "/state", "-p", "127.0.0.1::8443", image, "serve", "--dir", "/state/fixture", "--addr", ":8443"}
			if level != "default" {
				args = append(args, "--log-level", level)
			}
			id := docker(args...)
			if !fpRE.MatchString(id) {
				t.Fatal("unexpected container ID")
			}
			defer docker("rm", "-fv", id)
			cp := exec.Command("docker", "cp", "-a", "-", id+":/state")
			cp.Stdin = bytes.NewReader(buf.Bytes())
			cp.Stderr = os.Stderr
			must(t, cp.Run())
			start := exec.Command("docker", "start", "-ai", id)
			terminal, e := pty.Start(start)
			must(t, e)
			defer func() { terminal.Close(); start.Process.Kill(); start.Wait() }()
			logs := func() string { return docker("logs", id) }
			await := func(marker string) {
				t.Helper()
				for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); {
					if strings.Contains(logs(), marker) {
						return
					}
					time.Sleep(100 * time.Millisecond)
				}
				t.Fatalf("missing %s, state %s", marker, docker("inspect", "--format", "{{.State.Status}}", id))
			}
			// docker logs can buffer the unterminated prompt. Read the attached PTY.
			prompt := make(chan bool, 1)
			go func() {
				var b bytes.Buffer
				var one [1]byte
				for b.Len() < 4096 {
					if _, err := terminal.Read(one[:]); err != nil {
						break
					}
					b.WriteByte(one[0])
					if strings.HasSuffix(b.String(), "Bob master password: ") {
						prompt <- true
						return
					}
				}
				prompt <- false
			}()
			select {
			case ok := <-prompt:
				if !ok {
					t.Fatal("unexpected prompt")
				}
			case <-time.After(8 * time.Second):
				t.Fatal("no password prompt on PTY")
			}

			_, e = terminal.WriteString(password + "\r")
			must(t, e)
			if level == "default" || level == "debug" {
				await(`"kind":"SERVING"`)
			} else {
				time.Sleep(2 * time.Second)
			}
			addr := docker("port", id, "8443/tcp")
			if !strings.HasPrefix(addr, "127.0.0.1:") || addr == "127.0.0.1:8443" {
				t.Fatal("unexpected port")
			}
			if exercise != nil {
				exercise(t, addr)
				docker("stop", "-t", "5", id)
				return
			}
			probe := func(data string) {
				c, e := net.DialTimeout("tcp", addr, time.Second)
				must(t, e)
				if data != "" {
					_, e = c.Write([]byte(data))
					must(t, e)
				}
				c.Close()
			}
			for range 3 {
				probe("")
				time.Sleep(time.Second)
			}
			first := logs()
			if strings.Contains(first, "HANDSHAKE_FAIL") || strings.Contains(first, "AUTH_FAIL") || strings.Contains(first, "TCP_PROBE") != (level == "debug") {
				t.Fatal("probe classification")
			}
			if level == "debug" && strings.Count(first, "TCP_PROBE") < 3 {
				t.Fatal("lost probes")
			}
			probe("\x16\x03")
			probe("GET /fixture HTTP/1.0\r\n\r\n")
			if level != "error" {
				await("invalid_tls")
				await("interrupted")
			}
			_, e = Call(addr, h.agent, Request{Version: Version, Op: "status"}, nil)
			if e == nil {
				t.Fatal("unregistered client")
			}
			await("identity_unregistered")
			out, e := Call(addr, h.operator, Request{Version: Version, Op: "status"}, nil)
			must(t, e)
			if out.Status != "ok" {
				t.Fatal("status failed")
			}
			await(`"kind":"ALLOW"`)
			docker("stop", "-t", "5", id)
			if level == "default" || level == "debug" {
				await("HANDSHAKE_TOTALS")
			}
			log := logs()
			for _, bad := range []string{password, "synthetic-value", "PRIVATE KEY", "GET /fixture"} {
				if strings.Contains(log, bad) {
					t.Fatal("log disclosure")
				}
			}
			t.Logf("probes logged=%d handshake warnings=%d auth failures=%d allows=%d", strings.Count(log, "TCP_PROBE"), strings.Count(log, "HANDSHAKE_FAIL"), strings.Count(log, "AUTH_FAIL"), strings.Count(log, `"kind":"ALLOW"`))
		})
	}
}
