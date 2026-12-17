//go:build darwin && arm64 && anb_docker_test

// Local OrbStack harness. Software keys exist only in this test process.
package docker_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json/v2"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/kaka-milan-22/AnB/v5/internal/access"
	"github.com/kaka-milan-22/AnB/v5/internal/ca"
	"github.com/kaka-milan-22/AnB/v5/internal/crypto"

	"github.com/kaka-milan-22/AnB/v5/internal/localvault"
	"github.com/kaka-milan-22/AnB/v5/internal/mtls"
)

type simulated struct{ key *ecdsa.PrivateKey }

func (s simulated) Approve(c access.Challenge) ([]byte, error) {
	digest := c.SigningDigest()
	if c.Operation != "overwrite" || len(c.Keys) != 1 || c.Keys[0] != "dev.cryptokit-docker" {
		return nil, errors.New("unexpected request")
	}
	return ecdsa.SignASN1(rand.Reader, s.key, digest[:])
}
func TestDockerRC1(t *testing.T) {
	if err := run(); err != nil {
		t.Fatal(err)
	}
}
func run() error {
	const name = "anb-docker-test"
	const target = "dev.cryptokit-docker"
	dir, err := os.MkdirTemp("", "anb-cryptokit-smoke-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	authority, err := ca.NewCA("temporary-ca", time.Hour)
	if err != nil {
		return err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	proof, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	spki, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		return err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: name}}, key)
	if err != nil {
		return fmt.Errorf("CSR: %w", err)
	}
	cert, err := authority.SignOperator(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr}), sha256.Sum256(spki), time.Hour)
	if err != nil {
		return err
	}
	fmt.Println("PASS synthetic CSR and ML-DSA-65 issuer")
	block, _ := pem.Decode(cert)
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return err
	}
	approval, err := proof.PublicKey.Bytes()
	if err != nil {
		return err
	}
	client, err := mtls.SignerClient(leaf, key, authority.CertPEM, "localhost")
	if err != nil {
		return err
	}
	policy, err := json.Marshal(access.Policy{Version: access.Version, Revision: 1, Default: "deny", TTL: 90, Identities: map[string]access.Identity{
		name: {Role: access.Role, Rate: 5, Fingerprint: access.Digest(leaf.Raw), SPKI: access.Digest(spki), Approval: hex.EncodeToString(approval)},
	}, Executors: map[string]access.Executor{}, Revoked: []string{}})
	if err != nil {
		return err
	}
	if err = access.Apply(dir, policy); err != nil {
		return err
	}
	master, err := crypto.NewMasterKey()
	if err != nil {
		return err
	}
	en, err := crypto.Wrap(master, "synthetic-isolated-only")
	if err != nil {
		return err
	}
	en.ID = 1
	envelope, err := crypto.MarshalEnvelopeFile(&crypto.EnvelopeFile{Keys: []crypto.Envelope{*en}, Current: 1})
	if err != nil {
		return err
	}
	crypto.Wipe(master)
	v := localvault.Open(dir)
	data, err := v.Load()
	if err != nil {
		return err
	}
	if err = v.Save(data); err != nil {
		return err
	}

	sc, sk, err := authority.IssueServer([]string{"localhost"}, time.Hour)
	if err != nil {
		return err
	}
	for n, b := range map[string][]byte{"ca.crt": authority.CertPEM, "server.crt": sc, "server.key": sk, "envelope.json": envelope} {
		if err = os.WriteFile(dir+"/"+n, b, 0600); err != nil {
			return err
		}
	}
	tool := os.Getenv("ANB_TEST_TOOL_DIR")
	if tool == "" || os.Getenv("ANB_TEST_IMAGE") == "" {
		t.Fatal("set ANB_TEST_TOOL_DIR and ANB_TEST_IMAGE")
	}
	run := func(args ...string) (string, error) {
		c := exec.Command(tool+"docker-local", args...)
		c.Stderr = os.Stderr
		b, e := c.Output()
		return strings.TrimSpace(string(b)), e
	}
	vol := "anb-smoke-" + access.Digest(spki)[:24]
	if _, err = run("volume", "create", vol); err != nil {
		return err
	}
	defer run("volume", "rm", vol)
	ar, err := exec.Command("/usr/bin/tar", "--format", "ustar", "--no-mac-metadata", "--no-xattrs", "--no-acls", "-cf", "-", "-C", dir, "ca.crt", "server.crt", "server.key", "envelope.json", "vault.json", "policy.json", "policy.sha256").Output()
	if err != nil {
		return err
	}
	loader := exec.Command("/bin/bash", tool+"import-state.sh", vol)
	loader.Stdin = bytes.NewReader(ar)
	loader.Stderr = os.Stderr
	if err = loader.Run(); err != nil {
		return err
	}
	id, err := run("run", "--pull=never", "-d", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--network", "anb-v4-private", "-p", "127.0.0.1::8443", "--mount", "type=volume,src="+vol+",dst=/state", "-e", "ANB_BOB_PASSWORD=synthetic-isolated-only", os.Getenv("ANB_TEST_IMAGE"))
	if err != nil {
		return err
	}
	defer run("rm", "-f", id)
	time.Sleep(time.Second * 2)
	addr, err := run("port", id, "8443/tcp")
	if err != nil || !strings.HasPrefix(addr, "127.0.0.1:") {
		return errors.New("invalid local port")
	}
	fmt.Println("isolated docker address", addr)
	_, err = access.Call(addr, client, access.Request{Version: access.Version, Op: "has", Key: target}, nil)
	if err == nil || !strings.Contains(err.Error(), "无法确认密钥是否存在") || !strings.Contains(err.Error(), "operation refused") {
		return fmt.Errorf("ambiguous has: %v", err)
	}
	fmt.Println("PASS rc.1 ambiguous has")
	result, err := access.Call(addr, client, access.Request{Version: access.Version, Op: "create", Key: target, Value: "test-only"}, nil)
	if err != nil {
		return err
	}
	if result.Status != "ok" || result.Identity != name || result.Role != access.Role {
		return errors.New("unexpected result")
	}
	result, err = access.Call(addr, client, access.Request{Version: access.Version, Op: "overwrite", Key: target, Value: "second"}, simulated{proof})
	if err != nil || result.Status != "ok" {
		return errors.New("approval failed")
	}
	result, err = access.Call(addr, client, access.Request{Version: access.Version, Op: "has", Key: target}, nil)
	if err != nil || len(result.Entries) != 1 || result.Entries[0].Key != target {
		return errors.New("missing synthetic commit")
	}
	fmt.Println("PASS RC1 mTLS, simulated signature, create, has")
	return nil
}
