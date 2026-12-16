package access

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json/v2"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/kaka-milan-22/AnB/v4/internal/ca"
	"github.com/kaka-milan-22/AnB/v4/internal/keystore"
	"github.com/kaka-milan-22/AnB/v4/internal/localvault"
	"github.com/kaka-milan-22/AnB/v4/internal/mtls"
	"github.com/kaka-milan-22/AnB/v4/internal/server"
)

func must(t *testing.T, e error) {
	t.Helper()
	if e != nil {
		t.Fatal(e)
	}
}

func encode(t *testing.T, v any) []byte {
	b, e := json.Marshal(v, json.Deterministic(true))
	must(t, e)
	return b
}

type rig struct {
	server              *tls.Config
	roots               []byte
	ca                  *x509.Certificate
	dir, addr           string
	s                   *Service
	p                   *Policy
	human, agent, other *tls.Config
	approval            *ecdsa.PrivateKey
}

func pins(c *x509.Certificate, role string) Identity {
	return Identity{Role: role, SPKI: Digest(c.RawSubjectPublicKeyInfo), Fingerprint: Digest(c.Raw), Rate: 100}
}

func setup(t *testing.T) *rig {
	h := &rig{dir: t.TempDir()}
	ca1, e := ca.NewCA("test-ca", time.Hour)
	if e == nil {
		h.roots = ca1.CertPEM
		h.ca = ca1.Cert
	}
	must(t, e)
	sc, sk, e := ca1.IssueServer([]string{"localhost"}, time.Hour)
	must(t, e)
	cfg, e := mtls.ServerConfig(sc, sk, ca1.CertPEM)
	must(t, e)
	agent := func() *tls.Config {
		ac, ak, e := ca1.IssueClient("agent-default", time.Hour)
		must(t, e)
		c, e := mtls.ClientConfig(ac, ak, ca1.CertPEM, "localhost")
		must(t, e)
		return c
	}
	h.agent = agent()
	h.other = agent()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, e)
	h.approval, e = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, e)
	csr, e := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "operator"}}, key)
	must(t, e)
	spki, e := x509.MarshalPKIXPublicKey(key.Public())
	must(t, e)
	cert, e := ca1.SignHuman(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr}), sha256.Sum256(spki), time.Hour)
	must(t, e)
	blk, _ := pem.Decode(cert)
	leaf, e := x509.ParseCertificate(blk.Bytes)
	must(t, e)
	h.human, e = mtls.SignerClient(leaf, key, ca1.CertPEM, "localhost")
	must(t, e)
	human := pins(leaf, "human")
	pub, e := h.approval.PublicKey.Bytes()
	must(t, e)
	human.Approval = hex.EncodeToString(pub)
	ai := pins(h.agent.Certificates[0].Leaf, "agent")
	ai.Policy = "dev"
	h.p = &Policy{Version: 4, Revision: 1, Default: "deny", TTL: 30, Identities: map[string]Identity{"operator": human, "agent-default": ai}, Policies: map[string]Scope{"dev": {Namespaces: []string{"dev"}, Prefixes: []string{"gh-"}, Operations: []string{"metadata", "create", "exec"}, Executors: []string{"github-read"}}}, Executors: map[string]Executor{"github-read": {Kind: "github-read", Key: "dev.gh-token", Repo: "sample/project"}}}
	must(t, Apply(h.dir, encode(t, h.p)))
	store := keystore.New(nil)
	store.Hold(make([]byte, 32), 0)
	t.Cleanup(store.Zeroize)
	v := localvault.Open(h.dir)
	data, e := v.Load()
	must(t, e)
	for _, k := range []string{"dev.gh-token", "prod.gh-token", "dev.hidden"} {
		packed, e := store.Encrypt(k, []byte("synthetic-value"))
		must(t, e)
		data.Set(k, localvault.SecretEntry{Value: packed})
	}
	must(t, v.Save(data))
	audit := func(kind string, kv ...any) {}
	h.s, e = New(h.dir, store, audit)
	must(t, e)
	cfg.VerifyConnection = h.s.VerifyConnection
	cfg.SessionTicketsDisabled = true
	h.server = cfg.Clone()
	l, e := tls.Listen("tcp", "127.0.0.1:0", cfg)
	must(t, e)
	h.addr = l.Addr().String()
	done := make(chan struct{})
	go func() { defer close(done); server.Sessions(h.s.Session, audit).Serve(l) }()
	t.Cleanup(func() { l.Close(); <-done })
	return h
}

func dial(t *testing.T, h *rig, cfg *tls.Config) *tls.Conn {
	c, e := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", h.addr, cfg)
	must(t, e)
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(4 * time.Second))
	return c
}

func round(c *tls.Conn, b []byte) (Response, error) {
	if _, e := c.Write(append(b, '\n')); e != nil {
		return Response{}, e
	}
	line, e := bufio.NewReader(c).ReadBytes('\n')
	if e != nil {
		return Response{}, e
	}
	var out Response
	e = Decode(line, &out)
	return out, e
}

func TestMixedTLS(t *testing.T) {
	h := setup(t)
	for _, cfg := range []*tls.Config{h.agent, h.human} {
		c := dial(t, h, cfg)
		st := c.ConnectionState()
		if st.Version != tls.VersionTLS13 || st.CurveID != tls.X25519MLKEM768 {
			t.Fatal("transport downgraded")
		}
		r, e := round(c, []byte(`{"version":4,"op":"status"}`))
		must(t, e)
		if r.Status != "ok" {
			t.Fatalf("status %+v", r)
		}
	}
	if r, e := round(dial(t, h, h.other), []byte(`{"version":4,"op":"status"}`)); e == nil && r.Status == "ok" {
		t.Fatal("same-name replacement accepted")
	}
	leaf := h.human.Certificates[0].Leaf
	if ca.CheckCertificate(leaf) == nil {
		t.Fatal("global relaxation")
	}
	if _, ok := h.p.peer(leaf, leaf.NotAfter); ok {
		t.Fatal("expired leaf")
	}
	id := h.p.Identities["operator"]
	id.SPKI = Digest(nil)
	h.p.Identities["operator"] = id
	if _, ok := h.p.peer(leaf, time.Now()); ok {
		t.Fatal("SPKI mismatch")
	}
}

func TestAgentBoundary(t *testing.T) {
	h := setup(t)
	for _, line := range []string{`{"op":"decrypt","key":"dev.gh-token","packed":"x"}`, `{"version":4,"op":"decryptMany"}`, `{"version":4,"op":"status","role":"human"}`, `{"version":4,"op":"status","op":"list"}`, `{"version":4,"op":"metadata","key":"prod.gh-token"}`, `{"version":4,"op":"has","key":"dev.hidden"}`, `{"version":4,"op":"create","key":"dev.gh-token","value":"bad"}`, `{"version":4,"op":"create","key":"default.gh-token","value":"bad"}`, `{"version":4,"op":"exec","executor":"github-read","args":["sh"]}`, `{"version":4,"op":"delete","key":"dev.gh-token"}`, `{"version":4,"op":"reveal","key":"dev.gh-token"}`} {
		r, e := round(dial(t, h, h.agent), []byte(line))
		must(t, e)
		if r.Error == "" || r.Plaintext != "" || r.Challenge != nil {
			t.Fatalf("allowed %s", line)
		}
	}
	r, e := round(dial(t, h, h.agent), []byte(`{"version":4,"op":"list"}`))
	must(t, e)
	if len(r.Entries) != 1 || r.Entries[0].Key != "dev.gh-token" {
		t.Fatal(r)
	}
	r, e = round(dial(t, h, h.agent), []byte(`{"version":4,"op":"create","key":"dev.gh-new","value":"new"}`))
	must(t, e)
	if r.Status != "ok" {
		t.Fatal(r)
	}
}

func TestLiveRevocation(t *testing.T) {
	h := setup(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go h.s.Watch(ctx)
	c := dial(t, h, h.agent)
	old := h.p.Identities["agent-default"]
	delete(h.p.Identities, "agent-default")
	h.p.Revoked = []string{old.Fingerprint}
	h.p.Revision++
	must(t, Apply(h.dir, encode(t, h.p)))
	if r, e := round(c, []byte(`{"version":4,"op":"status"}`)); e == nil && r.Error == "" {
		t.Fatal("revoked session")
	}
	if e := Apply(h.dir, encode(t, h.p)); e == nil {
		t.Fatal("version replay")
	}
	must(t, os.WriteFile(filepath.Join(h.dir, "policy.json"), []byte("{}"), 0600))
	if _, e := Load(h.dir); e == nil {
		t.Fatal("checkpoint ignored")
	}
}
