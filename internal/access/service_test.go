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

	"github.com/kaka-milan-22/AnB/v5/internal/ca"
	"github.com/kaka-milan-22/AnB/v5/internal/keystore"
	"github.com/kaka-milan-22/AnB/v5/internal/localvault"
	"github.com/kaka-milan-22/AnB/v5/internal/mtls"
	"github.com/kaka-milan-22/AnB/v5/internal/server"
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
	server                 *tls.Config
	roots                  []byte
	ca                     *x509.Certificate
	dir, addr              string
	s                      *Service
	p                      *Policy
	operator, agent, other *tls.Config
	approval               *ecdsa.PrivateKey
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
	legacy := func(cn string) *tls.Config {
		ac, ak, e := ca1.IssueClient(cn, time.Hour)
		must(t, e)
		c, e := mtls.ClientConfig(ac, ak, ca1.CertPEM, "localhost")
		must(t, e)
		return c
	}
	h.agent = legacy("agent-default")
	h.other = legacy("operator")
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, e)
	h.approval, e = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, e)
	csr, e := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "operator"}}, key)
	must(t, e)
	spki, e := x509.MarshalPKIXPublicKey(key.Public())
	must(t, e)
	cert, e := ca1.SignOperator(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr}), sha256.Sum256(spki), time.Hour)
	must(t, e)
	blk, _ := pem.Decode(cert)
	leaf, e := x509.ParseCertificate(blk.Bytes)
	must(t, e)
	h.operator, e = mtls.SignerClient(leaf, key, ca1.CertPEM, "localhost")
	must(t, e)
	operator := pins(leaf, Role)
	pub, e := h.approval.PublicKey.Bytes()
	must(t, e)
	operator.Approval = hex.EncodeToString(pub)
	h.p = &Policy{Version: Version, Revision: 1, Default: "deny", TTL: 30, Identities: map[string]Identity{"operator": operator}, Executors: map[string]Executor{"github-read": {Kind: "github-read", Key: "dev.gh-token", Repo: "sample/project"}}}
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
	c := dial(t, h, h.operator)
	st := c.ConnectionState()
	if st.Version != tls.VersionTLS13 || st.CurveID != tls.X25519MLKEM768 {
		t.Fatal("transport downgraded")
	}
	r, e := round(c, []byte(`{"version":401,"op":"status"}`))
	must(t, e)
	if r.Status != "ok" {
		t.Fatalf("status %+v", r)
	}
	if r, e := round(dial(t, h, h.other), []byte(`{"version":401,"op":"status"}`)); e == nil && r.Status == "ok" {
		t.Fatal("same-name replacement accepted")
	}
	leaf := h.operator.Certificates[0].Leaf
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

func TestWireBoundary(t *testing.T) {
	h := setup(t)
	for _, line := range []string{
		`{"version":4,"op":"status"}`, `{"version":4,"op":"create","key":"dev.other","value":"x"}`,
		`{"version":401,"op":"decryptMany"}`, `{"version":401,"op":"status","role":"human"}`, `{"version":401,"op":"status","op":"list"}`,
		`{"version":401,"op":"approve","ticket":"old"}`,
	} {
		r, e := round(dial(t, h, h.operator), []byte(line))
		must(t, e)
		if r.Error == "" || r.Plaintext != "" || r.Challenge != nil {
			t.Fatal(line)
		}
	}
	if _, e := Call(h.addr, h.agent, Request{Version: Version, Op: "status"}, nil); e == nil {
		t.Fatal("legacy agent")
	}
	leaf := *h.operator.Certificates[0].Leaf
	leaf.Extensions = nil
	if _, ok := h.p.peer(&leaf, time.Now()); ok {
		t.Fatal("unmarked certificate")
	}
}

func TestLiveRevocation(t *testing.T) {
	h := setup(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go h.s.Watch(ctx)
	c := dial(t, h, h.operator)
	old := h.p.Identities["operator"]
	delete(h.p.Identities, "operator")
	h.p.Revoked = []string{old.Fingerprint}
	h.p.Revision++
	must(t, Apply(h.dir, encode(t, h.p)))
	if r, e := round(c, []byte(`{"version":401,"op":"status"}`)); e == nil && r.Error == "" {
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
