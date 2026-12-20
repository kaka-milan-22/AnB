package mtls_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/kaka-milan-22/AnB/v3/internal/ca"
	"github.com/kaka-milan-22/AnB/v3/internal/mtls"
)

type handshakeResult struct {
	state tls.ConnectionState
	err   error
}

// Record each endpoint separately: TLS 1.3 Dial can succeed before Bob
// finishes verifying the client's certificate.
func handshake(t *testing.T, sc, cc *tls.Config) (server, client handshakeResult) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	result := make(chan handshakeResult, 1)
	deadline := time.Now().Add(5 * time.Second)
	go func() {
		raw, err := ln.Accept()
		if err != nil {
			result <- handshakeResult{err: err}
			return
		}
		defer raw.Close()
		raw.SetDeadline(deadline)
		conn := tls.Server(raw, sc)
		err = conn.Handshake()
		result <- handshakeResult{conn.ConnectionState(), err}
	}()
	conn, err := tls.DialWithDialer(&net.Dialer{Deadline: deadline}, "tcp", ln.Addr().String(), cc)
	client.err = err
	if err == nil {
		client.state = conn.ConnectionState()
		conn.Close()
	}
	return <-result, client
}

func TestHandshakePolicy(t *testing.T) {
	authority, err := ca.NewCA("private-ca", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	srvCert, srvKey, err := authority.IssueServer([]string{"localhost"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cliCert, cliKey, err := authority.IssueClient("alice-1", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	bob, err := mtls.ServerConfig(srvCert, srvKey, authority.CertPEM)
	if err != nil {
		t.Fatal(err)
	}
	alice, err := mtls.ClientConfig(cliCert, cliKey, authority.CertPEM, "localhost")
	if err != nil {
		t.Fatal(err)
	}

	t.Run("both endpoints", func(t *testing.T) {
		server, client := handshake(t, bob, alice)
		for _, r := range []handshakeResult{server, client} {
			if r.err != nil {
				t.Fatal(r.err)
			}
			if r.state.Version != tls.VersionTLS13 || r.state.CurveID != tls.X25519MLKEM768 {
				t.Fatalf("version %x, curve %v", r.state.Version, r.state.CurveID)
			}
		}
		if cn := server.state.VerifiedChains[0][0].Subject.CommonName; cn != "alice-1" {
			t.Fatalf("verified CN %q", cn)
		}
	})
	// This legacy leaf has the correct SAN, both EKUs and a valid ML-DSA-65
	// issuer signature. Use it directly in the simulated peer's tls.Config.
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "legacy"},
		DNSNames:     []string{"localhost"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, authority.Cert, pub, authority.Key)
	if err != nil {
		t.Fatal(err)
	}
	legacy := []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}
	oldDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	oldLeaf, err := x509.ParseCertificate(oldDER)
	if err != nil {
		t.Fatal(err)
	}
	oldRoots := x509.NewCertPool()
	oldRoots.AddCert(oldLeaf)
	foreign, err := ca.NewCA("foreign-ca", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	foreignCert, foreignKey, err := foreign.IssueClient("foreign", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	foreignPair, err := tls.X509KeyPair(foreignCert, foreignKey)
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name        string
		change      func(*tls.Config, *tls.Config)
		checkClient bool
		want        string
	}{
		{"traditional client KEX", func(_, cc *tls.Config) { cc.CurvePreferences = []tls.CurveID{tls.X25519} }, false, "key exchange"},
		{"traditional server KEX", func(sc, _ *tls.Config) { sc.CurvePreferences = []tls.CurveID{tls.X25519} }, false, "key exchange"},
		{"expired peer", func(sc, _ *tls.Config) { sc.Time = func() time.Time { return time.Now().Add(2 * time.Hour) } }, false, "expired"},
		{"retired client trust anchor", func(sc, cc *tls.Config) {
			sc.ClientCAs = x509.NewCertPool()
			sc.ClientCAs.AddCert(foreign.Cert)
			cc.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &cc.Certificates[0], nil }
		}, false, "unknown authority"},
		{"missing client certificate", func(_, cc *tls.Config) { cc.Certificates = nil }, false, "didn't provide a certificate"},
		{"wrong SAN", func(_, cc *tls.Config) { cc.ServerName = "wrong.invalid" }, true, "wrong.invalid"},
		{"foreign CA", func(_, cc *tls.Config) {
			cc.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &foreignPair, nil }
		}, false, "unknown authority"},
		{"old Ed25519 certificate even when trusted", func(sc, cc *tls.Config) {
			sc.Certificates = []tls.Certificate{{Certificate: [][]byte{oldDER}, PrivateKey: key}}
			cc.RootCAs = oldRoots
		}, true, "must use ML-DSA-65"},
		{"Ed25519 server signed by private CA", func(sc, _ *tls.Config) { sc.Certificates = legacy }, true, "must use ML-DSA-65"},
		{"Ed25519 client signed by private CA", func(_, cc *tls.Config) { cc.Certificates = legacy }, false, "must use ML-DSA-65"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sc, cc := bob.Clone(), alice.Clone()
			tc.change(sc, cc)
			server, client := handshake(t, sc, cc)
			err := server.err
			if tc.checkClient {
				err = client.err
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("server %v, client %v; want %q", server.err, client.err, tc.want)
			}
		})
	}
}

func TestSignCSRYieldsUsableClient(t *testing.T) {
	authority, _ := ca.NewCA("real-ca", time.Hour)
	csrPEM, keyPEM, err := ca.GenerateCSR("alice-2")
	if err != nil {
		t.Fatal(err)
	}
	certPEM, identity, err := authority.SignCSR(csrPEM, time.Hour)
	if err != nil {
		t.Fatalf("sign csr: %v", err)
	}
	if identity != "alice-2" {
		t.Fatalf("identity = %q", identity)
	}
	if _, err := mtls.ClientConfig(certPEM, keyPEM, authority.CertPEM, "localhost"); err != nil {
		t.Fatalf("signed cert + key not a valid client config: %v", err)
	}
}
