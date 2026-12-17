package access

import (
	"crypto/tls"
	"net"
	"testing"
	"time"

	"github.com/kaka-milan-22/AnB/v5/internal/ca"
	"github.com/kaka-milan-22/AnB/v5/internal/mtls"
	"github.com/kaka-milan-22/AnB/v5/internal/server"
)

func TestHandshakeAuthenticationLog(t *testing.T) {
	h := setup(t)
	cfg := h.server.Clone()
	l, e := server.ListenTLS("127.0.0.1:0", cfg)
	must(t, e)
	events := make(chan string, 16)
	srv := server.Sessions(h.s.Session, func(kind string, kv ...any) {
		for i := 0; i+1 < len(kv); i += 2 {
			if kv[i] == "reason" {
				events <- kind + "/" + kv[i+1].(string)
			}
		}
	})
	done := make(chan error, 1)
	go func() { done <- srv.Serve(l) }()
	defer func() { l.Close(); <-done }()
	reject := func(client *tls.Config, want string) {
		t.Helper()
		c, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", l.Addr().String(), client)
		if err == nil {
			c.SetDeadline(time.Now().Add(2 * time.Second))
			if out, e := round(c, encode(t, Request{Version: Version, Op: "status"})); e == nil && out.Status == "ok" {
				t.Fatal("unexpected authorization")
			}
			c.Close()
		}
		select {
		case got := <-events:
			if got != want {
				t.Fatalf("got %s want %s", got, want)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("no event", want)
		}
	}
	legacy := h.operator.Clone()
	legacy.MinVersion = tls.VersionTLS12
	legacy.MaxVersion = tls.VersionTLS12
	legacy.CurvePreferences = nil
	reject(legacy, "HANDSHAKE_FAIL/unsupported_version")
	missing := h.operator.Clone()
	missing.Certificates = nil
	reject(missing, "HANDSHAKE_FAIL/missing_client_certificate")
	reject(h.agent, "AUTH_FAIL/identity_unregistered")
	reject(h.other, "AUTH_FAIL/spki_mismatch")
	untrusted, e := ca.NewCA("untrusted", time.Hour)
	must(t, e)
	cert, key, e := untrusted.IssueClient("stranger", time.Hour)
	must(t, e)
	pair, e := tls.X509KeyPair(cert, key)
	must(t, e)
	other := h.operator.Clone()
	other.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &pair, nil }
	reject(other, "AUTH_FAIL/untrusted_ca")
	out, e := Call(l.Addr().String(), h.operator, Request{Version: Version, Op: "status"}, nil)
	must(t, e)
	if out.Status != "ok" {
		t.Fatal("normal mTLS")
	}
	id := h.p.Identities["operator"]
	h.p.Revision++
	h.p.Revoked = []string{id.Fingerprint}
	delete(h.p.Identities, "operator")
	must(t, Apply(h.dir, encode(t, h.p)))
	reject(h.operator, "AUTH_FAIL/certificate_revoked")
}

func TestExpiredHandshakeLog(t *testing.T) {
	authority, e := ca.NewCA("temporary", time.Hour)
	must(t, e)
	sc, sk, e := authority.IssueServer([]string{"localhost"}, time.Hour)
	must(t, e)
	cc, ck, e := authority.IssueClient("expired", -10*time.Second)
	must(t, e)
	s, e := mtls.ServerConfig(sc, sk, authority.CertPEM)
	must(t, e)
	c, e := mtls.ClientConfig(cc, ck, authority.CertPEM, "localhost")
	must(t, e)
	l, e := server.ListenTLS("127.0.0.1:0", s)
	must(t, e)
	event := make(chan string, 1)
	srv := server.Sessions(func(*tls.Conn) { t.Error("expired") }, func(k string, kv ...any) { event <- k + "/" + kv[5].(string) })
	done := make(chan error, 1)
	go func() { done <- srv.Serve(l) }()
	defer func() { l.Close(); <-done }()
	conn, e := tls.Dial("tcp", l.Addr().String(), c)
	if e == nil {
		conn.SetReadDeadline(time.Now().Add(time.Second))
		conn.Read(make([]byte, 1))
		conn.Close()
	}
	select {
	case got := <-event:
		if got != "AUTH_FAIL/certificate_expired" {
			t.Fatal(got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no expiry event")
	}
}
