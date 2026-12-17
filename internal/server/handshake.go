package server

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

// Count below TLS. Never inspect or retain a copy of the handshake.
type countedConn struct {
	net.Conn
	received int64 // read only by the handshake goroutine before session handoff
}

func (c *countedConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.received += int64(n)
	return n, err
}

type countedListener struct{ net.Listener }

func (l countedListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &countedConn{Conn: c}, nil
}

func ListenTLS(addr string, cfg *tls.Config) (net.Listener, error) {
	l, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	return tls.NewListener(countedListener{l}, cfg), nil
}

// Authentication failures from Bob's VerifyConnection. Only constant reason
// codes cross the logging boundary. Never log err.Error() or TLS record data.
type AuthFailure uint8

const (
	InvalidPeer AuthFailure = iota + 1
	Revoked
	Unregistered
	SPKIMismatch
	FingerprintMismatch
	PolicyUnavailable
)

func (AuthFailure) Error() string { return "denied" }
func (a AuthFailure) reason() string {
	switch a {
	case Revoked:
		return "certificate_revoked"
	case Unregistered:
		return "identity_unregistered"
	case SPKIMismatch:
		return "spki_mismatch"
	case FingerprintMismatch:
		return "fingerprint_mismatch"
	case PolicyUnavailable:
		return "policy_unavailable"
	}
	return "invalid_peer"
}

func classifyHandshake(err error, received int64) (kind, reason string) {
	var auth AuthFailure
	var invalid x509.CertificateInvalidError
	var unknown x509.UnknownAuthorityError
	var verification *tls.CertificateVerificationError
	var record tls.RecordHeaderError
	var network net.Error
	switch {
	case errors.As(err, &auth):
		return "AUTH_FAIL", auth.reason()
	case errors.As(err, &invalid):
		if invalid.Reason == x509.Expired {
			if invalid.Cert != nil && time.Now().Before(invalid.Cert.NotBefore) {
				return "AUTH_FAIL", "certificate_not_yet_valid"
			}
			return "AUTH_FAIL", "certificate_expired"
		}
		return "AUTH_FAIL", "invalid_certificate"
	case errors.As(err, &unknown):
		return "AUTH_FAIL", "untrusted_ca"
	case errors.As(err, &verification):
		return "AUTH_FAIL", "certificate_verification_failed"
	case errors.As(err, &record):
		return "HANDSHAKE_FAIL", "invalid_tls"
	case errors.As(err, &network) && network.Timeout():
		return "HANDSHAKE_FAIL", "timeout"
	case errors.Is(err, io.EOF) || errors.Is(err, syscall.ECONNRESET):
		if received == 0 {
			return "TCP_PROBE", "no_data"
		}
		return "HANDSHAKE_FAIL", "interrupted"
	case errors.Is(err, io.ErrUnexpectedEOF):
		return "HANDSHAKE_FAIL", "interrupted"
	}
	// Go 1.27 exposes no typed errors for these local TLS diagnostics.
	// Narrow fallback only; never use text to suppress or downgrade a failure.
	switch msg := err.Error(); {
	case msg == "tls: client didn't provide a certificate":
		return "HANDSHAKE_FAIL", "missing_client_certificate"
	case strings.HasPrefix(msg, "tls: invalid signature by the client certificate:"), strings.HasPrefix(msg, "tls: failed to parse client certificate:"), strings.HasPrefix(msg, "tls: client certificate "):
		return "AUTH_FAIL", "invalid_certificate"
	case strings.HasPrefix(msg, "tls: client offered only unsupported versions"):
		return "HANDSHAKE_FAIL", "unsupported_version"
	}
	return "HANDSHAKE_FAIL", "handshake_error"
}

type handshakeCounters struct{ probes, failures, auth atomic.Uint64 }

func (s *Server) handshakeFailed(tc *tls.Conn, err error) {
	n := int64(-1) // A listener without instrumentation is never evidence of zero bytes.
	if c, ok := tc.NetConn().(*countedConn); ok {
		n = c.received
	}
	kind, reason := classifyHandshake(err, n)
	counter := &s.counts.failures
	switch kind {
	case "TCP_PROBE":
		counter = &s.counts.probes
	case "AUTH_FAIL":
		counter = &s.counts.auth
	}
	s.audit(kind, "remote", tc.RemoteAddr().String(), "bytes_received", n, "reason", reason, "count", counter.Add(1))
}

// Report after Serve has drained all workers, including suppressed probes.
func (s *Server) LogHandshakeTotals() {
	s.audit("HANDSHAKE_TOTALS", "tcp_probes", s.counts.probes.Load(), "handshake_failures", s.counts.failures.Load(), "auth_failures", s.counts.auth.Load())
}
