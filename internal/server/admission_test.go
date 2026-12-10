package server

import (
	"crypto/tls"
	"github.com/kaka-milan-22/AnB/v3/internal/authz"
	"net"
	"testing"
	"time"
)

// Exercise each bound with two idle loopback sockets and a short test deadline.
func TestAdmissionAndHandshakeDeadline(t *testing.T) {
	for _, limits := range []struct {
		name               string
		active, handshakes int
	}{
		{"total", 1, 2}, {"handshakes", 2, 1},
	} {
		t.Run(limits.name, func(t *testing.T) {
			ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return nil, nil }})
			if err != nil {
				t.Fatal(err)
			}
			s := New(nil, &authz.Policy{}, func(string, ...any) {})
			done := make(chan error, 1)
			go func() { done <- s.serve(ln, limits.active, limits.handshakes, 500*time.Millisecond) }()
			defer func() { ln.Close(); <-done }()
			dial := func() net.Conn {
				c, err := net.Dial("tcp", ln.Addr().String())
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { c.Close() })
				return c
			}
			first := dial()
			second := dial()
			closed := func(c net.Conn, within time.Duration) {
				t.Helper()
				c.SetReadDeadline(time.Now().Add(within))
				var b [1]byte
				_, err := c.Read(b[:])
				if e, ok := err.(net.Error); err == nil || (ok && e.Timeout()) {
					t.Fatal("socket did not close")
				}
			}
			closed(second, 300*time.Millisecond)
			closed(first, 2*time.Second)
		})
	}
}
