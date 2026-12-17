package server

import (
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"syscall"
	"testing"
	"time"
)

func TestHandshakeClass(t *testing.T) {
	for _, tc := range []struct {
		err          error
		n            int64
		kind, reason string
	}{
		{io.EOF, 0, "TCP_PROBE", "no_data"},
		{&net.OpError{Op: "read", Err: syscall.ECONNRESET}, 0, "TCP_PROBE", "no_data"},
		{io.EOF, -1, "HANDSHAKE_FAIL", "interrupted"},
		{io.EOF, 1, "HANDSHAKE_FAIL", "interrupted"},
		{syscall.ECONNRESET, 3, "HANDSHAKE_FAIL", "interrupted"},
		{io.ErrUnexpectedEOF, 0, "HANDSHAKE_FAIL", "interrupted"},
		{os.ErrDeadlineExceeded, 0, "HANDSHAKE_FAIL", "timeout"},
		{errors.New("EOF"), 0, "HANDSHAKE_FAIL", "handshake_error"},
		{Revoked, 0, "AUTH_FAIL", "certificate_revoked"},
		{Unregistered, 0, "AUTH_FAIL", "identity_unregistered"},
		{SPKIMismatch, 1, "AUTH_FAIL", "spki_mismatch"},
		{FingerprintMismatch, 1, "AUTH_FAIL", "fingerprint_mismatch"},
	} {
		err := fmt.Errorf("wrapped: %w", tc.err)
		if k, r := classifyHandshake(err, tc.n); k != tc.kind || r != tc.reason {
			t.Errorf("%v %d: %s %s", tc.err, tc.n, k, r)
		}
	}
}

func TestCountBeforeTLS(t *testing.T) {
	l, e := ListenTLS("127.0.0.1:0", &tls.Config{MinVersion: tls.VersionTLS13})
	if e != nil {
		t.Fatal(e)
	}
	events := make(chan string, 8)
	s := Sessions(func(*tls.Conn) { t.Error("unexpected session") }, func(k string, kv ...any) { events <- fmt.Sprint(k, ":", kv[3], ":", kv[5]) })
	done := make(chan error, 1)
	go func() { done <- s.serve(l, 8, 4, 300*time.Millisecond) }()
	defer func() { l.Close(); <-done }()
	for _, tc := range []struct {
		data, expected string
		reset, wait    bool
	}{
		{"", "TCP_PROBE:0:no_data", false, false},
		{"", "TCP_PROBE:0:no_data", true, false},
		{"\x16\x03", "HANDSHAKE_FAIL:2:interrupted", false, false},
		{"GET /", "HANDSHAKE_FAIL:5:invalid_tls", false, false},
		{"", "HANDSHAKE_FAIL:0:timeout", false, true},
	} {
		c, e := net.Dial("tcp", l.Addr().String())
		if e != nil {
			t.Fatal(e)
		}
		if tc.reset {
			if e = c.(*net.TCPConn).SetLinger(0); e != nil {
				t.Fatal(e)
			}
		}
		if tc.data != "" {
			if _, e = io.WriteString(c, tc.data); e != nil {
				t.Fatal(e)
			}
		}
		if !tc.wait {
			c.Close()
		}
		select {
		case got := <-events:
			if got != tc.expected {
				t.Errorf("got %s want %s", got, tc.expected)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("no log")
		}
		c.Close()
	}
	if s.counts.probes.Load() != 2 || s.counts.failures.Load() != 3 {
		t.Fatal("missing counters")
	}
}
