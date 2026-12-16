package access

import (
	"crypto"
	"crypto/tls"
	"errors"
	"io"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestAmbiguousHasAndDeniedScope(t *testing.T) {
	h := setup(t)
	has := func(k string) error {
		_, e := Call(h.addr, h.agent, Request{Version: 4, Op: "has", Key: k}, nil)
		return e
	}
	must(t, has("dev.gh-token"))
	e := has("dev.gh-absent")
	if e == nil || !strings.Contains(e.Error(), "无法确认密钥是否存在") || !strings.Contains(e.Error(), "operation refused") || errors.Is(e, ErrPolicy) {
		t.Fatal(e)
	}
	for _, k := range []string{"prod.gh-token", "prod.gh-absent"} {
		if e := has(k); e != ErrPolicy {
			t.Fatal(e)
		}
	}
	if responseError("create", "OUTCOME_UNKNOWN") != ErrUnknown || strings.Contains(responseError("has", "sensitive detail").Error(), "sensitive detail") {
		t.Fatal("unsafe error classification")
	}
}

func TestReviewBinding(t *testing.T) {
	h := setup(t)
	req := Request{Version: 4, Op: "create", Key: "dev.gh-new", Value: "synthetic-value"}
	c := dial(t, h, h.human)
	out, e := round(c, encode(t, req))
	must(t, e)
	if out.Challenge == nil {
		t.Fatal("no challenge")
	}
	ch := *out.Challenge
	if !ch.matches(req) || strings.Contains(string(encode(t, ch)), req.Value) {
		t.Fatal("unsafe review")
	}
	for _, modify := range []func(*Challenge){
		func(v *Challenge) { v.Operation = "delete" },
		func(v *Challenge) { v.Keys = []string{"dev.hidden"} },
		func(v *Challenge) { v.Target = "elsewhere" },
		func(v *Challenge) { v.Namespaces = []string{"prod"} },
		func(v *Challenge) { v.Parameters = randomID() },
	} {
		changed := ch
		modify(&changed)
		if changed.matches(req) {
			t.Fatal("misleading summary")
		}
	}
	req.Value = "other"
	if ch.matches(req) {
		t.Fatal("unbound parameters")
	}
}

func TestHumanConnectionCannotBeShared(t *testing.T) {
	h := setup(t)
	cache := tls.NewLRUClientSessionCache(2)
	for _, cfg := range []*tls.Config{h.human, h.agent} {
		client := cfg.Clone()
		client.ClientSessionCache = cache
		c := dial(t, h, client)
		if c.ConnectionState().DidResume {
			t.Fatal("session reused")
		}
		req := encode(t, Request{Version: 4, Op: "status"})
		out, e := round(c, req)
		must(t, e)
		if out.Identity != cfg.Certificates[0].Leaf.Subject.CommonName {
			t.Fatal("identity confusion")
		}
		if _, e = round(c, req); e == nil {
			t.Fatal("second operation on same connection")
		}
	}
}

func TestIdleTLSExpires(t *testing.T) {
	if testing.Short() {
		t.Skip("real Bob 15s read deadline")
	}
	t.Parallel()
	h := setup(t)
	c := dial(t, h, h.human)
	must(t, c.SetDeadline(time.Now().Add(22*time.Second)))
	start := time.Now()
	var b [1]byte
	if n, e := c.Read(b[:]); n != 0 || e == nil || time.Since(start) < 13*time.Second || time.Since(start) > 21*time.Second {
		t.Fatalf("expected Bob idle close, got %d %v after %v", n, e, time.Since(start))
	}
}

type cancelledReview struct{ err error }

func (p cancelledReview) Approve(Challenge) ([]byte, error) { return nil, p.err }
func TestReviewErrorPreserved(t *testing.T) {
	h := setup(t)
	for _, msg := range []string{"cancelled", "biometry unavailable"} {
		reason := errors.New(msg)
		out, e := Call(h.addr, h.human, reveal(), cancelledReview{reason})
		if !errors.Is(e, reason) || out.Plaintext != "" {
			t.Fatal(e)
		}
	}
}

type countingTLS struct {
	crypto.Signer
	signatures atomic.Int32
}

func (s *countingTLS) Sign(r io.Reader, b []byte, opts crypto.SignerOpts) ([]byte, error) {
	s.signatures.Add(1)
	return s.Signer.Sign(r, b, opts)
}
func TestIndependentSignatureCounts(t *testing.T) {
	h := setup(t)
	cert := &h.human.Certificates[0]
	signer := &countingTLS{Signer: cert.PrivateKey.(crypto.Signer)}
	cert.PrivateKey = signer
	approvals := 0
	p := mockApproval{key: h.approval, before: func() { approvals++ }}
	for i, op := range []string{"status", "list", "metadata", "reveal"} {
		r := Request{Version: 4, Op: op}
		if i >= 2 {
			r.Key = "dev.gh-token"
		}
		_, e := Call(h.addr, h.human, r, p)
		must(t, e)
		if signer.signatures.Load() != int32(i+1) || approvals != i/3 {
			t.Fatalf("%s: TLS=%d approval=%d", op, signer.signatures.Load(), approvals)
		}
	}
}
