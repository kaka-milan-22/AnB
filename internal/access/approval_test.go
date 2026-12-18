package access

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"fmt"

	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type mockApproval struct {
	key    *ecdsa.PrivateKey
	before func()
	deny   bool
}

func (m mockApproval) Approve(c Challenge) ([]byte, error) {
	h := c.SigningDigest()
	if m.deny || c.Requester != "operator" {
		return nil, errors.New("cancelled")
	}
	sig, e := ecdsa.SignASN1(rand.Reader, m.key, h[:])
	if m.before != nil {
		m.before()
	}
	return sig, e
}

func reveal() Request { return Request{Version: Version, Op: "reveal", Key: "dev.gh-token"} }
func (h *rig) approved(t *testing.T) *transaction {
	t.Helper()
	tx := &transaction{peer: h.operator.Certificates[0].Leaf, request: reveal(), ctx: t.Context(), id: randomID(), channel: randomID()}
	if !h.s.begin(tx) || tx.challenge == nil {
		t.Fatal("challenge missing")
	}
	digest := tx.challenge.signingDigest()
	sig, e := ecdsa.SignASN1(rand.Reader, h.approval, digest[:])
	must(t, e)
	tx.signature = sig
	return tx
}

func TestApprovalRoundTrip(t *testing.T) {
	h := setup(t)
	out, e := Call(h.addr, h.operator, reveal(), mockApproval{key: h.approval})
	must(t, e)
	if out.Plaintext != "synthetic-value" {
		t.Fatal("missing approved reveal")
	}
	for _, p := range []Provider{nil, mockApproval{key: h.approval, deny: true}, mockApproval{key: h.operator.Certificates[0].PrivateKey.(*ecdsa.PrivateKey)}} {
		if _, e := Call(h.addr, h.operator, reveal(), p); e == nil {
			t.Fatal("accepted missing, declined or TLS-key signature")
		}
	}
}

func TestApprovalInvalidatedAfterSigning(t *testing.T) {
	for _, change := range []string{"policy", "approval-key", "revocation", "renewal"} {
		t.Run(change, func(t *testing.T) {
			h := setup(t)
			signed := false
			p := mockApproval{key: h.approval, before: func() {
				signed = true
				h.p.Revision++
				id := h.p.Identities["operator"]
				switch change {
				case "policy":
					id.Rate++
				case "approval-key":
					fresh, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
					must(t, e)
					raw, e := fresh.PublicKey.Bytes()
					must(t, e)
					id.Approval = fmt.Sprintf("%x", raw)
				case "revocation", "renewal":
					h.p.Revoked = []string{id.Fingerprint}
					id.Fingerprint = randomID()
				}
				if change == "revocation" {
					delete(h.p.Identities, "operator")
				} else {
					h.p.Identities["operator"] = id
				}
				must(t, Apply(h.dir, encode(t, h.p)))
			}}
			if out, e := Call(h.addr, h.operator, reveal(), p); !signed || e == nil || out.Plaintext != "" {
				t.Fatal("stale approval accepted")
			}
		})
	}
}

func TestSingleConsumption(t *testing.T) {
	h := setup(t)
	tx := h.approved(t)
	var successes atomic.Int32
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() {
			if h.s.commit(tx).Plaintext != "" {
				successes.Add(1)
			}
		})
	}
	wg.Wait()
	if successes.Load() != 1 {
		t.Fatalf("commits %d", successes.Load())
	}
	if h.s.commit(tx).Error == "" {
		t.Fatal("replay")
	}
	other := h.approved(t)
	other.signature = tx.signature
	if h.s.commit(other).Error == "" {
		t.Fatal("cross-request replay")
	}
}

func TestTamperRestartExpiry(t *testing.T) {
	h := setup(t)
	for _, change := range []func(*transaction){
		func(tx *transaction) { tx.request.Key = "dev.hidden" },
		func(tx *transaction) { tx.request.Key = "dev.GH-token" },
		func(tx *transaction) { tx.challenge.Keys[0] = "dev.GH-token" },
		func(tx *transaction) { tx.challenge.Namespaces[0] = "Dev" },
		func(tx *transaction) { tx.challenge.Target = "another target" },
		func(tx *transaction) { tx.channel = randomID() },
		func(tx *transaction) { tx.peer = h.agent.Certificates[0].Leaf },
	} {
		tx := h.approved(t)
		change(tx)
		if h.s.commit(tx).Error == "" {
			t.Fatal("tamper")
		}
	}
	tx := h.approved(t)
	if h.s.verify(tx, time.UnixMilli(tx.challenge.Expires)) {
		t.Fatal("expiry")
	}
	after, e := New(h.dir, h.s.keys, h.s.audit)
	must(t, e)
	if after.commit(tx).Error == "" {
		t.Fatal("survived restart")
	}
}

func TestInvalidApprovalClassification(t *testing.T) {
	h := setup(t)
	_, err := Call(h.addr, h.operator, reveal(), mockApproval{key: h.operator.Certificates[0].PrivateKey.(*ecdsa.PrivateKey)})
	if err != ErrApprovalDenied {
		t.Fatalf("unexpected classification: %v", err)
	}
	for _, code := range []string{codeLocked, codeApprovalDenied, codeExpired} {
		if requestError(Request{Op: "has", Key: "dev.test"}, code) != ErrRefused {
			t.Fatal("invalid query classification")
		}
	}
}
