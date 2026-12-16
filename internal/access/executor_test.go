package access

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type transportFunc func(*http.Request) (*http.Response, error)

func (f transportFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type brokerApproval struct{ *ecdsa.PrivateKey }

func (p brokerApproval) Approve(summary string, digest [32]byte) ([]byte, error) {
	if !strings.Contains(summary, "Requester: agent-default") || !strings.Contains(summary, "github.com/sample/project") {
		return nil, errors.New("wrong summary")
	}
	return ecdsa.SignASN1(rand.Reader, p.PrivateKey, digest[:])
}

func TestBrokeredExecutor(t *testing.T) {
	h := setup(t)
	x := h.p.Executors["github-read"]
	x.Approval = true
	h.p.Executors["github-read"] = x
	h.p.Revision++
	must(t, Apply(h.dir, encode(t, h.p)))
	var calls atomic.Int32
	h.s.transport = transportFunc(func(r *http.Request) (*http.Response, error) {
		calls.Add(1)
		if r.Method != "GET" || r.URL.String() != "https://api.github.com/repos/sample/project" || r.Header.Get("Authorization") != "Bearer synthetic-value" {
			t.Error("unexpected request")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("synthetic-value"))}, nil
	})
	// Install the new revision before opening a connection.
	h.s.mu.Lock()
	h.s.refresh()
	h.s.mu.Unlock()
	out, e := Call(h.addr, h.agent, Request{Version: 4, Op: "exec", Executor: "github-read"}, nil)
	must(t, e)
	if out.Ticket == "" || out.Plaintext != "" || calls.Load() != 0 {
		t.Fatal("unapproved execution")
	}
	r := Request{Version: 4, Op: "approve", Ticket: out.Ticket}
	if _, e = Call(h.addr, h.agent, r, nil); e == nil {
		t.Fatal("self-approval")
	}
	result, e := Call(h.addr, h.human, r, brokerApproval{h.approval})
	must(t, e)
	if strings.Contains(string(encode(t, result)), "synthetic-value") || result.Status != "accessible" {
		t.Fatal("output filtering")
	}
	if _, e = Call(h.addr, h.human, r, brokerApproval{h.approval}); e == nil || calls.Load() != 1 {
		t.Fatal("ticket replay")
	}
}

func TestCancelInFlight(t *testing.T) {
	h := setup(t)
	started := make(chan struct{})
	var calls atomic.Int32
	h.s.transport = transportFunc(func(r *http.Request) (*http.Response, error) {
		calls.Add(1)
		close(started)
		<-r.Context().Done()
		return nil, errors.New("untrusted upstream detail")
	})
	result := make(chan string, 1)
	h.s.audit = func(kind string, _ ...any) {
		if kind == "OUTCOME_UNKNOWN" {
			result <- kind
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go h.s.Watch(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		Call(h.addr, h.agent, Request{Version: 4, Op: "exec", Executor: "github-read"}, nil)
	}()
	select {
	case <-started:
	case <-time.After(4 * time.Second):
		t.Fatal("did not start")
	}
	h.p.Revision++
	lock, e := Lock(h.dir, true)
	must(t, e)
	must(t, Apply(h.dir, encode(t, h.p)))
	lock.Close()
	select {
	case <-result:
	case <-time.After(3 * time.Second):
		t.Fatal("network held authorization lock or cancellation not recorded")
	}
	<-done
	if calls.Load() != 1 {
		t.Fatal("retried")
	}
}

func TestExecutorRestrictions(t *testing.T) {
	h := setup(t)
	for _, repo := range []string{"../other", "example.com/path", "a/b?x", "x/y#fragment", "x/%2e", "x/y/z", "user@server/x"} {
		x := h.p.Executors["github-read"]
		x.Repo = repo
		h.p.Executors["github-read"] = x
		if _, e := Parse(encode(t, h.p)); e == nil {
			t.Fatalf("allowed %q", repo)
		}
	}
	for _, kind := range []string{"sh", "python", "node", "curl", "http"} {
		h.p.Executors["github-read"] = Executor{Kind: kind, Key: "dev.gh-token", Repo: "valid/repo"}
		if _, e := Parse(encode(t, h.p)); e == nil {
			t.Fatal(kind)
		}
	}
}
