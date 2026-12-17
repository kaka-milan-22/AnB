package access

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type transportFunc func(*http.Request) (*http.Response, error)

func (f transportFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestAllowlistedExecutor(t *testing.T) {
	h := setup(t)
	var calls atomic.Int32
	h.s.transport = transportFunc(func(r *http.Request) (*http.Response, error) {
		calls.Add(1)
		if r.Method != "GET" || r.URL.String() != "https://api.github.com/repos/sample/project" || r.Header.Get("Authorization") != "Bearer synthetic-value" {
			t.Error("unexpected request")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("synthetic-value"))}, nil
	})
	result, e := Call(h.addr, h.operator, Request{Version: Version, Op: "exec", Executor: "github-read"}, nil)
	must(t, e)
	if strings.Contains(string(encode(t, result)), "synthetic-value") || result.Status != "accessible" {
		t.Fatal("output filtering")
	}
	if calls.Load() != 1 {
		t.Fatal("execution count")
	}
	for _, extra := range []string{`"args":[]`, `"args":["sh"]`, `"key":"dev.hidden"`, `"executable":"/bin/sh"`, `"env":{"PATH":"/tmp"}`, `"target":"/tmp"`, `"signature":"fake"`} {
		r, e := round(dial(t, h, h.operator), []byte(`{"version":401,"op":"exec","executor":"github-read",`+extra+"}"))
		must(t, e)
		if r.Error == "" || r.Challenge != nil {
			t.Fatal(extra)
		}
	}
	requested := false
	_, e = Call(h.addr, h.operator, Request{Version: Version, Op: "exec", Executor: "unknown"}, mockApproval{key: h.approval, before: func() { requested = true }})
	if !errors.Is(e, ErrExecutor) || requested || calls.Load() != 1 {
		t.Fatal("unlisted executor")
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
		Call(h.addr, h.operator, Request{Version: Version, Op: "exec", Executor: "github-read"}, nil)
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

func TestBrokenAllowlist(t *testing.T) {
	h := setup(t)
	var calls atomic.Int32
	h.s.transport = transportFunc(func(*http.Request) (*http.Response, error) { calls.Add(1); return nil, errors.New("unexpected") })
	raw := encode(t, h.p)
	for _, broken := range [][]byte{
		bytes.Replace(raw, []byte(`"executors"`), []byte(`"missing"`), 1),
		bytes.Replace(raw, []byte(`"kind":`), []byte(`"require_approval":true,"kind":`), 1),
		bytes.Replace(raw, []byte(`"kind":`), []byte(`"env":["TOKEN"],"kind":`), 1),
		bytes.Replace(raw, []byte(`"kind":`), []byte(`"kind":"github-read","kind":`), 1),
		raw[:len(raw)-1],
	} {
		if _, e := Parse(broken); e == nil {
			t.Fatal("bad policy")
		}
	}
	empty := *h.p
	empty.Executors = map[string]Executor{}
	b := encode(t, empty)
	if _, e := Parse(bytes.Replace(b, []byte(`"executors":{},`), nil, 1)); e == nil {
		t.Fatal("missing executors")
	}
	// A missing on-disk allowlist invalidates the live service and cached rules.
	must(t, os.Remove(filepath.Join(h.dir, "policy.json")))
	if _, e := Call(h.addr, h.operator, Request{Version: Version, Op: "exec", Executor: "github-read"}, nil); e == nil || calls.Load() != 0 {
		t.Fatal("cached executor")
	}
}
