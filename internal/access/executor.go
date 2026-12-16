package access

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"time"
)

// Tickets carry no credential or authority. Only the original policy can
// select a consumer. A human can authorize that single invocation.
type ticket struct {
	peer     *x509.Certificate
	executor string
	revision uint64
	expires  time.Time
}

func (s *Service) requestApproval(t *transaction, now time.Time) Response {
	for k, v := range s.tickets {
		if !now.Before(v.expires) {
			delete(s.tickets, k)
		}
	}
	if len(s.tickets) >= 256 {
		return Response{Error: "capacity"}
	}
	s.tickets[t.id] = ticket{t.peer, t.request.Executor, t.revision, now.Add(2 * time.Minute)}
	return Response{Identity: t.peer.Subject.CommonName, Role: t.identity.Role, Revision: t.revision, Status: "pending", Ticket: t.id}
}

func (s *Service) lookup(t *transaction, now time.Time) bool {
	a, ok := s.tickets[t.request.Ticket]
	if !ok || a.revision != s.policy.Revision || !now.Before(a.expires) {
		return false
	}
	id, ok := s.policy.peer(a.peer, now)
	if !ok || id.Role != "agent" || !s.policy.allows(id, Request{Version: Version, Op: "exec", Executor: a.executor}) {
		return false
	}
	t.origin = a.peer.Subject.CommonName
	t.executorID = a.executor
	t.executor = s.policy.Executors[a.executor]
	return t.executor.Approval
}

// submit is called under the authorization lock. It creates a synchronous,
// single-use task. It never dials or executes a program under that lock.
func (s *Service) submit(t *transaction) func() Response {
	x := t.executor
	if x.Kind != "github-read" || !repoRE.MatchString(x.Repo) {
		return nil
	}
	v, e := s.vault.Load()
	if e != nil {
		return nil
	}
	a, ok := v.Get(x.Key)
	if !ok {
		return nil
	}
	return func() Response {
		ctx, cancel := context.WithTimeout(t.ctx, 8*time.Second)
		defer cancel()
		fail := Response{Error: "executor refused"}
		if ctx.Err() != nil || !s.currentTask(t) {
			return fail
		}
		token, _, _, e := s.keys.Decrypt(x.Key, a.Value)
		if e != nil {
			return fail
		}
		defer clear(token)
		// One fixed GET, no proxy, redirects, cookies, user arguments, child
		// process, response body forwarding, connection reuse or retry loop.
		return githubRead(ctx, t, x, token, s.transport)
	}
}

func githubRead(ctx context.Context, t *transaction, x Executor, token []byte, transport http.RoundTripper) Response {
	fail := Response{Error: "executor refused"}
	if x.Kind != "github-read" || !repoRE.MatchString(x.Repo) || len(token) == 0 || len(token) > 4096 {
		return fail
	}
	for _, b := range token {
		if b < 33 || b > 126 {
			return fail
		}
	}
	req, e := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.github.com/repos/"+x.Repo, nil)
	if e != nil || ctx.Err() != nil {
		return fail
	}
	req.Header.Set("Authorization", "Bearer "+string(token))
	req.Header.Set("Accept", "application/vnd.github+json")
	if transport == nil {
		transport = &http.Transport{
			TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12},
			DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 32768,
		}
	}
	resp, e := transport.RoundTrip(req)
	if e != nil {
		return Response{Error: "OUTCOME_UNKNOWN"}
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fail
	}
	return Response{Identity: t.peer.Subject.CommonName, Role: t.identity.Role, Revision: t.revision, Status: "accessible"}
}

// No worker queue. Recheck even the short handoff to the synchronous
// consumer. Policy changes after dispatch cancel the transport via Watch.
func (s *Service) currentTask(t *transaction) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, e := Lock(s.vault.Dir, false)
	if e != nil {
		return false
	}
	defer f.Close()
	if !s.refresh() || s.policy.Revision != t.revision || t.ctx.Err() != nil {
		return false
	}
	id, ok := s.policy.peer(t.peer, time.Now())
	return ok && id == t.identity && t.consumed && s.policy.allows(id, t.request) && s.policy.Executors[t.executorID] == t.executor
}
