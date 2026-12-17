package access

import (
	"context"
	"crypto/tls"
	"net/http"
	"time"
)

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
		if ctx.Err() != nil || !s.currentTask(t, a.Value) {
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
func (s *Service) currentTask(t *transaction, packed string) bool {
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
	v, e := s.vault.Load()
	if e != nil {
		return false
	}
	entry, ok := v.Get(t.executor.Key)
	if !ok || entry.Value != packed {
		return false
	}
	id, ok := s.policy.peer(t.peer, time.Now())
	return ok && id == t.identity && t.consumed && s.policy.allows(id, t.request) && s.policy.Executors[t.executorID] == t.executor
}
