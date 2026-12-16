package access

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/kaka-milan-22/AnB/v4/internal/ca"
	"github.com/kaka-milan-22/AnB/v4/internal/keystore"
	"github.com/kaka-milan-22/AnB/v4/internal/localvault"
	"github.com/kaka-milan-22/AnB/v4/internal/server"
	"golang.org/x/sys/unix"
)

const maxFrame = 1 << 20

func randomID() string { var b [32]byte; rand.Read(b[:]); return hex.EncodeToString(b[:]) }

type quota struct {
	start time.Time
	used  int
}
type Service struct {
	tickets   map[string]ticket
	transport http.RoundTripper
	mu        sync.Mutex
	keys      *keystore.Store
	vault     *localvault.Store
	policy    *Policy
	instance  string
	audit     server.Emitter
	limits    map[string]*quota
	sessions  map[*tls.Conn]context.CancelFunc
	offline   bool
	pending   map[string]string
}

func New(dir string, keys *keystore.Store, audit server.Emitter) (*Service, error) {
	p, e := Load(dir)
	if e != nil {
		return nil, e
	}
	s := &Service{tickets: map[string]ticket{}, pending: map[string]string{}, keys: keys, vault: localvault.Open(dir), policy: p, instance: randomID(), audit: audit, limits: map[string]*quota{}, sessions: map[*tls.Conn]context.CancelFunc{}}
	if e = CheckVault(s.vault, keys); e != nil {
		return nil, e
	}
	return s, nil
}

func CheckVault(v *localvault.Store, keys *keystore.Store) error {
	b, e := os.ReadFile(v.VaultPath())
	if e != nil {
		return e
	}
	var data localvault.Vault
	if Decode(b, &data) != nil || data.Version != localvault.Version || data.Secrets == nil {
		return errors.New("invalid vault")
	}
	for k, item := range data.Secrets {
		if !validKey(k) {
			return errors.New("noncanonical vault key")
		}
		pt, _, _, e := keys.Decrypt(k, item.Value)
		clear(pt)
		if e != nil {
			return errors.New("vault authentication failed")
		}
	}
	return nil
}

// The protected administrator takes the exclusive side while installing policy.
// Readers hold this only for local authorization and state commit.
func Lock(dir string, exclusive bool) (*os.File, error) {
	f, e := os.OpenFile(filepath.Join(dir, "policy.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		return nil, e
	}
	how := unix.LOCK_SH
	if exclusive {
		how = unix.LOCK_EX
	}
	if e = unix.Flock(int(f.Fd()), how); e != nil {
		f.Close()
		return nil, e
	}
	return f, nil
}

func (s *Service) refresh() bool {
	p, e := Load(s.vault.Dir)
	valid := e == nil && p.Revision >= s.policy.Revision && (p.Revision != s.policy.Revision || hash(p) == hash(s.policy))
	if valid && !s.offline && p.Revision == s.policy.Revision {
		return true
	}
	if !s.offline || valid {
		clear(s.pending)
		clear(s.tickets)
		for c, cancel := range s.sessions {
			cancel()
			c.NetConn().Close()
		}
		s.audit("POLICY_CHANGE", "previous", s.policy.Revision, "valid", valid)
	}
	s.offline = !valid
	if valid {
		s.policy = p
	}
	return valid
}

func (s *Service) Watch(ctx context.Context) {
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			s.mu.Lock()
			f, e := Lock(s.vault.Dir, false)
			if e == nil {
				s.refresh()
				f.Close()
			}
			s.mu.Unlock()
		}
	}
}

// VerifyConnection follows normal TLS validation, including on resumption.
// Only the pinned human leaf is exempt from the ML-DSA public key rule.
func (s *Service) VerifyConnection(st tls.ConnectionState) error {
	if len(st.VerifiedChains) == 0 || st.Version != tls.VersionTLS13 || st.CurveID != tls.X25519MLKEM768 {
		return denied
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	f, e := Lock(s.vault.Dir, false)
	if e != nil {
		return denied
	}
	defer f.Close()
	if !s.refresh() {
		return denied
	}
	for _, chain := range st.VerifiedChains {
		if len(chain) != 2 || ca.CheckCertificate(chain[1]) != nil || time.Now().Before(chain[1].NotBefore) || !time.Now().Before(chain[1].NotAfter) {
			return denied
		}
		if _, ok := s.policy.peer(chain[0], time.Now()); !ok {
			return denied
		}
	}
	return nil
}

func (s *Service) Session(c *tls.Conn) {
	ctx, cancel := context.WithCancel(context.Background())
	s.mu.Lock()
	s.sessions[c] = cancel
	s.mu.Unlock()
	defer func() { cancel(); s.mu.Lock(); delete(s.sessions, c); s.mu.Unlock() }()
	c.SetDeadline(time.Now().Add(15 * time.Second))
	reader := bufio.NewReaderSize(c, maxFrame)
	line, e := reader.ReadSlice('\n')
	peer := c.ConnectionState().VerifiedChains[0][0]
	id := randomID()
	var r Request
	if e != nil || Decode(line, &r) != nil || !r.valid() {
		s.audit("DENY", "request_id", id, "identity", peer.Subject.CommonName, "fingerprint", Digest(peer.Raw), "cause", "invalid-v4-request")
		send(c, Response{Error: "v4 required or invalid operation"})
		return
	}
	t := &transaction{request: r, peer: peer, id: id, ctx: ctx, channel: channel(c)}
	out := s.process(t, c, reader)
	send(c, out)
}

func send(c *tls.Conn, r Response) error {
	r.Version = Version
	b, e := json.Marshal(r)
	if e != nil || len(b) >= 8<<20 {
		return denied
	}
	_, e = c.Write(append(b, '\n'))
	return e
}

type transaction struct {
	rateLimited        bool
	origin, executorID string
	logKeys            bool
	channel            string
	request            Request
	peer               *x509.Certificate
	id                 string
	ctx                context.Context
	identity           Identity
	revision           uint64
	approval           string
	challenge          *Challenge
	signature          []byte
	consumed           bool
	executor           Executor
}

func (s *Service) process(t *transaction, c *tls.Conn, reader *bufio.Reader) (out Response) {
	out.Error = "denied"
	defer func() {
		kind := "ALLOW"
		if out.Error != "" {
			kind = "DENY"
		}
		if out.Error == "OUTCOME_UNKNOWN" {
			kind = out.Error
		}
		id := t.identity
		provider := ""
		if id.Role == "human" {
			provider = "secure-enclave"
		}
		kv := []any{"request_id", t.id, "identity", t.peer.Subject.CommonName, "role", id.Role, "fingerprint", Digest(t.peer.Raw), "operation", t.request.Op, "policy", id.Policy, "revision", t.revision, "executor", t.executor.Kind, "approval_provider", provider, "approval_result", t.approval, "cause", out.Error}
		if t.executor.Kind != "" {
			kv = append(kv, "executor_id", t.executorID)
		}
		if t.origin != "" {
			kv = append(kv, "requester", t.origin, "ticket", t.request.Ticket)
		}
		if t.logKeys {
			if t.challenge != nil {
				kv = append(kv, "keys", t.challenge.Keys)
			} else if t.executor.Key != "" {
				kv = append(kv, "key", t.executor.Key)
			} else if t.request.Key != "" {
				kv = append(kv, "key", t.request.Key)
			}
		}
		s.audit(kind, kv...)
	}()
	if !s.begin(t) {
		if t.rateLimited {
			out.Error = "rate limited"
		}
		return out
	}
	if t.challenge != nil {
		defer func() { s.mu.Lock(); delete(s.pending, t.id); s.mu.Unlock() }()
		t.approval = "denied"
		if !authorize(t, c, reader) {
			return out
		}
	}
	return s.commit(t)
}

func (s *Service) begin(t *transaction) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, e := Lock(s.vault.Dir, false)
	if e != nil {
		return false
	}
	defer f.Close()
	if !s.refresh() || t.ctx.Err() != nil {
		return false
	}
	now := time.Now()
	id, ok := s.policy.peer(t.peer, now)
	t.identity = id
	t.revision = s.policy.Revision
	if !ok {
		return false
	}
	name := t.peer.Subject.CommonName
	q := s.limits[name]
	if q == nil || now.Sub(q.start) >= time.Minute {
		q = &quota{start: now}
		s.limits[name] = q
	}
	q.used++
	t.rateLimited = q.used > id.Rate
	if t.rateLimited || !s.policy.allows(id, t.request) {
		return false
	}
	t.logKeys = s.policy.LogKeys
	t.executorID = t.request.Executor
	t.executor = s.policy.Executors[t.request.Executor]
	if t.request.Op == "approve" && !s.lookup(t, now) {
		return false
	}
	if id.Role == "human" && t.request.sensitive() {
		return s.prepare(t, now)
	}
	return true
}

func (s *Service) commit(t *transaction) Response {
	var job func() Response
	out := func() Response {
		s.mu.Lock()
		defer s.mu.Unlock()
		no := Response{Error: "authorization failed"}
		f, e := Lock(s.vault.Dir, false)
		if e != nil {
			return no
		}
		defer f.Close()
		if !s.refresh() || t.ctx.Err() != nil || s.policy.Revision != t.revision || t.consumed {
			return no
		}
		now := time.Now()
		id, ok := s.policy.peer(t.peer, now)
		if !ok || id != t.identity || !s.policy.allows(id, t.request) {
			return no
		}
		if id.Role == "human" && t.request.sensitive() {
			nonce, registered := s.pending[t.id]
			delete(s.pending, t.id)
			if !registered || t.challenge == nil || nonce != t.challenge.Nonce || !s.verify(t, now) {
				return no
			}
			t.approval = "approved"
		}
		t.consumed = true
		if t.request.Op == "approve" {
			if !s.lookup(t, now) || t.origin != t.challenge.Requester {
				return no
			}
			delete(s.tickets, t.request.Ticket)
		}
		if t.request.Op == "exec" && id.Role == "agent" && t.executor.Approval {
			return s.requestApproval(t, now)
		}
		if t.request.Op == "exec" || t.request.Op == "approve" {
			job = s.submit(t)
			if job == nil {
				return Response{Error: "executor unavailable"}
			}
			return Response{}
		}
		return s.perform(t)
	}()
	if job != nil {
		return job()
	}
	return out
}
