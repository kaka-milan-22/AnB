package access

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"maps"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/kaka-milan-22/AnB/v4/internal/keyname"
	"github.com/kaka-milan-22/AnB/v4/internal/localvault"
	"github.com/kaka-milan-22/AnB/v4/internal/redact"
)

type Proof struct {
	Version   int
	ID        string
	Signature []byte
}

func channel(c *tls.Conn) string {
	st := c.ConnectionState()
	b, e := st.ExportKeyingMaterial("EXPORTER-AnB-v4-approval", nil, 32)
	if e != nil {
		return ""
	}
	return Digest(b)
}

func canonical(v any) []byte {
	b, e := json.Marshal(v)
	if e != nil {
		return nil
	}
	j := jsontext.Value(b)
	if j.Canonicalize() != nil {
		return nil
	}
	return j
}

func (c Challenge) signingDigest() [32]byte {
	return sha256.Sum256(append([]byte("AnB/v4/operation-approval\x00"), canonical(c)...))
}

func (r Request) target() string {
	switch r.Op {
	case "template", "write":
		return "file 0600 " + r.Target
	case "exec", "approve":
		return "Bob executor " + r.Executor
	case "reveal":
		return "private operator display"
	case "shell", "run":
		return "operator process " + string(canonical(r.Args))
	case "redact", "scan", "read":
		return "operator terminal"
	default:
		return "Bob vault"
	}
}

func (r Request) keyList(x Executor, v *localvault.Vault) []string {
	switch r.Op {
	case "template", "write":
		return redact.ExtractPlaceholders(r.Value)
	case "redact", "scan", "read":
		return slices.Sorted(maps.Keys(v.Secrets))
	case "import":
		return slices.Sorted(maps.Keys(r.Values))
	case "exec", "approve":
		return []string{x.Key}
	default:
		return []string{r.Key}
	}
}

func (s *Service) prepare(t *transaction, now time.Time) bool {
	data, e := os.ReadFile(s.vault.VaultPath())
	if e != nil {
		return false
	}
	var v localvault.Vault
	if Decode(data, &v) != nil {
		return false
	}
	r := t.request
	name := t.peer.Subject.CommonName
	c := &Challenge{Version: Version, Instance: s.instance, ID: t.id, Nonce: randomID(), Requester: name, Approver: name, Fingerprint: t.identity.Fingerprint, Operation: r.Op, Target: r.target(), Parameters: hash(r), Snapshot: Digest(data), Revision: t.revision, Issued: now.UnixMilli(), Expires: now.Add(time.Duration(s.policy.TTL) * time.Second).UnixMilli(), Channel: t.channel}
	c.Keys = r.keyList(t.executor, &v)
	for _, k := range c.Keys {
		ns, _ := keyname.Split(k)
		c.Namespaces = append(c.Namespaces, ns)
	}
	if r.Op == "approve" {
		c.Requester = t.origin
		c.Target = "Brokered " + t.executorID + " ticket " + r.Ticket
	}
	if r.Op == "exec" || r.Op == "approve" {
		c.Target += " github.com/" + t.executor.Repo
	}
	if len(c.Keys) > 256 || c.Channel == "" || len(canonical(c)) > 32768 {
		return false
	}
	s.pending[t.id] = c.Nonce
	t.challenge = c
	return true
}

func authorize(t *transaction, c *tls.Conn, reader *bufio.Reader) bool {
	ch := t.challenge
	if c.SetDeadline(time.UnixMilli(ch.Expires)) != nil || send(c, Response{Challenge: ch}) != nil {
		return false
	}
	line, e := reader.ReadSlice('\n')
	var proof Proof
	if e != nil || len(line) > 1024 || Decode(line, &proof) != nil || proof.Version != Version || proof.ID != t.id {
		return false
	}
	t.signature = proof.Signature
	return c.SetDeadline(time.Now().Add(15*time.Second)) == nil
}

func (s *Service) verify(t *transaction, now time.Time) bool {
	c := t.challenge
	if c == nil || c.Version != Version || c.ID != t.id || c.Instance != s.instance || c.Channel != t.channel || c.Revision != s.policy.Revision || c.Approver != t.peer.Subject.CommonName || (c.Requester != c.Approver && t.request.Op != "approve") || c.Fingerprint != t.identity.Fingerprint || c.Operation != t.request.Op || c.Parameters != hash(t.request) || now.UnixMilli() < c.Issued || now.UnixMilli() >= c.Expires {
		return false
	}
	data, e := os.ReadFile(s.vault.VaultPath())
	if e != nil || Digest(data) != c.Snapshot {
		return false
	}
	pub, e := Public(t.identity.Approval)
	if e != nil {
		return false
	}
	h := c.signingDigest()
	return ecdsa.VerifyASN1(pub, h[:], t.signature)
}

var ErrExpired = errors.New("challenge expired; start a new request")

// SigningDigest derives the exact bytes that Bob verifies from the same
// structured challenge used for the review. No caller-supplied digest.
func (c Challenge) SigningDigest() [32]byte { return c.signingDigest() }

// Provider is invoked only after binding the server challenge to this TLS
// channel, local certificate and request. No CLI command accepts a raw digest.
type Provider interface {
	Approve(c Challenge) ([]byte, error)
}

// Check the human-readable fields independently of Parameters. Bob supplies
// the executor mapping and the key set of whole-vault scans.
func (c Challenge) matches(r Request) bool {
	if c.Operation != r.Op || c.Parameters != hash(r) || c.Revision == 0 || len(c.Keys) != len(c.Namespaces) || len(c.Keys) > 256 {
		return false
	}
	for i, k := range c.Keys {
		ns, _ := keyname.Split(k)
		if !validKey(k) || c.Namespaces[i] != ns {
			return false
		}
	}
	if r.Op == "approve" || r.Op == "exec" {
		parts := strings.Split(c.Target, " ")
		repo := parts[len(parts)-1]
		if len(c.Keys) != 1 || !strings.HasPrefix(repo, "github.com/") || !repoRE.MatchString(strings.TrimPrefix(repo, "github.com/")) {
			return false
		}
		if r.Op == "exec" {
			return c.Target == r.target()+" "+repo
		}
		return len(parts) == 5 && Name(parts[1]) && c.Target == "Brokered "+parts[1]+" ticket "+r.Ticket+" "+repo
	}
	if c.Target != r.target() {
		return false
	}
	switch r.Op {
	case "redact", "read", "scan":
		return true
	default:
		return slices.Equal(c.Keys, r.keyList(Executor{}, nil))
	}
}

func (c Challenge) approve(conn *tls.Conn, profile *tls.Config, r Request, p Provider) (Proof, error) {
	if p == nil || len(profile.Certificates) != 1 || !r.sensitive() {
		return Proof{}, denied
	}
	leaf := profile.Certificates[0].Leaf
	now := time.Now().UnixMilli()
	if leaf == nil || c.Version != Version || c.Approver != leaf.Subject.CommonName || (c.Approver != c.Requester && r.Op != "approve") || c.Fingerprint != Digest(leaf.Raw) || !fpRE.MatchString(c.Nonce) || !fpRE.MatchString(c.Instance) || c.Channel == "" || c.Channel != channel(conn) || !c.matches(r) || !Name(c.Requester) || !fpRE.MatchString(c.ID) || !fpRE.MatchString(c.Snapshot) || c.Issued > now+2000 || c.Expires-c.Issued > 120000 || c.Expires <= c.Issued {
		return Proof{}, denied
	}
	if now >= c.Expires {
		return Proof{}, ErrExpired
	}
	sig, e := p.Approve(c)
	if time.Now().UnixMilli() >= c.Expires {
		return Proof{}, ErrExpired
	}
	if e != nil {
		return Proof{}, e
	}
	return Proof{Version, c.ID, sig}, nil
}
