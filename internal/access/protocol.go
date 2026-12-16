package access

import (
	"github.com/kaka-milan-22/AnB/v3/internal/redact"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

type Request struct {
	Ticket   string            `json:"ticket,omitempty"`
	Version  int               `json:"version"`
	Op       string            `json:"op"`
	Key      string            `json:"key,omitempty"`
	Value    string            `json:"value,omitempty"`
	Executor string            `json:"executor,omitempty"`
	Target   string            `json:"target,omitempty"`
	Args     []string          `json:"args,omitempty"`
	Values   map[string]string `json:"values,omitempty"`
}
type Metadata struct {
	Key     string
	Created string
	Updated string
	Epoch   int
	Length  int
	Bits    int
}
type Response struct {
	Ticket    string     `json:"ticket,omitempty"`
	Version   int        `json:"version"`
	Error     string     `json:"error,omitempty"`
	Identity  string     `json:"identity,omitempty"`
	Role      string     `json:"role,omitempty"`
	Revision  uint64     `json:"revision,omitempty"`
	Status    string     `json:"status,omitempty"`
	Entries   []Metadata `json:"entries,omitempty"`
	Plaintext string     `json:"plaintext,omitempty"`
	Challenge *Challenge `json:"challenge,omitempty"`
}
type Challenge struct {
	Channel                                                                                        string
	Version                                                                                        int
	Instance, ID, Nonce, Requester, Approver, Fingerprint, Operation, Target, Parameters, Snapshot string
	Keys, Namespaces                                                                               []string
	Revision                                                                                       uint64
	Issued, Expires                                                                                int64
}

func (r Request) sensitive() bool {
	return !slices.Contains([]string{"status", "list", "has", "metadata", "audit"}, r.Op)
}
func (r Request) valid() bool {
	if r.Version != Version {
		return false
	}
	want := Request{Version: Version, Op: r.Op}
	switch r.Op {
	case "status", "list", "audit":
	case "has", "metadata", "delete", "reveal", "create", "overwrite":
		if !validKey(r.Key) {
			return false
		}
		want.Key = r.Key
		if r.Op == "create" || r.Op == "overwrite" {
			if r.Value == "" || len(r.Value) > 65536 {
				return false
			}
			want.Value = r.Value
		}
	case "import":
		if len(r.Values) == 0 || len(r.Values) > 128 {
			return false
		}
		for k, v := range r.Values {
			if !validKey(k) || v == "" || len(v) > 65536 {
				return false
			}
		}
		want.Values = r.Values
	case "approve":
		if !fpRE.MatchString(r.Ticket) {
			return false
		}
		want.Ticket = r.Ticket
	case "exec":
		if !Name(r.Executor) {
			return false
		}
		want.Executor = r.Executor
	case "template", "write":
		if !filepath.IsAbs(r.Target) || filepath.Clean(r.Target) != r.Target || len(r.Target) > 512 || r.Value == "" {
			return false
		}
		keys := redact.ExtractPlaceholders(r.Value)
		if len(keys) == 0 || len(keys) > 64 {
			return false
		}
		for _, k := range keys {
			if !validKey(k) {
				return false
			}
		}
		want.Target = r.Target
		want.Value = r.Value
	case "shell", "run":
		if !validKey(r.Key) || len(r.Args) < 2 || !envName.MatchString(r.Args[0]) || !filepath.IsAbs(r.Args[1]) || strings.Contains(strings.Join(r.Args, ""), "\x00") {
			return false
		}
		want.Args = r.Args
		want.Key = r.Key
	case "redact", "read", "scan":
		if r.Value == "" {
			return false
		}
		want.Value = r.Value
	default:
		return false
	}
	return hash(r) == hash(want)
}

var envName = regexp.MustCompile("^[A-Z_][A-Z0-9_]{0,63}$")

func hash(v any) string { return Digest(canonical(v)) }
