// Package signeripc implements one request per process. It never transports
// certificates, challenges, signatures or plaintext results.
package signeripc

import (
	"bytes"
	"encoding/binary"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"

	"github.com/kaka-milan-22/AnB/v5/internal/access"
	"github.com/kaka-milan-22/AnB/v5/internal/approval"
)

const Version = 1
const MaxRequest = 2 << 20
const MaxResponse = 8 << 20

var (
	Invalid  = errors.New("invalid argument")
	Upgrade  = errors.New("incompatible signer version")
	Lost     = errors.New("signer unavailable")
	Terminal = errors.New("interactive terminal required")
)

type Request struct {
	Version     int               `json:"version"`
	Profile     string            `json:"profile"`
	Operation   string            `json:"operation"`
	Key         string            `json:"key,omitempty"`
	Executor    string            `json:"executor,omitempty"`
	Value       string            `json:"value,omitempty"`
	Values      map[string]string `json:"values,omitempty"`
	Args        []string          `json:"args,omitempty"`
	Destination string            `json:"destination,omitempty"`
}

func New(profile string, r access.Request) Request {
	q := Request{Version: Version, Profile: profile, Operation: r.Op, Key: r.Key, Executor: r.Executor, Value: r.Value, Values: r.Values, Args: r.Args}
	if r.Op != "reveal" {
		q.Destination = r.Target
	}
	return q
}

func (q Request) Business() (access.Request, error) {
	r := access.Request{Version: access.Version, Op: q.Operation, Key: q.Key, Executor: q.Executor, Value: q.Value, Values: q.Values, Args: q.Args, Target: q.Destination}
	if q.Version != Version {
		return r, Upgrade
	}
	if !access.Name(q.Profile) {
		return r, Invalid
	}
	switch q.Operation {
	case "doctor", "doctor-approval":
		r.Op = "status"
	case "reveal":
		if r.Target != "" {
			return r, Invalid
		}
		r.Target = access.TerminalTarget
	case "status", "list", "has", "metadata", "audit", "create", "overwrite", "delete", "import", "exec", "write", "template", "read", "redact", "scan", "shell", "run":
	default:
		return r, Upgrade
	}
	if !r.ValidBusinessRequest() {
		return r, Invalid
	}
	return r, nil
}

// Separate allowlisted representation. Never embed access.Response here.
type Result struct {
	Version     int               `json:"version"`
	Rate        int               `json:"rate_limit,omitzero"`
	Fingerprint string            `json:"sha256,omitempty"`
	Identity    string            `json:"identity,omitempty"`
	Role        string            `json:"role,omitempty"`
	Revision    uint64            `json:"revision,omitempty"`
	Status      string            `json:"status,omitempty"`
	Entries     []access.Metadata `json:"entries,omitempty"`
}
type Response struct {
	Version           int           `json:"version"`
	Signer            string        `json:"signer"`
	Error             string        `json:"error,omitempty"`
	Result            *Result       `json:"result,omitempty"`
	Enclave           bool          `json:"enclave,omitzero"`
	Keychain          bool          `json:"keychain,omitzero"`
	Mode              approval.Mode `json:"approval_mode,omitempty"`
	ApprovalAvailable bool          `json:"approval_available,omitzero"`
}

func Public(r access.Response) *Result {
	return &Result{Version: r.Version, Rate: r.Rate, Fingerprint: r.Fingerprint, Identity: r.Identity, Role: r.Role, Revision: r.Revision, Status: r.Status, Entries: r.Entries}
}

// One big-endian length followed by one strict JSON value and mandatory EOF.
func Write(w io.Writer, v any, max int) error {
	b, e := json.Marshal(v)
	defer clear(b)
	if e != nil || len(b) == 0 || len(b) > max {
		return Invalid
	}
	if e = binary.Write(w, binary.BigEndian, uint32(len(b))); e != nil {
		return Lost
	}
	if n, e := w.Write(b); e != nil || n != len(b) {
		return Lost
	}
	return nil
}

func Read(r io.Reader, v any, max int) error {
	var size uint32
	if binary.Read(r, binary.BigEndian, &size) != nil || size == 0 || size > uint32(max) {
		return Invalid
	}
	b := make([]byte, size)
	defer clear(b)
	var extra [1]byte
	if _, e := io.ReadFull(r, b); e != nil {
		return Invalid
	}
	if n, e := r.Read(extra[:]); n != 0 || e != io.EOF || access.Decode(b, v) != nil {
		return Invalid
	}
	if _, ok := v.(*Request); ok {
		// Empty unrelated fields (including args:[]) must not disappear under omitempty.
		d := jsontext.NewDecoder(bytes.NewReader(b))
		if _, e := d.ReadToken(); e != nil {
			return Invalid
		}
		for d.PeekKind() != '}' {
			if _, e := d.ReadToken(); e != nil {
				return Invalid
			}
			val, e := d.ReadValue()
			if e != nil {
				return Invalid
			}
			switch val.Kind() {
			case '"':
				if len(val) == 2 {
					return Invalid
				}
			case '{', '[':
				if len(bytes.TrimSpace(val[1:len(val)-1])) == 0 {
					return Invalid
				}
			}
		}
	}
	return nil
}

func Failure(op string) error {
	if rule, ok := access.Classify(op); ok && rule.RetrySafety == access.NeverRetry {
		return access.ErrUnknown
	}
	return Lost
}

func (q Request) Error(code string) error {
	switch code {
	case "":
		return nil
	case "upgrade":
		return Upgrade
	case "invalid":
		return Invalid
	case "terminal":
		return Terminal
	case "missing", "exists", "executor":
		r, e := q.Business()
		if e != nil {
			return Invalid
		}
		err := access.OperatorError(r, map[string]string{"missing": "KEY_NOT_FOUND", "exists": "KEY_ALREADY_EXISTS", "executor": "EXECUTOR_NOT_ALLOWED"}[code])
		// Only the CLI renders identifiers from its own validated request.
		switch err {
		case access.ErrKeyNotFound:
			if r.Op == "overwrite" {
				return fmt.Errorf("%w: %s; use 'alice set' to create it", err, r.Key)
			}
			return fmt.Errorf("%w: %s", err, r.Key)
		case access.ErrKeyExists:
			return fmt.Errorf("%w: %s; use --force to overwrite", err, r.Key)
		case access.ErrExecutor:
			return fmt.Errorf("%w: %s", err, r.Executor)
		default:
			return Failure(q.Operation)
		}
	case "locked":
		return access.ErrLocked
	case "unknown":
		return access.ErrUnknown
	case "policy":
		return access.ErrPolicy
	case "expired":
		return access.ErrExpired
	case "vault":
		return access.ErrVault
	case "rate":
		return access.ErrRateLimited
	case "unavailable":
		return access.ErrUnavailable
	case "profile-missing":
		return errors.New("profile not found")
	case "approval-denied":
		return access.ErrApprovalDenied
	case "touch-unavailable":
		return errors.New("Touch ID unavailable")
	case "touch-failed":
		return errors.New("Touch ID authentication failed")
	case "password-unavailable":
		return errors.New("Device Password unavailable")
	case "password-failed":
		return errors.New("Device Password authentication failed")
	case "enclave-unavailable":
		return errors.New("Secure Enclave unavailable")
	case "profile":
		return errors.New("invalid or unenrolled profile")
	case "keychain":
		return errors.New("protected CryptoKit state unavailable; check enrollment, signature and Keychain access")
	case "cancel", "touch-cancel":
		return errors.New("approval cancelled")
	case "touch":
		return errors.New("Touch ID authentication failed or unavailable")
	case "delivery":
		return errors.New("approved delivery failed; verify destination before retry")
	case "refused":
		// Signer 1.0.0 loses some Bob codes here. Never infer absence from the operation.
		return access.ErrRefused
	case "v4 required or invalid operation":
		return Invalid
	case "executor refused", "executor unavailable", "capacity":
		return access.OperatorError(access.Request{Op: q.Operation}, code)
	default:
		return Failure(q.Operation)
	}
}
