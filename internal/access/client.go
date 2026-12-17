package access

import (
	"bufio"
	"crypto/tls"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net"
	"time"
)

// Stable error codes use the existing wire 401 error string. Context is
// added locally only from validated request fields, never server text.
const (
	codeMissing        = "KEY_NOT_FOUND"
	codeExists         = "KEY_ALREADY_EXISTS"
	codeExecutor       = "EXECUTOR_NOT_ALLOWED"
	codeLocked         = "VAULT_LOCKED"
	codeVault          = "VAULT_UNAVAILABLE"
	codeApprovalDenied = "APPROVAL_DENIED"
	codeExpired        = "APPROVAL_EXPIRED"
)

var (
	ErrKeyNotFound         = errors.New("key not found")
	ErrKeyExists           = errors.New("key already exists")
	ErrExecutor            = errors.New("executor not allowed")
	ErrLocked              = errors.New("vault locked")
	ErrVault               = errors.New("vault unavailable")
	ErrRateLimited         = errors.New("rate limit exceeded")
	ErrRefused             = errors.New("operation refused")
	ErrExecutorRefused     = errors.New("executor refused")
	ErrExecutorUnavailable = errors.New("executor unavailable")
	ErrCapacity            = errors.New("capacity")
	ErrInvalidOperation    = errors.New("v4 required or invalid operation")
	ErrUnknown             = errors.New("operation outcome unknown; verify before retrying")
	ErrApprovalDenied      = errors.New("approval denied")
	ErrPolicy              = errors.New("authorization denied")
	ErrUnavailable         = errors.New("Bob unavailable")
)

func requestError(r Request, code string) error {
	switch code {
	case codeMissing:
		if validKey(r.Key) {
			switch r.Op {
			case "overwrite", "has", "metadata", "reveal", "delete":
				return ErrKeyNotFound
			}
		}
	case codeExists:
		if r.Op == "create" && validKey(r.Key) {
			return ErrKeyExists
		}
	case codeExecutor:
		if r.Op == "exec" && Name(r.Executor) {
			return ErrExecutor
		}
	case codeLocked:
		rule, ok := Classify(r.Op)
		if ok && (rule.RequiresApproval || r.Op == "create") {
			return ErrLocked
		}
	case codeVault:
		return ErrVault
	case codeApprovalDenied:
		if rule, ok := Classify(r.Op); ok && rule.RequiresApproval {
			return ErrApprovalDenied
		}
	case codeExpired:
		if rule, ok := Classify(r.Op); ok && rule.RequiresApproval {
			return ErrExpired
		}
	}
	return responseError(code)
}

func responseError(code string) error {
	switch code {
	case "OUTCOME_UNKNOWN":
		return ErrUnknown
	case "denied", "authorization failed":
		return ErrPolicy
	case "rate limited":
		return ErrRateLimited
	case "capacity":
		return ErrCapacity
	case "executor refused":
		return ErrExecutorRefused
	case "executor unavailable":
		return ErrExecutorUnavailable
	case "v4 required or invalid operation":
		return ErrInvalidOperation
	}
	return ErrRefused
}

// CheckKey only echoes short, printable ASCII candidates. Never echo control
// sequences, arbitrary input blobs or imported values.
func CheckKey(k string) error {
	if validKey(k) {
		return nil
	}
	if len(k) > 0 && len(k) <= 128 {
		for _, c := range k {
			if c < 0x21 || c > 0x7e {
				return errors.New("invalid key")
			}
		}
		return fmt.Errorf("invalid key: %s", k)
	}
	return errors.New("invalid key")
}

// Call performs one operation on a fresh connection. No retries after writing.
func Call(addr string, cfg *tls.Config, r Request, p Provider) (Response, error) {
	if !r.valid() {
		return Response{}, errors.New("invalid v4 request")
	}
	b, e := json.Marshal(r)
	if e != nil || len(b) >= maxFrame {
		return Response{}, errors.New("invalid frame")
	}
	c, e := tls.DialWithDialer(&net.Dialer{Timeout: 45 * time.Second}, "tcp", addr, cfg)
	if e != nil {
		if errors.Is(e, net.ErrClosed) {
			return Response{}, ErrUnavailable
		}
		var opErr *net.OpError
		if errors.As(e, &opErr) && opErr.Op == "dial" {
			return Response{}, fmt.Errorf("%w: %w", ErrUnavailable, e)
		}
		return Response{}, fmt.Errorf("Bob connection or mTLS authentication failed: %w", e)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(140 * time.Second))
	rd := bufio.NewReaderSize(c, 8<<20)
	failure := ErrUnknown
	rule, _ := Classify(r.Op)
	if rule.RetrySafety == SafeRead {
		failure = ErrUnavailable
	}
	for step := 0; step < 2; step++ {
		if _, e = c.Write(append(b, '\n')); e != nil {
			return Response{}, failure
		}
		line, e := rd.ReadSlice('\n')
		var out Response
		if e != nil {
			clear(line)
			return Response{}, failure
		}
		decodeErr := Decode(line, &out)
		clear(line)
		if decodeErr != nil || out.Version != Version {
			clear(out.RevealBytes)
			return Response{}, failure
		}
		if out.Error != "" {
			clear(out.RevealBytes)
			if out.Status != "" || out.Challenge != nil || out.Plaintext != "" || out.RevealBytes != nil || out.Entries != nil || out.Identity != "" || out.Role != "" || out.Revision != 0 || out.Rate != 0 || out.Fingerprint != "" {
				return Response{}, failure
			}
			if out.Error == codeApprovalDenied && step != 1 {
				return Response{}, failure
			}
			return Response{}, requestError(r, out.Error)
		}
		terminal := r.Op == "reveal" && r.Target == TerminalTarget
		if (out.RevealBytes != nil && (!terminal || step != 1 || out.Challenge != nil)) || (terminal && out.Plaintext != "") {
			clear(out.RevealBytes)
			return Response{}, denied
		}
		if out.Challenge == nil {
			badTerminal := terminal && (out.Status != "ok" || out.RevealBytes == nil)
			if badTerminal || out.Status == "" || out.Role != Role || rule.RequiresApproval != (step == 1) || !rule.ExposesPlaintext && out.Plaintext != "" {
				clear(out.RevealBytes)
				return Response{}, denied
			}
			return out, nil
		}
		if step != 0 || !rule.RequiresApproval {
			return Response{}, denied
		}
		proof, e := out.Challenge.approve(c, cfg, r, p)
		if e != nil {
			return Response{}, e
		}
		b, e = json.Marshal(proof)
		if e != nil {
			return Response{}, e
		}
	}
	return Response{}, denied
}

// OperatorError validates a public wire code without rendering request data.
func OperatorError(r Request, code string) error { return requestError(r, code) }
