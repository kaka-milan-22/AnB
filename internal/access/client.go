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
	codeMissing  = "KEY_NOT_FOUND"
	codeExists   = "KEY_ALREADY_EXISTS"
	codeExecutor = "EXECUTOR_NOT_ALLOWED"
	codeVault    = "VAULT_UNAVAILABLE"
	codeExpired  = "APPROVAL_EXPIRED"
)

var (
	ErrKeyNotFound = errors.New("key not found")
	ErrKeyExists   = errors.New("key already exists")
	ErrExecutor    = errors.New("executor not allowed")
	ErrVault       = errors.New("vault unavailable")
	ErrRateLimited = errors.New("rate limited")
	ErrUnknown     = errors.New("OUTCOME_UNKNOWN: verify the result before any retry")
	ErrPolicy      = errors.New("Bob denied authorization; check policy and registration")
	ErrUnavailable = errors.New("Bob unavailable or connection closed; check service and registration")
)

func requestError(r Request, code string) error {
	switch code {
	case codeMissing:
		if validKey(r.Key) {
			switch r.Op {
			case "overwrite":
				return fmt.Errorf("%w: %s; use 'alice set' to create it", ErrKeyNotFound, r.Key)
			case "reveal", "delete":
				return fmt.Errorf("%w: %s", ErrKeyNotFound, r.Key)
			}
		}
	case codeExists:
		if r.Op == "create" && validKey(r.Key) {
			return fmt.Errorf("%w: %s; use --force to overwrite", ErrKeyExists, r.Key)
		}
	case codeExecutor:
		if r.Op == "exec" && Name(r.Executor) {
			return fmt.Errorf("%w: %s", ErrExecutor, r.Executor)
		}
	case codeVault:
		return ErrVault
	case codeExpired:
		return ErrExpired
	}
	return responseError(r.Op, code)
}

func responseError(op, code string) error {
	switch code {
	case "OUTCOME_UNKNOWN":
		return ErrUnknown
	case "denied", "authorization failed":
		return ErrPolicy
	case "rate limited":
		return ErrRateLimited
	case "capacity", "executor refused", "executor unavailable", "v4 required or invalid operation":
		return errors.New(code)
	case "operation refused":
		if op == "has" {
			return errors.New("无法确认密钥是否存在，密钥可能不存在或 Vault 当前不可用。（Bob: operation refused）")
		}
	}
	return errors.New("operation refused")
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

// OperatorError formats a classified refusal using only validated local fields.
func OperatorError(r Request, code string) error { return requestError(r, code) }
