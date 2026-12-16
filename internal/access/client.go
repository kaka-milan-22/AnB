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

var (
	ErrUnknown     = errors.New("OUTCOME_UNKNOWN: verify the result before any retry")
	ErrPolicy      = errors.New("Bob denied authorization; check policy and registration")
	ErrUnavailable = errors.New("Bob unavailable or connection closed; check service and registration")
)

func responseError(op, code string) error {
	switch code {
	case "OUTCOME_UNKNOWN":
		return ErrUnknown
	case "denied", "authorization failed":
		return ErrPolicy
	case "rate limited", "capacity", "executor refused", "executor unavailable", "v4 required or invalid operation":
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
	if !r.sensitive() {
		failure = ErrUnavailable
	}
	for step := 0; step < 2; step++ {
		if _, e = c.Write(append(b, '\n')); e != nil {
			return Response{}, failure
		}
		line, e := rd.ReadSlice('\n')
		var out Response
		if e != nil {
			return Response{}, failure
		}
		if Decode(line, &out) != nil || out.Version != Version {
			return Response{}, failure
		}
		if out.Error != "" {
			return Response{}, responseError(r.Op, out.Error)
		}
		if out.Challenge == nil {
			if out.Status == "" || out.Role == "human" && r.sensitive() && step == 0 || out.Role != "human" && out.Plaintext != "" {
				return Response{}, denied
			}
			return out, nil
		}
		if step != 0 {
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
