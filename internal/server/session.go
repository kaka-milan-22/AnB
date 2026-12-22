package server

import (
	"errors"

	"github.com/kaka-milan-22/AnB/v3/internal/proto"
	"github.com/kaka-milan-22/AnB/v3/internal/totp"
)

// One CLI invocation per TLS connection. Never return a bearer token.
// Batch purposes may need several bounded frames on the same connection.
type session struct {
	operation, key, generation string
	target                     uint64
	used                       bool
	challenge                  *proto.Request
}

func (s *Server) request(id string, c *session, r proto.Request) proto.Response {
	deny := proto.Response{Code: proto.CodeUnauthorized, Error: "operation not authorized"}
	if r.Op == proto.OpBegin {
		if _, known := totp.Operations[r.Operation]; !known || c.operation != "" {
			return deny
		}
		switch r.Operation {
		case "history", "history.prune", "rollback", "get.reveal":
			if resp, ok := s.guard(id, []string{r.Key}, r.Operation, ""); !ok {
				return resp
			}
		}
		if c.challenge != nil {
			q := c.challenge
			if r.OTP == "" || q.Operation != r.Operation || q.Key != r.Key || q.TargetRevision != r.TargetRevision || q.Keep != r.Keep {
				return deny
			}
			c.challenge = nil
		} else if r.OTP != "" {
			return deny
		}
		gen, err := s.Gate.Authorize(id, r.Operation, r.OTP)
		if err != nil {
			if errors.Is(err, totp.ErrRequired) {
				c.challenge = &proto.Request{Operation: r.Operation, Key: r.Key, TargetRevision: r.TargetRevision, Keep: r.Keep}
				return proto.Response{Code: proto.CodeTOTP}
			}
			kind := "TOTP_FAILURE"
			switch err {
			case totp.ErrReplay:
				kind = "TOTP_REPLAY"
			case totp.ErrLimit:
				kind = "TOTP_RATE_LIMIT"
			case totp.ErrState:
				kind = "TOTP_STATE_ERROR"
			}
			s.audit(kind, "identity", id, "operation", r.Operation)
			return proto.Response{Code: proto.CodeBadRequest, Error: err.Error()}
		}
		if r.OTP != "" {
			s.audit("TOTP_SUCCESS", "identity", id, "operation", r.Operation)
		}
		*c = session{operation: r.Operation, key: r.Key, target: r.TargetRevision, generation: gen}
		s.audit("CHECK", "identity", id, "operation", r.Operation)
		if r.Operation == "history.prune" {
			s.audit("PRUNE_AUTHORIZED", "identity", id, "key", r.Key, "keep", r.Keep)
		}
		if r.Operation == "audit" {
			current, _ := s.store.CurrentVersion()
			return proto.Response{OK: true, CurrentKeyVersion: current}
		}
		return proto.Response{OK: true}
	}
	if c.challenge != nil {
		return deny
	}
	if c.operation == "" {
		// Legacy clients can only use the original API while unenrolled.
		if _, err := s.Gate.Authorize(id, "", ""); err != nil || r.Op == proto.OpRollback || r.Op == proto.OpUpdate {
			s.audit("DENY", "identity", id, "cause", "operation-required")
			return deny
		}
	} else {
		rpc := totp.Operations[c.operation]
		if rpc == "" || rpc != r.Op || c.used || !s.Gate.Current(c.generation) {
			return deny
		}
		if c.key != "" && c.key != r.Key || c.target != r.TargetRevision {
			return deny
		}
		switch c.operation {
		case "read", "scan", "redact", "rekey", "eth.list", "import":
			c.used = !r.More
		default:
			c.used = true
		}
	}
	resp := s.dispatch(id, r)
	if c.operation != "" && !resp.OK {
		c.used = true
	}
	return resp
}
