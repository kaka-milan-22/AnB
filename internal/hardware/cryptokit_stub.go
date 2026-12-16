//go:build !darwin || !arm64 || !cgo || !anb_cryptokit

package hardware

import (
	"encoding/json/v2"
	"fmt"
	"time"

	"github.com/kaka-milan-22/AnB/v4/internal/access"
)

func review(c access.Challenge) (string, error) {
	keys, e := json.Marshal(c.Keys)
	text := fmt.Sprintf("Requester: %s\nApprover: %s\nOperation: %s\nKeys: %s\nDestination: %q\nPolicy: %d\nExpires: %s\nParameters SHA-256: %s\nRequest: %s\nThis may change secrets or expose plaintext. Deny unexpected requests.", c.Requester, c.Approver, c.Operation, keys, c.Target, c.Revision, time.UnixMilli(c.Expires).UTC().Format(time.RFC3339), c.Parameters, c.ID)
	if e != nil || len(text) > 4096 {
		return "", unavailable
	}
	if !dialog("AnB — Approval Required", text, true) {
		return "", ErrCancelled
	}
	return "Approve AnB " + c.Operation + " · " + c.ID[:8], nil
}

const CryptoKitEnabled = false

func sealedOperation([]byte, bool, []byte, string) ([]byte, []byte, error) {
	return nil, nil, unavailable
}
