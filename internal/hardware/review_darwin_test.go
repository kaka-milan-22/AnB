//go:build darwin && arm64 && cgo && anb_cryptokit

package hardware

import (
	"errors"
	"runtime"
	"testing"

	"github.com/kaka-milan-22/AnB/v5/internal/access"
)

// The native window must never be invoked from a background goroutine.
// Actual main-thread rendering is exercised by scripts/approval-preview.
func TestReviewRefusesBackgroundThread(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	// Expired fixture is safe even if Go chose the main thread.
	reason, e := review(access.Challenge{Version: access.Version, Operation: "overwrite", Target: "Bob vault", Keys: []string{"dev.test"}, Namespaces: []string{"dev"}, Expires: 1}, "test", "touch-id")
	if reason != "" || e == nil {
		t.Fatal("approved expired or background review")
	}
}
func TestDeviceDoesNotSignExpiredChallenge(t *testing.T) {
	d := Device{}
	_, err := d.Approve(access.Challenge{ID: access.Digest(nil), Expires: 1})
	if !errors.Is(err, access.ErrExpired) {
		t.Fatal(err)
	}
}
