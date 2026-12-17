// Package hardware exposes distinct TLS and operation keys. Native bridges return
// public points, signatures and optionally device-bound encrypted blocks.
package hardware

import (
	"crypto"
	"crypto/ecdsa"
	"errors"
	"io"
	"sync/atomic"
	"time"

	"github.com/kaka-milan-22/AnB/v5/internal/access"
)

var unavailable = errors.New("Secure Enclave / Touch ID unavailable or denied; verify signing entitlements and enrollment")

type signer struct {
	signDigest func([]byte, string) ([]byte, error)
	public     *ecdsa.PublicKey
}

func (s *signer) Public() crypto.PublicKey { return s.public }
func (s *signer) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts == nil || opts.HashFunc() != crypto.SHA256 || len(digest) != 32 {
		return nil, unavailable
	}
	return s.sign(digest, "AnB TLS")
}
func (s *signer) sign(digest []byte, reason string) ([]byte, error) {
	sig, e := s.signDigest(digest, reason)
	if e != nil {
		return nil, e
	}
	if !ecdsa.VerifyASN1(s.public, digest, sig) {
		return nil, unavailable
	}
	return sig, nil
}

type Device struct {
	tls, approval *signer
	environment   string
}

func (d *Device) TLS() crypto.Signer              { return d.tls }
func (d *Device) ApprovalPublic() ([]byte, error) { return d.approval.public.Bytes() }

var (
	ErrCancelled        = errors.New("approval cancelled")
	ErrTouchUnavailable = errors.New("Touch ID unavailable")
	ErrTouchRejected    = errors.New("Touch ID authentication failed")
	ErrTouchCancelled   = errors.New("Touch ID cancelled")
	ErrTouchFailed      = errors.New("Touch ID authentication failed or unavailable")
	reviewing           atomic.Bool
)

func (d *Device) Approve(c access.Challenge) ([]byte, error) {
	return d.ApproveChecked(c, nil)
}

// ApproveChecked rechecks the local destination after the review and before
// asking the Secure Enclave to sign. It never substitutes for Bob's checks.
func (d *Device) ApproveChecked(c access.Challenge, check func() error) ([]byte, error) {
	h := c.SigningDigest()
	if !reviewing.CompareAndSwap(false, true) {
		return nil, errors.New("another approval in progress")
	}
	defer reviewing.Store(false)
	if len(c.ID) != 64 {
		return nil, unavailable
	}
	if time.Now().UnixMilli() >= c.Expires {
		return nil, access.ErrExpired
	}
	reason, err := review(c, d.environment)
	if err != nil {
		return nil, err
	}
	if time.Now().UnixMilli() >= c.Expires {
		return nil, access.ErrExpired
	}
	if check != nil {
		if err := check(); err != nil {
			return nil, err
		}
	}
	return d.approval.sign(h[:], reason)
}
func Display(title, text string) error {
	if !dialog(title, text, false) {
		return unavailable
	}
	return nil
}
