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
	"github.com/kaka-milan-22/AnB/v5/internal/approval"
)

var unavailable = errors.New("hardware key unavailable or denied; verify signing entitlements and enrollment")

// Matches the Swift KeyPurpose values. Only the TLS key may sign silently.
type keyPurpose int32

const (
	tlsKey keyPurpose = iota
	touchKey
	passwordKey
)

// Provider is selected by the build, never by an IPC request or environment.
// Future native adapters must bind the mode to the hardware key itself.
type Provider interface {
	CheckApproval(approval.Mode) error
	Enroll(label string, mode approval.Mode) (*Device, string, error)
	LoadDevice(pin, environment string, expected approval.Mode) (*Device, error)
}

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
	mode          approval.Mode
}

func (d *Device) TLS() crypto.Signer              { return d.tls }
func (d *Device) ApprovalPublic() ([]byte, error) { return d.approval.public.Bytes() }

var (
	ErrCancelled           = errors.New("approval cancelled")
	ErrTouchUnavailable    = errors.New("Touch ID unavailable")
	ErrTouchRejected       = errors.New("Touch ID authentication failed")
	ErrTouchCancelled      = errors.New("Touch ID cancelled")
	ErrTouchFailed         = errors.New("Touch ID authentication failed or unavailable")
	ErrNoEnclave           = errors.New("Secure Enclave unavailable")
	ErrModeMismatch        = errors.New("approval mode does not match protected key")
	ErrPasswordUnavailable = errors.New("Device Password unavailable")
	ErrPasswordFailed      = errors.New("Device Password authentication failed")
	reviewing              atomic.Bool
)

func (d *Device) Approve(c access.Challenge) ([]byte, error) {
	return d.ApproveChecked(c, nil)
}

// ApproveChecked rechecks the local destination on both sides of the native
// prompt. It never substitutes for Bob's checks.
func (d *Device) ApproveChecked(c access.Challenge, check func() error) ([]byte, error) {
	return d.approve(c, check, review)
}

func (d *Device) approve(c access.Challenge, check func() error, present func(access.Challenge, string, approval.Mode) (string, error)) ([]byte, error) {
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
	if !d.mode.Valid() || d.approval == nil {
		return nil, unavailable
	}
	reason, err := present(c, d.environment, d.mode)
	if err != nil {
		return nil, err
	}
	recheck := func() error {
		if time.Now().UnixMilli() >= c.Expires {
			return access.ErrExpired
		}
		if check != nil {
			if err := check(); err != nil {
				return err
			}
			if time.Now().UnixMilli() >= c.Expires {
				return access.ErrExpired
			}
		}
		return nil
	}
	if err := recheck(); err != nil {
		return nil, err
	}
	sig, err := d.approval.sign(h[:], reason)
	if err != nil {
		return nil, err
	}
	if err := recheck(); err != nil {
		return nil, err
	}
	return sig, nil
}
func Display(title, text string) error {
	if !dialog(title, text, false) {
		return unavailable
	}
	return nil
}
