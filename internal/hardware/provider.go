// Package hardware exposes distinct TLS and operation keys. Native bridges return
// public points, signatures and optionally device-bound encrypted blocks.
package hardware

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"errors"
	"io"
	"sync/atomic"
	"time"

	"github.com/kaka-milan-22/AnB/v4/internal/access"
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
	return s.sign(digest, "Authenticate the AnB human identity")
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

type Device struct{ tls, approval *signer }

func (d *Device) TLS() crypto.Signer              { return d.tls }
func (d *Device) ApprovalPublic() ([]byte, error) { return d.approval.public.Bytes() }

var (
	ErrCancelled      = errors.New("operation cancelled by user")
	ErrTouchCancelled = errors.New("Touch ID cancelled")
	ErrTouchFailed    = errors.New("Touch ID authentication failed or unavailable")
	reviewing         atomic.Bool
)

func (d *Device) Approve(c access.Challenge) ([]byte, error) {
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
	reason, err := review(c)
	if err != nil {
		return nil, err
	}
	if time.Now().UnixMilli() >= c.Expires {
		return nil, access.ErrExpired
	}
	return d.approval.sign(h[:], reason)
}
func Display(title, text string) error {
	if !dialog(title, text, false) {
		return unavailable
	}
	return nil
}
func Open(label string, create bool) (*Device, error) {
	if !Available() || len(label) < 1 || len(label) > 64 {
		return nil, unavailable
	}
	if create && !dialog("AnB — Hardware enrollment", "Generate two new non-exportable keys for "+label+"?", true) {
		return nil, unavailable
	}
	open := func(purpose string) (*signer, error) {
		tag := "org.anb.v4." + purpose + "." + label
		raw, e := native(tag, create, nil, "Access AnB public key")
		if e != nil {
			return nil, e
		}
		pk, e := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), raw)
		if e != nil {
			return nil, e
		}
		return &signer{public: pk, signDigest: func(digest []byte, reason string) ([]byte, error) {
			return native(tag, false, digest, reason)
		}}, nil
	}
	tls, e := open("tls")
	if e != nil {
		return nil, e
	}
	approval, e := open("approval")
	if e != nil {
		return nil, e
	}
	if tls.public.Equal(approval.public) {
		return nil, unavailable
	}
	return &Device{tls, approval}, nil
}
