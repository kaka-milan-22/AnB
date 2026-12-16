// Package hardware exposes distinct TLS and operation keys. Only public
// points and signatures cross the native boundary.
package hardware

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"errors"
	"io"
)

var unavailable = errors.New("Secure Enclave / Touch ID unavailable or denied; verify signing entitlements and enrollment")

type signer struct {
	tag    string
	public *ecdsa.PublicKey
}

func (s *signer) Public() crypto.PublicKey { return s.public }
func (s *signer) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts == nil || opts.HashFunc() != crypto.SHA256 || len(digest) != 32 {
		return nil, unavailable
	}
	return s.sign(digest, "Authenticate the AnB human identity")
}
func (s *signer) sign(digest []byte, reason string) ([]byte, error) {
	sig, e := native(s.tag, false, digest, reason)
	if e != nil || !ecdsa.VerifyASN1(s.public, digest, sig) {
		return nil, unavailable
	}
	return sig, nil
}

type Device struct{ tls, approval *signer }

func (d *Device) TLS() crypto.Signer              { return d.tls }
func (d *Device) ApprovalPublic() ([]byte, error) { return d.approval.public.Bytes() }
func (d *Device) Approve(summary string, h [32]byte) ([]byte, error) {
	if len(summary) > 4096 || !dialog("AnB — Approval Required", summary, true) {
		return nil, unavailable
	}
	return d.approval.sign(h[:], "Approve this AnB operation")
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
		return &signer{tag, pk}, nil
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
