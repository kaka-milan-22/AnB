package hardware

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/json/v2"
	"errors"

	"github.com/kaka-milan-22/AnB/v5/internal/access"
	"github.com/kaka-milan-22/AnB/v5/internal/approval"
)

const maxBlock = 16384

var ErrNoCryptoKit = errors.New("CryptoKit unavailable in this build; use scripts/cryptokit.sh on Apple Silicon")

type cryptoKitProvider struct{}

func (cryptoKitProvider) CheckApproval(mode approval.Mode) error {
	if !mode.Valid() {
		return approval.ErrMode
	}
	if !CryptoKitEnabled {
		return ErrNoCryptoKit
	}
	if !EnclaveAvailable() {
		return ErrNoEnclave
	}
	if mode == approval.TouchID && !Available() {
		return ErrTouchUnavailable
	}
	if mode == approval.DevicePassword && !passwordAvailable() {
		return ErrPasswordUnavailable
	}
	return nil
}

type sealedPair struct {
	Version  int           `json:"version"`
	Mode     approval.Mode `json:"approval_mode,omitempty"`
	TLS      []byte        `json:"tls"`
	Approval []byte        `json:"approval"`
}

// CreateCryptoKit returns opaque device-bound representations, never scalar keys.
func CreateCryptoKit(label string) (*Device, []byte, error) {
	return CreateCryptoKitMode(label, approval.TouchID)
}

func CreateCryptoKitMode(label string, mode approval.Mode) (*Device, []byte, error) {
	if err := (cryptoKitProvider{}).CheckApproval(mode); err != nil {
		return nil, nil, err
	}
	if !access.Name(label) || !dialog("AnB — CryptoKit enrollment", "Create a silent TLS key and a separate "+mode.Label()+" approval key for "+label+"?", true) {
		return nil, nil, ErrCancelled
	}
	d, b, err := newCryptoKit(mode)
	if err != nil {
		return nil, nil, err
	}
	if mode == approval.DevicePassword {
		// Exercise the actual ACL before persisting anything. This local proof
		// never leaves the signer and cannot be replayed as a Bob approval.
		h := sha256.New()
		h.Write([]byte("AnB/401/device-password-enrollment\x00"))
		h.Write(b)
		if _, err = d.approval.sign(h.Sum(nil), "Authorize AnB Device Password enrollment for "+label); err != nil {
			clear(b)
			return nil, nil, err
		}
	}
	return d, b, nil
}
func newCryptoKit(mode approval.Mode) (*Device, []byte, error) {
	pair := sealedPair{Version: access.Version, Mode: mode}
	d, e := pair.open(true)
	if e != nil {
		return nil, nil, e
	}
	data, e := json.Marshal(pair)
	return d, data, e
}
func RestoreCryptoKit(data []byte) (*Device, error) {
	if !CryptoKitEnabled {
		return nil, ErrNoCryptoKit
	}
	pair, err := decodePair(data)
	if err != nil {
		return nil, err
	}
	return pair.open(false)
}

func decodePair(data []byte) (sealedPair, error) {
	var pair sealedPair
	if len(data) > 3*maxBlock || access.Decode(data, &pair) != nil || pair.Version != access.Version || len(pair.TLS) == 0 || len(pair.Approval) == 0 {
		return sealedPair{}, unavailable
	}
	return pair, nil
}
func (p *sealedPair) open(create bool) (*Device, error) {
	mode := p.Mode.Stored()
	if !mode.Valid() || (create && !p.Mode.Valid()) {
		return nil, approval.ErrMode
	}
	open := func(b *[]byte, purpose keyPurpose) (*signer, error) {
		raw, block, e := sealedOperation(purpose, *b, create, nil, "Load AnB public key")
		if e != nil {
			return nil, e
		}
		pub, e := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), raw)
		if e != nil {
			return nil, unavailable
		}
		*b = block
		return &signer{public: pub, signDigest: func(digest []byte, reason string) ([]byte, error) {
			sig, _, e := sealedOperation(purpose, block, false, digest, reason)
			return sig, e
		}}, nil
	}
	tls, e := open(&p.TLS, tlsKey)
	if e != nil {
		return nil, e
	}
	purpose := touchKey
	if mode == approval.DevicePassword {
		purpose = passwordKey
	}
	approvalSigner, e := open(&p.Approval, purpose)
	if e != nil {
		return nil, e
	}
	if tls.public.Equal(approvalSigner.public) {
		return nil, unavailable
	}
	return &Device{tls: tls, approval: approvalSigner, mode: mode, environment: "isolated-test"}, nil
}

// Enroll stores only device-bound CryptoKit data, without replacing any item.
func (cryptoKitProvider) Enroll(label string, mode approval.Mode) (*Device, string, error) {
	d, b, e := CreateCryptoKitMode(label, mode)
	if e != nil {
		return nil, "", e
	}
	defer clear(b)
	pin := access.Digest(b)
	if _, e = protectedState(pin, b); e != nil {
		return nil, "", e
	}
	// A successful add alone does not prove silent read access.
	stored, err := protectedState(pin, nil)
	if err != nil {
		return nil, "", err
	}
	clear(stored)
	return d, pin, nil
}

func (cryptoKitProvider) LoadDevice(pin, environment string, expected approval.Mode) (*Device, error) {
	if len(pin) != 64 || !access.Name(environment) || !expected.Valid() {
		return nil, unavailable
	}
	b, e := protectedState(pin, nil)
	if e != nil {
		return nil, e
	}
	defer clear(b)
	return restoreDevice(b, environment, expected)
}

func restoreDevice(b []byte, environment string, expected approval.Mode) (*Device, error) {
	pair, e := decodePair(b)
	if e != nil {
		return nil, e
	}
	if !expected.Valid() || pair.Mode.Stored() != expected {
		return nil, ErrModeMismatch
	}
	d, e := pair.open(false)
	if e != nil {
		return nil, e
	}
	d.environment = environment
	return d, nil
}
