package hardware

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/json/v2"
	"errors"

	"github.com/kaka-milan-22/AnB/v5/internal/access"
)

const maxBlock = 16384

var ErrNoCryptoKit = errors.New("CryptoKit unavailable in this build; use scripts/cryptokit.sh on Apple Silicon")

type sealedPair struct {
	Version  int    `json:"version"`
	TLS      []byte `json:"tls"`
	Approval []byte `json:"approval"`
}

// CreateCryptoKit returns opaque device-bound representations, never scalar keys.
func CreateCryptoKit(label string) (*Device, []byte, error) {
	if !CryptoKitEnabled {
		return nil, nil, ErrNoCryptoKit
	}
	if !Available() || len(label) == 0 || len(label) > 64 || !dialog("AnB — CryptoKit enrollment", "Create a silent TLS key and a separate Touch ID approval key for "+label+"?", true) {
		return nil, nil, unavailable
	}
	return newCryptoKit()
}
func newCryptoKit() (*Device, []byte, error) {
	pair := sealedPair{Version: access.Version}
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
	var pair sealedPair
	if len(data) > 3*maxBlock || json.Unmarshal(data, &pair, json.RejectUnknownMembers(true)) != nil || pair.Version != access.Version || len(pair.TLS) == 0 || len(pair.Approval) == 0 {
		return nil, unavailable
	}
	return pair.open(false)
}
func (p *sealedPair) open(create bool) (*Device, error) {
	open := func(b *[]byte, approval bool) (*signer, error) {
		raw, block, e := sealedOperation(approval, *b, create, nil, "Load AnB public key")
		if e != nil {
			return nil, e
		}
		pub, e := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), raw)
		if e != nil {
			return nil, unavailable
		}
		*b = block
		return &signer{public: pub, signDigest: func(digest []byte, reason string) ([]byte, error) {
			sig, _, e := sealedOperation(approval, block, false, digest, reason)
			return sig, e
		}}, nil
	}
	tls, e := open(&p.TLS, false)
	if e != nil {
		return nil, e
	}
	approval, e := open(&p.Approval, true)
	if e != nil {
		return nil, e
	}
	if tls.public.Equal(approval.public) {
		return nil, unavailable
	}
	return &Device{tls: tls, approval: approval, environment: "isolated-test"}, nil
}

// Enroll stores only device-bound CryptoKit data, without replacing any item.
func Enroll(label string) (*Device, string, error) {
	d, b, e := CreateCryptoKit(label)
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

func LoadDevice(pin, environment string) (*Device, error) {
	if len(pin) != 64 || !access.Name(environment) {
		return nil, unavailable
	}
	b, e := protectedState(pin, nil)
	if e != nil {
		return nil, e
	}
	defer clear(b)
	d, e := RestoreCryptoKit(b)
	if e != nil {
		return nil, e
	}
	d.environment = environment
	return d, nil
}
