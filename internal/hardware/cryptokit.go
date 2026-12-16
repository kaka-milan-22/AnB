package hardware

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/json/v2"
	"errors"
)

const maxBlock = 16384

var ErrNoCryptoKit = errors.New("CryptoKit unavailable in this build; use scripts/cryptokit.sh on Apple Silicon")

type sealedPair struct {
	TLS      []byte `json:"tls"`
	Approval []byte `json:"approval"`
}

// CreateCryptoKit returns opaque device-bound representations, never scalar keys.
func CreateCryptoKit(label string) (*Device, []byte, error) {
	if !CryptoKitEnabled {
		return nil, nil, ErrNoCryptoKit
	}
	if !Available() || len(label) == 0 || len(label) > 64 || !dialog("AnB — CryptoKit test enrollment", "Create Touch ID protected TLS and approval keys for "+label+"? For isolated tests only.", true) {
		return nil, nil, unavailable
	}
	return newCryptoKit()
}
func newCryptoKit() (*Device, []byte, error) {
	var pair sealedPair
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
	if len(data) > 3*maxBlock || json.Unmarshal(data, &pair, json.RejectUnknownMembers(true)) != nil || len(pair.TLS) == 0 || len(pair.Approval) == 0 {
		return nil, unavailable
	}
	return pair.open(false)
}
func (p *sealedPair) open(create bool) (*Device, error) {
	open := func(b *[]byte) (*signer, error) {
		raw, block, e := sealedOperation(*b, create, nil, "Load AnB public key")
		if e != nil {
			return nil, e
		}
		pub, e := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), raw)
		if e != nil {
			return nil, unavailable
		}
		*b = block
		return &signer{public: pub, signDigest: func(digest []byte, reason string) ([]byte, error) {
			sig, _, e := sealedOperation(block, false, digest, reason)
			return sig, e
		}}, nil
	}
	tls, e := open(&p.TLS)
	if e != nil {
		return nil, e
	}
	approval, e := open(&p.Approval)
	if e != nil {
		return nil, e
	}
	if tls.public.Equal(approval.public) {
		return nil, unavailable
	}
	return &Device{tls, approval}, nil
}
