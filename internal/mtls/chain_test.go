package mtls

import (
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"testing"
)

// VerifyConnection receives the paths already authenticated by crypto/x509.
// Exercise the extra policy at each position, including an alternate path.
func TestVerifyChainChecksEveryCertificate(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	good := &x509.Certificate{PublicKey: key.PublicKey(), SignatureAlgorithm: x509.MLDSA65}
	for _, position := range []int{0, 1, 2} {
		for _, bad := range []*x509.Certificate{
			{PublicKey: good.PublicKey, SignatureAlgorithm: x509.PureEd25519},
			{PublicKey: nil, SignatureAlgorithm: x509.MLDSA65},
		} {
			chain := []*x509.Certificate{good, good, good}
			chain[position] = bad
			state := tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{good, good}, chain}}
			if verifyChain(state) == nil {
				t.Fatalf("accepted disallowed certificate at position %d", position)
			}
		}
	}
}
