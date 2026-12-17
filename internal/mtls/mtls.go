// Package mtls builds the tls.Config for both ends of the Alice↔Bob channel.
// Both sides trust ONLY the private CA; Bob additionally requires and verifies
// a client certificate, so the connection itself proves Alice's identity.
package mtls

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/tls"
	"crypto/x509"
	"errors"

	"github.com/kaka-milan-22/AnB/v5/internal/ca"
)

func caPool(caPEM []byte) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("failed to parse CA PEM")
	}
	return pool, nil
}

func verifyChain(state tls.ConnectionState) error {
	if len(state.VerifiedChains) == 0 {
		return errors.New("missing verified peer chain")
	}
	for _, chain := range state.VerifiedChains {
		for _, cert := range chain {
			if err := ca.CheckCertificate(cert); err != nil {
				return err
			}
		}
	}
	return nil
}

func baseConfig(certPEM, keyPEM []byte) (*tls.Config, error) {
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, err
	}
	if err := ca.CheckCertificate(cert.Leaf); err != nil {
		return nil, err
	}
	return &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		VerifyConnection: verifyChain,
	}, nil
}

// ServerConfig is Bob's side: present serverCert, require+verify a client cert
// signed by the CA. TLS 1.3 only — we control both ends, so no legacy floor.
func ServerConfig(serverCertPEM, serverKeyPEM, caPEM []byte) (*tls.Config, error) {
	cfg, err := baseConfig(serverCertPEM, serverKeyPEM)
	if err != nil {
		return nil, err
	}
	pool, err := caPool(caPEM)
	if err != nil {
		return nil, err
	}
	cfg.ClientCAs = pool
	cfg.ClientAuth = tls.RequireAndVerifyClientCert
	return cfg, nil
}

// ClientConfig is Alice's side: present clientCert, verify Bob's server cert
// against the CA. serverName must match a SAN on Bob's server cert.
func ClientConfig(clientCertPEM, clientKeyPEM, caPEM []byte, serverName string) (*tls.Config, error) {
	cfg, err := baseConfig(clientCertPEM, clientKeyPEM)
	if err != nil {
		return nil, err
	}
	pool, err := caPool(caPEM)
	if err != nil {
		return nil, err
	}
	cfg.RootCAs = pool
	cfg.ServerName = serverName
	return cfg, nil
}

// SignerClient uses a non-exporting operator key. Bob's entire chain still
// passes the ordinary ML-DSA checks.
func SignerClient(leaf *x509.Certificate, key crypto.Signer, roots []byte, name string) (*tls.Config, error) {
	pool, e := caPool(roots)
	if e != nil {
		return nil, e
	}
	pk, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || !ca.OperatorLeaf(leaf) || pk.Curve != elliptic.P256() || !pk.Equal(key.Public()) || leaf.SignatureAlgorithm != x509.MLDSA65 {
		return nil, errors.New("invalid operator leaf or key")
	}
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{leaf.Raw}, Leaf: leaf, PrivateKey: key}}, RootCAs: pool, ServerName: name, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}, VerifyConnection: verifyChain}, nil
}
