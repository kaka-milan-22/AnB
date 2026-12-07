package ca

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"testing"
	"time"
)

func TestRejectsUnsupportedCSRAndCAKey(t *testing.T) {
	authority, err := NewCA("test-ca", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	_, legacy, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	other, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []any{legacy, other} {
		der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "alice"}}, key)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := authority.SignCSR(encode(pemCSR, der), time.Hour); err == nil {
			t.Fatalf("accepted CSR from %T", key)
		}
		pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := parseKey(encode(pemKey, pkcs8)); err == nil {
			t.Fatalf("accepted private key %T", key)
		}
	}

	otherCA, err := NewCA("test-ca", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM, err := otherCA.MarshalKey()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCA(authority.CertPEM, keyPEM); err == nil {
		t.Fatal("accepted mismatched CA key")
	}
	csr, _, err := GenerateCSR("alice")
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(csr)
	block.Bytes[len(block.Bytes)-1] ^= 1
	if _, _, err := authority.SignCSR(pem.EncodeToMemory(block), time.Hour); err == nil {
		t.Fatal("accepted corrupt CSR signature")
	}
}
