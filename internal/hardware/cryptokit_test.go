package hardware

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"testing"
)

func TestCryptoKitFailsClosed(t *testing.T) {
	for _, b := range [][]byte{nil, []byte("{}"), []byte(`{"tls":"YQ=="}`), []byte(`{"approval":"YQ=="}`), bytes.Repeat([]byte{'x'}, 3*maxBlock+1)} {
		if d, e := RestoreCryptoKit(b); e == nil || d != nil {
			t.Fatal("invalid sealed pair accepted")
		}
	}
	if !CryptoKitEnabled {
		if _, _, e := CreateCryptoKit("test"); !errors.Is(e, ErrNoCryptoKit) {
			t.Fatal(e)
		}
		if _, e := RestoreCryptoKit([]byte("{}")); !errors.Is(e, ErrNoCryptoKit) {
			t.Fatal(e)
		}
	}
}

func TestSignerValidatesBridgeResult(t *testing.T) {
	k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	h := sha256.Sum256([]byte("bridge"))
	calls := 0
	s := signer{public: &k.PublicKey, signDigest: func(b []byte, _ string) ([]byte, error) {
		calls++
		return ecdsa.SignASN1(rand.Reader, k, b)
	}}
	if _, e = s.Sign(nil, h[:31], crypto.SHA256); e == nil {
		t.Fatal("short digest")
	}
	if _, e = s.Sign(nil, h[:], crypto.SHA512); e == nil || calls != 0 {
		t.Fatal("invalid hash reached bridge")
	}
	if _, e = s.Sign(nil, h[:], crypto.SHA256); e != nil || calls != 1 {
		t.Fatal("valid signature rejected")
	}
	s.signDigest = func(b []byte, _ string) ([]byte, error) {
		double := sha256.Sum256(b)
		return ecdsa.SignASN1(rand.Reader, k, double[:])
	}
	if _, e = s.Sign(nil, h[:], crypto.SHA256); e == nil {
		t.Fatal("double hashed signature accepted")
	}
}
