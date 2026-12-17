//go:build !darwin || !cgo || !arm64

package hardware

import "testing"

func TestNoProviderFallback(t *testing.T) {
	if Available() {
		t.Fatal("reported biometric support")
	}
	if _, _, e := CreateCryptoKit("operator"); e == nil {
		t.Fatal("unexpected fallback")
	}
}
