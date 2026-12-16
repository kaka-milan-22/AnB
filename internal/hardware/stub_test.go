//go:build !darwin || !cgo || !arm64

package hardware

import "testing"

func TestNoProviderFallback(t *testing.T) {
	if Available() {
		t.Fatal("reported biometric support")
	}
	for _, create := range []bool{true, false} {
		if _, e := Open("operator", create); e == nil {
			t.Fatal("unexpected fallback")
		}
	}
}
