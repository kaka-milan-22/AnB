//go:build !anb_v3_test

package main

import (
	"strings"
	"testing"

	"github.com/kaka-milan-22/AnB/v5/internal/access"
	"github.com/kaka-milan-22/AnB/v5/internal/approval"
	"github.com/kaka-milan-22/AnB/v5/internal/hardware"
)

func TestOperatorProviderBinding(t *testing.T) {
	pin := strings.Repeat("a", 64)
	for _, tc := range []struct {
		provider, hash string
		ok             bool
	}{
		{"", "", false}, {"secure-enclave", "", false}, {"cryptokit", pin, hardware.StorageProvider() == "cryptokit"}, {"cryptokit-local-acl", pin, hardware.StorageProvider() == "cryptokit-local-acl"}, {"cryptokit", "", false}, {"cryptokit", "short", false}, {"cryptokit", strings.Repeat("z", 64), false}, {"cryptokit", strings.ToUpper(pin), false}, {"", pin, false}, {"secure-enclave", pin, false}, {"software", "", false},
	} {
		p := profile{Version: access.Version, Label: "test", Provider: tc.provider, SealedHash: tc.hash}
		if p.validProvider() != tc.ok {
			t.Fatalf("unexpected provider decision for %q %q", tc.provider, tc.hash)
		}
	}
	if (profile{Label: "test", Provider: "cryptokit", SealedHash: pin}).validProvider() {
		t.Fatal("legacy profile")
	}
}

func TestProfileApprovalMode(t *testing.T) {
	p := profile{Version: access.Version, Label: "mini", Provider: hardware.StorageProvider(), SealedHash: access.Digest(nil)}
	for _, m := range []approval.Mode{"", approval.TouchID, approval.DevicePassword, "auto"} {
		p.Mode = m
		if p.validProvider() != (m != "auto") {
			t.Fatal(m)
		}
	}
	for e, code := range map[error]string{hardware.ErrPasswordUnavailable: "password-unavailable", hardware.ErrPasswordFailed: "password-failed", hardware.ErrNoEnclave: "enclave-unavailable", hardware.ErrCancelled: "cancel"} {
		if errorCode(e) != code {
			t.Fatal(e)
		}
	}
}
