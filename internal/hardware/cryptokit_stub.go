//go:build !darwin || !arm64 || !cgo || !anb_cryptokit

package hardware

import (
	"github.com/kaka-milan-22/AnB/v5/internal/access"
	"github.com/kaka-milan-22/AnB/v5/internal/approval"
)

func review(access.Challenge, string, approval.Mode) (string, error) { return "", ErrNoCryptoKit }
func passwordAvailable() bool                                        { return false }

const CryptoKitEnabled = false

type unsupportedProvider struct{}

func Native() Provider { return unsupportedProvider{} }

func (unsupportedProvider) CheckApproval(mode approval.Mode) error {
	if !mode.Valid() {
		return approval.ErrMode
	}
	if err := approval.PlatformError(); err != nil {
		return err
	}
	return ErrNoCryptoKit
}

func (p unsupportedProvider) Enroll(_ string, mode approval.Mode) (*Device, string, error) {
	return nil, "", p.CheckApproval(mode)
}
func (p unsupportedProvider) LoadDevice(_, _ string, mode approval.Mode) (*Device, error) {
	return nil, p.CheckApproval(mode)
}

func StorageProvider() string { return "cryptokit" }

func sealedOperation(keyPurpose, []byte, bool, []byte, string) ([]byte, []byte, error) {
	return nil, nil, unavailable
}

func protectedState(string, []byte) ([]byte, error) { return nil, ErrNoCryptoKit }

func EnclaveAvailable() bool { return false }
