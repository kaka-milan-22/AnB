//go:build !darwin || !arm64 || !cgo || !anb_cryptokit

package hardware

import "github.com/kaka-milan-22/AnB/v5/internal/access"

func review(access.Challenge, string) (string, error) { return "", ErrNoCryptoKit }

const CryptoKitEnabled = false

func StorageProvider() string { return "cryptokit" }

func sealedOperation(bool, []byte, bool, []byte, string) ([]byte, []byte, error) {
	return nil, nil, unavailable
}

func protectedState(string, []byte) ([]byte, error) { return nil, ErrNoCryptoKit }

func EnclaveAvailable() bool { return false }
