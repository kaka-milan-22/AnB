//go:build darwin && arm64 && cgo && anb_cryptokit

package hardware

/*
#include <stdint.h>
int32_t anbEnclaveAvailable(void);
int32_t anbPasswordAvailable(void);
int32_t anbLocalACL(void);
int32_t anbSealedState(const char*,uint8_t*,int32_t,int32_t);
int32_t anbReview(const char*, char*, int32_t);
#include <stdlib.h>
int32_t anbCryptoKit(int32_t,uint8_t*, int32_t, int32_t, const uint8_t*, const char*, uint8_t*);
*/
import "C"
import (
	"encoding/json/v2"
	"errors"
	"unsafe"

	"github.com/kaka-milan-22/AnB/v5/internal/access"
	"github.com/kaka-milan-22/AnB/v5/internal/approval"
)

func passwordAvailable() bool { return C.anbPasswordAvailable() == 1 }

func review(c access.Challenge, environment string, mode approval.Mode) (string, error) {
	if !mode.Valid() {
		return "", approval.ErrMode
	}
	data, e := json.Marshal(struct {
		access.Challenge
		Environment  string
		ApprovalMode approval.Mode
	}{c, environment, mode})
	if e != nil || len(data) > 32768 {
		return "", unavailable
	}
	b := C.CString(string(data))
	defer C.free(unsafe.Pointer(b))
	var reason [1024]C.char
	switch C.anbReview(b, &reason[0], 1024) {
	case 1:
		return C.GoString(&reason[0]), nil
	case 0:
		return "", ErrCancelled
	case -2:
		return "", access.ErrExpired
	default:
		return "", errors.New("approval window unavailable or unsafe request")
	}
}

const CryptoKitEnabled = true

func Native() Provider { return cryptoKitProvider{} }

// A generation request is explicit. Missing state must never rotate a key.
func sealedOperation(purpose keyPurpose, block []byte, create bool, digest []byte, reason string) (raw, sealed []byte, err error) {
	if create != (len(block) == 0) || len(block) > maxBlock || (digest != nil && (create || len(digest) != 32)) {
		return nil, nil, unavailable
	}
	count := len(block)
	if create {
		block = make([]byte, maxBlock)
	}
	var hash *C.uint8_t
	if digest != nil {
		hash = (*C.uint8_t)(unsafe.Pointer(&digest[0]))
	}
	why := C.CString(reason)
	defer C.free(unsafe.Pointer(why))
	buf := make([]byte, 72)
	n := int(C.anbCryptoKit(C.int32_t(purpose), (*C.uint8_t)(unsafe.Pointer(&block[0])), C.int32_t(count), C.int32_t(len(block)), hash, why, (*C.uint8_t)(unsafe.Pointer(&buf[0]))))
	if purpose == tlsKey && n <= 0 {
		return nil, nil, unavailable
	}
	if purpose == passwordKey && n <= 0 {
		switch n {
		case -1:
			return nil, nil, ErrCancelled
		case -4:
			return nil, nil, ErrPasswordFailed
		default:
			return nil, nil, ErrPasswordUnavailable
		}
	}
	if n == -1 {
		return nil, nil, ErrTouchCancelled
	}
	if n == -3 {
		return nil, nil, ErrTouchUnavailable
	}
	if n == -4 {
		return nil, nil, ErrTouchRejected
	}
	if n == -2 {
		return nil, nil, ErrTouchFailed
	}
	if n <= 0 {
		return nil, nil, unavailable
	}
	if create && n <= len(block) {
		return buf[:65], block[:n:n], nil
	}
	if create || n > len(buf) {
		return nil, nil, unavailable
	}
	return buf[:n], block, nil
}

func StorageProvider() string {
	if C.anbLocalACL() == 1 {
		return "cryptokit-local-acl"
	}
	return "cryptokit"
}

func protectedState(pin string, data []byte) ([]byte, error) {
	count := len(data)
	if count == 0 {
		data = make([]byte, 3*maxBlock)
	}
	key := C.CString(pin)
	defer C.free(unsafe.Pointer(key))
	n := int(C.anbSealedState(key, (*C.uint8_t)(unsafe.Pointer(&data[0])), C.int32_t(count), C.int32_t(len(data))))
	if n <= 0 || n > len(data) || access.Digest(data[:n]) != pin {
		clear(data)
		return nil, errors.New("protected CryptoKit state unavailable: check enrollment, signature and Keychain access")
	}
	return data[:n], nil
}

func EnclaveAvailable() bool { return C.anbEnclaveAvailable() == 1 }
