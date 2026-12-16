//go:build darwin && arm64 && cgo && anb_cryptokit

package hardware

/*
#include <stdint.h>
int32_t anbReview(const char*, char*, int32_t);
#include <stdlib.h>
int32_t anbCryptoKit(uint8_t*, int32_t, int32_t, const uint8_t*, const char*, uint8_t*);
*/
import "C"
import (
	"encoding/json/v2"
	"errors"
	"unsafe"

	"github.com/kaka-milan-22/AnB/v4/internal/access"
)

func review(c access.Challenge) (string, error) {
	data, e := json.Marshal(c)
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

// A generation request is explicit. Missing state must never rotate a key.
func sealedOperation(block []byte, create bool, digest []byte, reason string) (raw, sealed []byte, err error) {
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
	n := int(C.anbCryptoKit((*C.uint8_t)(unsafe.Pointer(&block[0])), C.int32_t(count), C.int32_t(len(block)), hash, why, (*C.uint8_t)(unsafe.Pointer(&buf[0]))))
	if n == -1 {
		return nil, nil, ErrTouchCancelled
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
