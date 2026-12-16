//go:build darwin && arm64 && cgo

package hardware

/*
#cgo LDFLAGS: -framework Foundation -framework Security -framework LocalAuthentication -framework AppKit
#include <stdlib.h>
int capable(void);
int notifyUser(const char*,const char*,int);
int keyOperation(const char*,int,const unsigned char*,const char*,unsigned char*);
*/
import "C"
import (
	"strings"
	"unsafe"
)

func Available() bool { return C.capable() == 1 }
func flag(b bool) C.int {
	if b {
		return 1
	}
	return 0
}
func dialog(title, text string, approve bool) bool {
	if strings.ContainsRune(text, 0) {
		return false
	}
	a, b := C.CString(title), C.CString(text)
	defer C.free(unsafe.Pointer(a))
	defer C.free(unsafe.Pointer(b))
	return C.notifyUser(a, b, flag(approve)) == 1
}
func native(tag string, create bool, digest []byte, reason string) ([]byte, error) {
	a, b := C.CString(tag), C.CString(reason)
	defer C.free(unsafe.Pointer(a))
	defer C.free(unsafe.Pointer(b))
	var d *C.uchar
	if digest != nil {
		if len(digest) != 32 {
			return nil, unavailable
		}
		d = (*C.uchar)(&digest[0])
	}
	buf := make([]byte, 128)
	n := C.keyOperation(a, flag(create), d, b, (*C.uchar)(&buf[0]))
	if n <= 0 || n > 128 {
		return nil, unavailable
	}
	return buf[:n], nil
}
