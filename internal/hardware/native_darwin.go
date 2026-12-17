//go:build darwin && arm64 && cgo

package hardware

/*
#cgo LDFLAGS: -framework Foundation -framework Security -framework LocalAuthentication -framework AppKit
#include <stdlib.h>
int capable(void);
int notifyUser(const char*,const char*,int);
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
