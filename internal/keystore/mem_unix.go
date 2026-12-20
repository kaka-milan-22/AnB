//go:build unix

package keystore

import (
	"github.com/kaka-milan-22/AnB/v3/internal/crypto"
	"golang.org/x/sys/unix"
)

// A separate mapping prevents releasing one key from unlocking a neighbour
// on the same Go heap page. Keep custody available on hosts with a low lock limit.
type heldKey struct {
	data           []byte
	mapped, locked bool
}

func holdKey(src []byte) heldKey {
	data, err := unix.Mmap(-1, 0, len(src), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_ANON|unix.MAP_PRIVATE)
	if err != nil {
		return heldKey{data: append([]byte(nil), src...)}
	}
	locked := unix.Mlock(data) == nil
	copy(data, src)
	return heldKey{data: data, mapped: true, locked: locked}
}

func (k heldKey) release() {
	crypto.Wipe(k.data)
	if k.mapped {
		_ = unix.Munmap(k.data)
	}
}
