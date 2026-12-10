//go:build linux

package keystore

import (
	"errors"
	"golang.org/x/sys/unix"
)

// Harden disables core dumps before unlocking. Key pages are locked individually.
func Harden() error {
	return errors.Join(unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{Cur: 0, Max: 0}), unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0))
}
