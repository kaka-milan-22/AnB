//go:build darwin

package keystore

import "golang.org/x/sys/unix"

// Harden disables core dumps before unlocking. Key pages are locked individually.
func Harden() error { return unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{Cur: 0, Max: 0}) }
