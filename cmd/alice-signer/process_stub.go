//go:build !darwin || !cgo

package main

func secureProcess() bool { return false }
