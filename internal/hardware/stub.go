//go:build !darwin || !cgo || !arm64

package hardware

func Available() bool                  { return false }
func dialog(string, string, bool) bool { return false }
