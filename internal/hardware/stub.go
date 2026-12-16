//go:build !darwin || !cgo || !arm64

package hardware

func Available() bool                                     { return false }
func native(string, bool, []byte, string) ([]byte, error) { return nil, unavailable }
func dialog(string, string, bool) bool                    { return false }
