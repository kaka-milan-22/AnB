// Package approval defines local authentication choices. No business request
// or wire message is allowed to choose an approval mode.
package approval

import (
	"encoding/json/v2"
	"errors"
	"runtime"
)

type Mode string

const (
	TouchID        Mode = "touch-id"
	DevicePassword Mode = "device-password"
)

var ErrMode = errors.New("invalid approval mode (expected touch-id or device-password)")

func (m Mode) Valid() bool { return m == TouchID || m == DevicePassword }

// Only a missing field in a protected v5.0 profile or sealed pair is legacy.
// An explicitly empty value must never silently select another credential.
func (m *Mode) UnmarshalJSON(data []byte) error {
	var s string
	if json.Unmarshal(data, &s) != nil || !Mode(s).Valid() {
		return ErrMode
	}
	*m = Mode(s)
	return nil
}

func (m Mode) Stored() Mode {
	if m == "" {
		return TouchID
	}
	return m
}

func (m Mode) Label() string {
	switch m {
	case TouchID:
		return "Touch ID"
	case DevicePassword:
		return "Device Password"
	}
	return "unknown"
}

// Check the platform before accessing any installation path or prompting.
// A TPM alone does not establish per-signature account authentication.
func PlatformError() error {
	return platformError(runtime.GOOS, runtime.GOARCH)
}

func platformError(os, arch string) error {
	switch os {
	case "darwin":
		if arch == "arm64" {
			return nil
		}
	case "windows":
		return errors.New("Windows approval unavailable: no verified password-only TPM signing provider. Windows Hello PIN is not a login password")
	case "linux":
		return errors.New("Linux approval unavailable: no verified per-signature login password and TPM provider")
	}
	return errors.New("hardware approval unavailable on this platform")
}
