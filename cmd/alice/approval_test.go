//go:build !anb_v3_test

package main

import (
	"os"
	"strings"
	"testing"

	"github.com/kaka-milan-22/AnB/v5/internal/approval"
	"github.com/kaka-milan-22/AnB/v5/internal/signeripc"
)

func TestApprovalCLI(t *testing.T) {
	for _, args := range [][]string{nil, {"--help"}, {"identity", "enroll", "--help"}} {
		got, err := listCLI(t, args, nil, 0)
		if err != nil || !strings.Contains(got, "--approval-mode touch-id|device-password") || !strings.Contains(got, "Default: touch-id") {
			t.Fatal(args, got, err)
		}
	}
	for _, args := range [][]string{{"doctor", "--approval-mode", "touch-id"}, {"identity", "current", "--approval-mode=device-password"}, {"rm", "dev.test", "--approval-mode=touch-id"}, {"get", "--reveal", "dev.test", "--approval-mode=device-password"}, {"identity", "enroll", "--approval-mode=automatic"}} {
		if _, err := listCLI(t, args, nil, 0); err == nil {
			t.Fatalf("accepted %v", args)
		}
	}
}

func TestDoctorApproval(t *testing.T) {
	for _, tc := range []struct {
		version string
		mode    approval.Mode
		ready   bool
		want    string
	}{
		{"1.0.2", "", false, "Touch ID (legacy signer"},
		{"1.1.0", approval.TouchID, true, "Touch ID (touch-id), available: true"},
		{"1.1.0", approval.DevicePassword, true, "Device Password (device-password), available: true"},
		{"1.1.0", approval.DevicePassword, false, "Device Password (device-password), available: false"},
	} {
		dst, err := os.CreateTemp(t.TempDir(), "doctor")
		if err != nil {
			t.Fatal(err)
		}
		count := 0
		err = runAlice(dst, []string{"--profile", "mini", "doctor"}, func(q signeripc.Request) (signeripc.Response, error) {
			count++
			if q.Operation != "doctor" || q.Profile != "mini" {
				t.Fatal(q)
			}
			return signeripc.Response{Version: 1, Signer: tc.version, Keychain: true, Enclave: true, Mode: tc.mode, ApprovalAvailable: tc.ready, Result: &signeripc.Result{Status: "ok"}}, nil
		})
		dst.Close()
		got, readErr := os.ReadFile(dst.Name())
		if readErr != nil || count != 1 || (err != nil) != (tc.mode != "" && !tc.ready) || !strings.Contains(string(got), tc.want) {
			t.Fatalf("calls=%d, %s, %v", count, got, err)
		}
	}
}
