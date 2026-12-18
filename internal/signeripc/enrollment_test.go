package signeripc

import (
	"bytes"
	"testing"

	"github.com/kaka-milan-22/AnB/v5/internal/approval"
)

func TestEnrollmentModeSelection(t *testing.T) {
	t.Setenv("ANB_APPROVAL_MODE", "device-password")
	base := []string{"--bob", "localhost:9443", "--ca", "ca.crt"}
	for _, tc := range []struct {
		args []string
		mode approval.Mode
	}{
		{nil, approval.TouchID},
		{[]string{"--approval-mode", "touch-id"}, approval.TouchID},
		{[]string{"--approval-mode=device-password"}, approval.DevicePassword},
		{[]string{"--approval-mode", "device-password", "--label", "mini"}, approval.DevicePassword},
		{[]string{"--approval-mode", ""}, ""}, {[]string{"--approval-mode"}, ""},
		{[]string{"--approval-mode", "Touch-ID"}, ""}, {[]string{"--approval-mode=pin"}, ""},
		{[]string{"--approval-mode", "device-password", "--approval-mode", "touch-id"}, ""},
		{[]string{"--approval-mode=touch-id", "--approval-mode=touch-id"}, ""},
	} {
		opt, err := ParseEnrollment(append(base, tc.args...))
		if tc.mode == "" {
			if err != approval.ErrMode {
				t.Fatalf("%q: %v", tc.args, err)
			}
		} else if err != nil || opt.Mode != tc.mode || opt.Name != "operator" || opt.Server != "localhost" {
			t.Fatalf("%q: %+v %v", tc.args, opt, err)
		}
	}
}

func TestDoctorCompatibility(t *testing.T) {
	for version, want := range map[string]string{"1.0.2": "doctor", "1.1.0": "doctor-approval"} {
		ok, err := supportsApprovalMode("alice-signer " + version + " IPC 1 wire 401\n")
		if err != nil || ok != (want == "doctor-approval") {
			t.Fatal(version, err)
		}
		r, err := (Request{Version: Version, Operation: want, Profile: "mini"}).Business()
		if err != nil || r.Op != "status" {
			t.Fatal("doctor must only query status")
		}
	}
	if _, err := supportsApprovalMode("invalid"); err != Upgrade {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if err := Write(&b, Response{Version: 1, Signer: "1.1.0", Enclave: true}, MaxResponse); err != nil || bytes.Contains(b.Bytes(), []byte("approval")) {
		t.Fatal("legacy response changed")
	}
	b.Reset()
	reply := Response{Version: 1, Signer: "1.1.0", Mode: approval.DevicePassword, ApprovalAvailable: true}
	var got Response
	if Write(&b, reply, MaxResponse) != nil || Read(&b, &got, MaxResponse) != nil || got != reply {
		t.Fatal("diagnostic round trip")
	}
}
