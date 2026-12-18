package hardware

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/kaka-milan-22/AnB/v5/internal/access"
	"github.com/kaka-milan-22/AnB/v5/internal/approval"
)

func TestSealedModePin(t *testing.T) {
	const legacy = `{"version":401,"tls":"YQ==","approval":"Yg=="}`
	for _, tc := range []struct {
		field string
		mode  approval.Mode
	}{
		{"", approval.TouchID},
		{`,"approval_mode":"touch-id"`, approval.TouchID},
		{`,"approval_mode":"device-password"`, approval.DevicePassword},
		{`,"approval_mode":null`, ""}, {`,"approval_mode":""`, ""}, {`,"approval_mode":"any"`, ""},
	} {
		b := []byte(legacy[:len(legacy)-1] + tc.field + "}")
		p, err := decodePair(b)
		if tc.mode == "" {
			if err == nil {
				t.Fatal("accepted", tc.field)
			}
			continue
		}
		if err != nil || p.Mode.Stored() != tc.mode {
			t.Fatal(tc.field, err)
		}
		for _, other := range []approval.Mode{"", approval.TouchID, approval.DevicePassword} {
			if other == tc.mode {
				continue
			}
			if d, e := restoreDevice(b, "test", other); d != nil || e != ErrModeMismatch {
				t.Fatal("mismatched profile reached native keys", e)
			}
		}
	}
	if _, _, e := CreateCryptoKitMode("fixture", "automatic"); e != approval.ErrMode {
		t.Fatal(e)
	}
}

func TestFreshChallengePerApproval(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []approval.Mode{approval.DevicePassword, approval.TouchID} {
		d := Device{mode: mode, environment: "test"}
		var events string
		var expected [32]byte
		present := func(c access.Challenge, env string, m approval.Mode) (string, error) {
			events += "review "
			if env != "test" || m != mode || c.SigningDigest() != expected {
				t.Fatal("unexpected review")
			}
			return "fixture", nil
		}
		d.approval = &signer{public: &key.PublicKey, signDigest: func(b []byte, reason string) ([]byte, error) {
			events += "sign "
			if reason != "fixture" || !bytes.Equal(b, expected[:]) {
				t.Fatal("wrong signature input")
			}
			return ecdsa.SignASN1(rand.Reader, key, b)
		}}
		var previous []byte
		for _, op := range []string{"overwrite", "reveal", "delete", "import"} {
			c := access.Challenge{Version: access.Version, ID: access.Digest([]byte(op)), Operation: op, Expires: time.Now().Add(time.Minute).UnixMilli()}
			expected = c.SigningDigest()
			sig, e := d.approve(c, func() error { events += "check "; return nil }, present)
			if e != nil || events != "review check sign check " || !ecdsa.VerifyASN1(&key.PublicKey, expected[:], sig) || ecdsa.VerifyASN1(&key.PublicKey, expected[:], previous) {
				t.Fatal(mode, op, events, e)
			}
			previous = sig
			events = ""
		}
	}
}

func TestApprovalStopsWithoutProof(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		stage     string
		fail      error
		wantCalls int
	}{
		{"expired", access.ErrExpired, 0}, {"review", ErrCancelled, 0}, {"before", unavailable, 0},
		{"sign", ErrCancelled, 1}, {"sign", ErrPasswordUnavailable, 1}, {"sign", ErrPasswordFailed, 1},
		{"after", unavailable, 1},
	} {
		c := access.Challenge{Version: access.Version, ID: access.Digest(nil), Expires: time.Now().Add(time.Minute).UnixMilli()}
		if tc.stage == "expired" {
			c.Expires = 1
		}
		calls := 0
		d := Device{mode: approval.DevicePassword, approval: &signer{public: &key.PublicKey, signDigest: func(b []byte, _ string) ([]byte, error) {
			calls++
			if tc.stage == "sign" {
				return nil, tc.fail
			}
			return ecdsa.SignASN1(rand.Reader, key, b)
		}}}
		sig, err := d.approve(c, func() error {
			if tc.stage == "before" || (tc.stage == "after" && calls > 0) {
				return tc.fail
			}
			return nil
		}, func(access.Challenge, string, approval.Mode) (string, error) {
			if tc.stage == "expired" {
				t.Fatal("expired challenge reached UI")
			}
			if tc.stage == "review" {
				return "", tc.fail
			}
			return "fixture", nil
		})
		if sig != nil || !errors.Is(err, tc.fail) || calls != tc.wantCalls {
			t.Fatal(tc.stage, err, calls)
		}
	}
}

func TestMissingProvider(t *testing.T) {
	if CryptoKitEnabled {
		t.Skip("native build")
	}
	p := Native()
	if err := p.CheckApproval(approval.DevicePassword); err == nil {
		t.Fatal("missing provider")
	}
	if d, pin, e := p.Enroll("test", approval.DevicePassword); d != nil || pin != "" || e == nil {
		t.Fatal("unexpected enrollment")
	}
	if d, e := p.LoadDevice(access.Digest(nil), "test", approval.DevicePassword); d != nil || e == nil {
		t.Fatal("unexpected device")
	}
}
