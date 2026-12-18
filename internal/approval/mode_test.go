package approval

import (
	"encoding/json/v2"
	"testing"
)

func TestProtectedMode(t *testing.T) {
	for input, expected := range map[string]Mode{
		`{}`: TouchID, `{"mode":"touch-id"}`: TouchID, `{"mode":"device-password"}`: DevicePassword,
		`{"mode":""}`: "", `{"mode":null}`: "", `{"mode":1}`: "", `{"mode":"Touch-ID"}`: "",
		`{"mode":"device-password","mode":"touch-id"}`: "", `{"mode":"automatic"}`: "",
	} {
		var v struct {
			Mode Mode `json:"mode"`
		}
		err := json.Unmarshal([]byte(input), &v)
		if (err == nil) != expected.Valid() || err == nil && v.Mode.Stored() != expected {
			t.Fatalf("%s: %v %v", input, v.Mode, err)
		}
	}
}

func TestPlatformScope(t *testing.T) {
	if platformError("darwin", "arm64") != nil {
		t.Fatal("Apple Silicon")
	}
	for _, pair := range [][2]string{{"darwin", "amd64"}, {"windows", "amd64"}, {"linux", "arm64"}, {"unknown", "arm64"}} {
		if platformError(pair[0], pair[1]) == nil {
			t.Fatalf("unexpected native support %v", pair)
		}
	}
}
