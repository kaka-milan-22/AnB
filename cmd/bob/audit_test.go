package main

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"testing"
)

func TestLogLevelsAndSecurityAudit(t *testing.T) {
	for _, name := range []string{"debug", "info", "warn", "error"} {
		min, e := logLevel(name)
		if e != nil {
			t.Fatal(e)
		}
		var b bytes.Buffer
		emit := newJSONEmitter(&b, min)
		for _, tc := range []struct {
			kind, reason, level string
			visible             bool
		}{
			{"TCP_PROBE", "no_data", "debug", min == slog.LevelDebug},
			{"SERVING", "", "info", min <= slog.LevelInfo},
			{"HANDSHAKE_FAIL", "invalid_tls", "warn", min <= slog.LevelWarn},
			{"HANDSHAKE_FAIL", "missing_client_certificate", "warn", true},
			{"AUTH_FAIL", "certificate_revoked", "error", true},
			{"ALLOW", "", "info", true}, {"DENY", "", "warn", true}, {"POLICY_CHANGE", "", "info", true},
			{"OUTCOME_UNKNOWN", "", "error", true}, {"NEW_AUDIT", "", "info", true},
		} {
			b.Reset()
			emit(tc.kind, "reason", tc.reason, "remote", "fixture")
			if !tc.visible {
				if b.Len() != 0 {
					t.Error(name, tc.kind)
				}
				continue
			}
			var line map[string]string
			if json.Unmarshal(b.Bytes(), &line) != nil || line["level"] != tc.level || line["ts"] == "" || line["remote"] != "fixture" || line["kind"] != tc.kind {
				t.Error(name, tc.kind, b.String())
			}
		}
	}
	if _, e := logLevel("silent"); e == nil {
		t.Fatal("bad level")
	}
}
