package main

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"time"

	"github.com/kaka-milan-22/AnB/v5/internal/server"
)

func logLevel(name string) (slog.Level, error) {
	switch name {
	case "debug":
		return slog.LevelDebug, nil
	case "info":
		return slog.LevelInfo, nil
	case "warn":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	}
	return 0, fmt.Errorf("invalid --log-level (expected debug, info, warn or error)")
}

// Only explicitly operational events may be filtered. New audit events
// remain visible by default even when the runtime threshold is error.
func eventLevel(kind string, kv []any) (slog.Level, bool) {
	switch kind {
	case "TCP_PROBE":
		return slog.LevelDebug, false
	case "SERVING", "SHUTDOWN", "HANDSHAKE_TOTALS":
		return slog.LevelInfo, false
	case "HANDSHAKE_FAIL":
		for i := 0; i+1 < len(kv); i += 2 {
			if kv[i] == "reason" && kv[i+1] == "missing_client_certificate" {
				return slog.LevelWarn, true
			}
		}
		return slog.LevelWarn, false
	case "AUTH_FAIL", "PANIC", "OUTCOME_UNKNOWN":
		return slog.LevelError, true
	case "DENY", "RATELIMIT", "DROP", "WARN_MEMORY_LOCK", "WARN_HARDEN":
		return slog.LevelWarn, true
	default:
		return slog.LevelInfo, true
	}
}

func newJSONEmitter(w io.Writer, min slog.Level) server.Emitter {
	var mu sync.Mutex
	return func(kind string, kv ...any) {
		level, security := eventLevel(kind, kv)
		if !security && level < min {
			return
		}
		payload := make(map[string]any, 3+len(kv)/2)
		for i := 0; i+1 < len(kv); i += 2 {
			if k, ok := kv[i].(string); ok {
				payload[k] = kv[i+1]
			}
		}
		ts := time.Now().UTC().Format(time.RFC3339Nano)
		payload["ts"] = ts
		payload["kind"] = kind
		payload["level"] = map[slog.Level]string{slog.LevelDebug: "debug", slog.LevelInfo: "info", slog.LevelWarn: "warn", slog.LevelError: "error"}[level]
		b, err := json.Marshal(payload)
		if err != nil {
			b = []byte(fmt.Sprintf(`{"ts":%q,"level":"error","kind":"AUDIT_ENCODE_FAIL"}`, ts))
		}
		mu.Lock()
		defer mu.Unlock()
		_, _ = w.Write(append(b, '\n'))
	}
}
