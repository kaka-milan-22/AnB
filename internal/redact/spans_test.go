package redact

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestRedactMixedSpans(t *testing.T) {
	const known = "fixture-value"
	const token = "sk-abcdefghijklmnopqrstuvwxyz0123456789"
	const random = "bV72JVc59yWAZpL9"
	const pem = "-----BEGIN OPENSSH PRIVATE KEY-----\r\nshort-body\r\n-----END OPENSSH PRIVATE KEY-----"
	vals := map[string]string{known: "db-pass"}
	for _, tc := range []struct {
		input    string
		suspects int
	}{
		{`{"name":"ordinary","one":"` + token + `","two":"` + random + `"}`, 2},
		{`{"one":"` + known + `","two":"` + token + `","three":"` + random + `"}`, 2},
		{`{"escaped":"a\"b","token":"` + token + `","nested":{"password":"` + random + `"}}`, 2},
		{`{"existing":"<agent-vault:db-pass>","token":"` + token + `"}`, 1},
		{`TOKEN="<agent-vault:db-pass>" OTHER=` + random, 1},
		{"A=" + known + " B=" + token, 1},
		{`{"mixed":"` + known + ` and ` + token + `"}`, 1},
		{`{"mixed":"` + known + ` and ` + random + `"}`, 1},
		{"PASSWORD=" + random[:8] + ";?" + random[8:], 1},
		{"TOKEN=<agent-vault:db-pass>" + random, 1},
		{"TOKEN=" + random + "<agent-vault:db-pass>", 1},
		{"A=" + known + ";B=" + random, 1},
		{`DATA={"token":"` + token + `","other":"` + random + `"}`, 2},
		{"<agent-vault:incomplete " + token + " trailing", 1},
		{"<agent-vault:db-pass> " + token + " " + token, 2},
		{"# " + token, 1},
		{"TOKEN='" + token + "'\r\n", 1},
		{"key: |\r\n  " + pem + "\r\nNEXT=" + token, 2},
		{pem + "\n" + pem, 2},
		{"-----BEGIN RSA PRIVATE KEY-----\nshort-body", 1},
	} {
		out := Redact(tc.input, vals)
		if strings.Count(out, "<agent-vault:UNVAULTED:") != tc.suspects {
			t.Errorf("wrong suspect count in %q", out)
		}
		for _, raw := range []string{known, token, random, "short-body", "-----BEGIN"} {
			if strings.Contains(out, raw) {
				t.Error("plaintext in redacted output")
			}
		}
		if json.Valid([]byte(tc.input)) && !json.Valid([]byte(out)) {
			t.Error("invalid JSON output")
		}
		if Redact(out, vals) != out {
			t.Errorf("not idempotent: %q", out)
		}
		original, n, missing := RestoreUnvaulted(out, tc.input)
		if n != tc.suspects || len(missing) != 0 || original != strings.ReplaceAll(tc.input, known, "<agent-vault:db-pass>") {
			t.Errorf("failed to round-trip %q", out)
		}
	}
}

func TestScanOriginalLines(t *testing.T) {
	const pem = "-----BEGIN PRIVATE KEY-----\nbody\n-----END PRIVATE KEY-----"
	const token = "sk-abcdefghijklmnopqrstuvwxyz0123456789"
	content := pem + "\nknown\nmultiline\n" + token + " " + token + "\n<agent-vault:UNVAULTED:sha256:abcdef123456>\n"
	v, s := Scan(content, map[string]string{"known\nmultiline": "multi"})
	if len(v) != 1 || v[0].Line != 4 || v[0].Key != "multi" || len(s) != 3 || s[0].Line != 1 || s[1].Line != 6 || s[2].Line != 6 {
		t.Fatalf("scan returned %v %v", v, s)
	}
}

func TestRedactNoRecursiveReplacement(t *testing.T) {
	got := Redact("long secret and vault", map[string]string{"long secret": "my-key", "vault": "secondary", "secret": "short"})
	if got != "<agent-vault:my-key> and <agent-vault:secondary>" {
		t.Fatal(got)
	}
}

func TestBearerPreservesVaultReference(t *testing.T) {
	const value = "sk-abcdefghijklmnopqrstuvwxyz0123456789"
	got := Redact("Authorization: Bearer "+value, map[string]string{value: "auth"})
	if got != "Authorization: Bearer <agent-vault:auth>" {
		t.Fatal("known token lost its vault reference")
	}
}

func TestEntropyBesideKnownValue(t *testing.T) {
	const known = "fixture-value"
	const secret = "bV72JVc59yWAZpL9"
	values := map[string]string{known: "db-pass"}
	for _, field := range []string{known + "@" + secret, secret + "@" + known, known + secret, secret + known, known + secret + known} {
		input := `{"mixed":"` + field + `"}`
		out := Redact(input, values)
		if strings.Contains(out, secret) || !strings.Contains(out, "<agent-vault:db-pass>") || !json.Valid([]byte(out)) {
			t.Fatal("mixed field leaked a value or lost the reference")
		}
		v, u := Scan(input, values)
		if len(v) != strings.Count(field, known) || len(u) != 1 || u[0].Line != 1 {
			t.Fatal("incomplete scan of mixed field")
		}
		if Redact(out, values) != out {
			t.Fatal("second pass changed masked field")
		}
		resolved := Restore(out, func(k string) (string, bool) { return known, k == "db-pass" })
		got, n, missing := RestoreUnvaulted(resolved.Content, input)
		if got != input || n != 1 || len(missing) != 0 {
			t.Fatal("cannot restore adjacent credentials")
		}
	}
}

func TestPreserveExistingPlaceholders(t *testing.T) {
	const original = "<agent-vault:db-pass> <agent-vault:UNVAULTED:sha256:abcd1234abcd> <agent-vault:HISTORY:Team_1.API_KEY:2>"
	values := map[string]string{"vault": "secondary", "db-pass": "alias", "abcd1234": "short"}
	input := original + " vault"
	out := Redact(input, values)
	if out != original+" <agent-vault:secondary>" || Redact(out, values) != out {
		t.Fatal("a known value corrupted an existing placeholder")
	}
	v, u := Scan(input, values)
	if len(v) != 1 || v[0].Key != "secondary" || len(u) != 0 {
		t.Fatal("placeholder contents counted as credentials")
	}
}

func TestCrossingVaultSpans(t *testing.T) {
	const input = "abcdefghi"
	values := map[string]string{"abcdef": "first", "defghi": "second"}
	out := Redact(input, values)
	v, u := Scan(input, values)
	if len(v) != 0 || len(u) != 1 || u[0].Line != 1 || out != "<agent-vault:"+u[0].Key+">" || !unvaultedRE.MatchString(out) {
		t.Fatal("crossing values should form a single masked region")
	}
	got, n, missing := RestoreUnvaulted(out, input)
	if got != input || n != 1 || len(missing) != 0 {
		t.Fatal("cannot restore overlapping vault values")
	}
	if got, n, missing := RestoreUnvaulted(out, "changed"); got != out || n != 0 || len(missing) != 1 {
		t.Fatal("unexpected restoration after on-disk change")
	}
	const mixed = "-----BEGIN PRIVATE KEY-----\nbody\n-----END PRIVATE KEY-----\n" + input + "\n" + input
	if got, n, missing := RestoreUnvaulted(Redact(mixed, values), mixed); got != mixed || n != 3 || len(missing) != 0 {
		t.Fatal("overlapping values after a multiline match did not round-trip")
	}
	const adjacent = input + input
	if got, _, missing := RestoreUnvaulted(Redact(adjacent, values), adjacent); got != adjacent || len(missing) != 0 {
		t.Fatal("adjacent overlapping values did not round-trip")
	}
}
