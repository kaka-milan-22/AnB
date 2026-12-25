package authz

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPolicyLoadFailsClosed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "authz.json")
	for _, body := range []string{
		`{"rules":{"ci":[],"ci":["*"]}}`, `{"rules":{},"group":{}}`,
		`null`, `{}`, `{"rules":null}`, `{"rules":{"ci":null}}`,
		`{"rules":{"ci":[""]}}`, `{"rules":{"ci":["ci-",null]}}`,
		`{"rules":{"":["*"]}}`, `{"rules":{"  ":["*"]}}`, `{"rules":{"a\nb":["*"]}}`,
		`{"rules":{"ci":["."]}}`, `{"rules":{"ci":[".token"]}}`, `{"rules":{"ci":[" x"]}}`,
		`{"rules":{"ci":["stage.*"]}}`, `{"rules":{"ci":["a.b.c"]}}`,
		`{"rules":{"ci":["Team_."]}}`, `{"rules":{"ci":["Team._"]}}`, `{"rules":{"ci":["_api"]}}`,
		`{"rules":{"ci":["-"]}}`, `{"rules":{},"rate_limits":{" ":1}}`,
		`{"rules":{},"rate_limits":{"ci":0}}`,
	} {
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		if p, err := OpenOrDefault(path); err == nil || p != nil {
			t.Errorf("accepted %s", body)
		}
	}
	if (&Policy{Rules: map[string][]string{"ci": {""}}}).Allowed("ci", "token") {
		t.Fatal("empty prefix granted access")
	}
}

func TestCaseSensitivePrefixes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "authz.json")
	const body = `{"rules":{"ci":["API_", "Team_1.apiK", "Ops_US."]}}`
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	p, err := OpenOrDefault(path)
	if err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]bool{
		"API_KEY": true, "api_key": false, "API-KEY": false, "prod.API_KEY": false,
		"Team_1.apiKey": true, "Team_1.apikey": false, "team_1.apiKey": false,
		"Ops_US.token": true, "ops_us.token": false,
	} {
		if got := p.Allowed("ci", key); got != want {
			t.Errorf("Allowed(%q) = %v, want %v", key, got, want)
		}
	}
}

func TestExplicitPermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "authz.json")
	if p, err := OpenOrDefault(path); err != nil || !p.DefaultAllow {
		t.Fatal("missing policy no longer signals unconfigured")
	}
	const body = `{"rules":{"none":[],"ci":["ci-","stage.","prod.api-"],"all":["*"],"local":["default."]}}`
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	p, err := OpenOrDefault(path)
	if err != nil {
		t.Fatal(err)
	}
	if p.DefaultAllow || p.Allowed("none", "token") || p.Allowed("ci", "token") || !p.Allowed("ci", "ci-token") ||
		!p.Allowed("ci", "stage.token") || !p.Allowed("ci", "prod.api-key") || !p.Allowed("all", "prod.key") ||
		!p.Allowed("local", "key") || p.Allowed("local", "stage.key") {
		t.Fatal("unexpected permissions")
	}
}
