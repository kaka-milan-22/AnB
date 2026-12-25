package keyname

import "testing"

func TestKeySpelling(t *testing.T) {
	for _, name := range []string{"A", "9", "api-key", "api_key", "API_KEY", "apiKey", "v2__API-3"} {
		if !ValidNamespace(name) || !Valid(name) || !Valid("Team_1."+name) {
			t.Errorf("rejected valid component %q", name)
		}
		if Canonical("default."+name) != name || Canonical("Default."+name) != "Default."+name {
			t.Errorf("changed case or namespace for %q", name)
		}
	}
	for _, name := range []string{"", "-", "_", "-a", "A-", "_A", "A_", "a b", "a/b", "á", "A:B", "A\n"} {
		if ValidNamespace(name) || Valid(name) || Valid("Team_1."+name) || Valid(name+".API_KEY") {
			t.Errorf("accepted invalid component %q", name)
		}
	}
	if ValidNamespace("Team_1.API_KEY") || Valid("a.b.c") || Valid("a..b") {
		t.Error("accepted an extra namespace separator")
	}
}
