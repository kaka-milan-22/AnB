package keyname

import (
	"strings"
	"testing"
)

func TestStoredSpelling(t *testing.T) {
	for _, name := range []string{
		"OPENAI_API_KEY", "OPENAI-API-KEY", "openai_api_key", "dev.gh-token",
		"Dev_Team.Api-Key_2", "Default.Foo", "_", "_x_", "5", strings.Repeat("A", 128),
	} {
		if !ValidStored(name) || Canonical(name) != name {
			t.Errorf("rejected or changed %q", name)
		}
	}
	for _, name := range []string{
		"", ".foo", "foo.", "a..b", "a.b.c", "-foo", "foo-", "foo.-bar",
		"default.OPENAI_API_KEY", "A/B", "A B", "A\n", "Ａ", strings.Repeat("A", 129),
	} {
		if ValidStored(name) {
			t.Errorf("accepted %q", name)
		}
	}
	if Canonical("default.OpenAI_Key") != "OpenAI_Key" {
		t.Fatal("changed legacy lookup alias")
	}
}
