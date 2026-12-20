package aclrules

import (
	"strings"
	"testing"
)

func TestBoundEnv(t *testing.T) {
	for _, bad := range []string{"A=", "A=*", "A=foo.", "A=a.b.c", "A=a,A=b", "A=a,A", "A,B=b", "A,A"} {
		if _, errs := Parse(strings.NewReader("/tool\t" + bad)); len(errs) == 0 {
			t.Errorf("accepted %q", bad)
		}
	}
	rules, errs := Parse(strings.NewReader("/tool\tA=default.api,B=prod.db\n/tool\tA\n/tool\t*\n"))
	if len(errs) != 0 || len(rules) != 3 {
		t.Fatal(errs)
	}
	for _, denied := range [][]string{nil, {"A=api"}, {"A=other", "B=prod.db"}, {"A=api", "B=db"}, {"A=api", "A=api"}, {"A", "B"}} {
		if rules[0].Matches("/tool", denied) {
			t.Errorf("granted %v", denied)
		}
	}
	if !rules[0].Matches("/tool", []string{"B=prod.db", "A=api"}) {
		t.Fatal("rejected canonical exact set")
	}
	if findID(Lint(rules[:1]), "literal-env") != nil || findID(Lint(rules[1:2]), "literal-env") == nil {
		t.Fatal("lint should flag bare env names for migration")
	}
	for _, r := range rules[1:] {
		if r.Matches("/tool", []string{"A=api"}) || !r.Matches("/tool", []string{"A"}) {
			t.Fatal("legacy rules should only allow literals")
		}
	}
}

func TestLegacyCannotGrantVaultOrMCPScope(t *testing.T) {
	for _, entry := range []legacyEntry{
		{Cmd: "/tool", Env: []string{"TOKEN=token"}},
		{Cmd: "/tool", Label: "label\tmcp"},
		{Cmd: "/tool", Label: "label\n/tool\tTOKEN=token"},
	} {
		dir := t.TempDir()
		writeLegacy(t, dir, entry)
		if MigrateLegacy(dir) == nil {
			t.Fatal("accepted policy syntax in legacy metadata")
		}
	}
}
