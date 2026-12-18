//go:build !anb_v3_test

package main

import (
	"encoding/json/v2"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/kaka-milan-22/AnB/v5/internal/access"
	"github.com/kaka-milan-22/AnB/v5/internal/signeripc"
)

// Exercise the actual dispatcher with synthetic metadata. Never launch a signer.
func listCLI(t *testing.T, args []string, result *signeripc.Result, wantCalls int) (string, error) {
	t.Helper()
	out, err := os.CreateTemp(t.TempDir(), "output")
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	err = runAlice(out, args, func(q signeripc.Request) (signeripc.Response, error) {
		calls++
		profile := "prod"
		if len(args) > 1 && args[0] == "--profile" {
			profile = args[1]
		}
		want := signeripc.Request{Version: signeripc.Version, Profile: profile, Operation: "list"}
		if !reflect.DeepEqual(q, want) {
			t.Fatalf("unexpected IPC request for %q", args)
		}
		if _, err := q.Business(); err != nil {
			t.Fatal(err)
		}
		if result == nil {
			return signeripc.Response{}, signeripc.Lost
		}
		return signeripc.Response{Result: result}, nil
	})
	if closeErr := out.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	if calls != wantCalls {
		t.Fatalf("%q made %d calls, want %d", args, calls, wantCalls)
	}
	b, readErr := os.ReadFile(out.Name())
	if readErr != nil {
		t.Fatal(readErr)
	}
	return string(b), err
}

func TestListNamespaces(t *testing.T) {
	result := &signeripc.Result{
		Version: access.Version, Status: "ok", Role: "operator", Identity: "fixture", Revision: 7,
		Entries: []access.Metadata{
			{Key: "Default.Mixed"}, {Key: "Dev.Alpha"}, {Key: "Dev_Team-2.API_Key"},
			{Key: "OPENAI_API_KEY"}, {Key: "dev.API_Key", Epoch: 2, Findings: []string{"fixture"}},
			{Key: "dev.api_key"}, {Key: "development.Alpha"}, {Key: "devops.Alpha"}, {Key: "openai_api_key"},
		},
	}
	const all = "Default.Mixed\nDev.Alpha\nDev_Team-2.API_Key\nOPENAI_API_KEY\ndev.API_Key\ndev.api_key\ndevelopment.Alpha\ndevops.Alpha\nopenai_api_key\n"
	const unqualified = "OPENAI_API_KEY\nopenai_api_key\n"
	const dev = "API_Key\napi_key\n"
	asJSON := func(entries []access.Metadata) string {
		want := *result
		want.Entries = entries
		b, err := json.Marshal(want)
		if err != nil {
			t.Fatal(err)
		}
		return string(b) + "\n"
	}
	allJSON := asJSON(result.Entries)
	defaultJSON := asJSON([]access.Metadata{result.Entries[3], result.Entries[8]})
	devJSON := asJSON(result.Entries[4:6])
	for _, tc := range []struct{ args, want string }{
		{"list", unqualified}, {"list -a", all}, {"list --all", all},
		{"list -ns dev", dev}, {"list --namespace dev", dev},
		{"list --namespace Dev", "Alpha\n"}, {"list -ns DEV", ""},
		{"list --namespace default", unqualified}, {"list -ns default", unqualified},
		{"list --namespace Default", "Mixed\n"},
		{"list -ns Dev_Team-2", "API_Key\n"}, {"list --namespace missing", ""},
		{"list --json", defaultJSON}, {"list --json --namespace default", defaultJSON},
		{"--profile test list --json", defaultJSON},
		{"list -a --json", allJSON}, {"list --json --all", allJSON},
		{"list --json -a", allJSON}, {"list --all --json", allJSON},
		{"list --namespace dev --json", devJSON}, {"list --json -ns dev", devJSON},
		{"--profile test list --json --namespace=dev", devJSON},
		{"list -ns=dev --json", devJSON}, {"list --namespace DEV --json", asJSON(nil)},
	} {
		t.Run(tc.args, func(t *testing.T) {
			got, err := listCLI(t, strings.Fields(tc.args), result, 1)
			if err != nil || got != tc.want {
				t.Fatalf("got %q, %v; want %q", got, err, tc.want)
			}
			if asJSON(result.Entries) != allJSON {
				t.Fatal("filter changed the original signer result")
			}
		})
	}
	onlyDev := *result
	onlyDev.Entries = result.Entries[4:6]
	for args, want := range map[string]string{"list": "", "list --json": asJSON(nil), "list -a --json": devJSON} {
		got, err := listCLI(t, strings.Fields(args), &onlyDev, 1)
		if err != nil || got != want {
			t.Fatalf("empty default namespace, %q: got %q, %v; want %q", args, got, err, want)
		}
	}
	got, err := listCLI(t, []string{"list", "-ns", "dev"}, nil, 1)
	if got != "" || !errors.Is(err, signeripc.Lost) {
		t.Fatal("signer failure treated as an empty result")
	}
}

func TestListInvalidOptionsStayLocal(t *testing.T) {
	for _, tc := range []struct{ args, message string }{
		{"-a --namespace dev", "mutually exclusive"},
		{"-ns default --json --all", "mutually exclusive"},
		{"--all -ns Dev", "mutually exclusive"},
		{"--namespace dev -a", "mutually exclusive"},
		{"--namespace", "requires NAME"}, {"-ns --json", "requires NAME"},
		{"--namespace=", "invalid namespace"}, {"-ns dev.api", "invalid namespace"},
		{"-ns dev/", "invalid namespace"}, {"--namespace=dev-", "invalid namespace"},
		{"-ns 数据", "invalid namespace"}, {"-ns " + strings.Repeat("X", 127), "invalid namespace"},
		{"--namespace dev -ns Dev", "only once"}, {"-a --all", "only once"},
		{"--json --json", "only once"}, {"--json=false", "does not accept a value"},
		{"--unknown", "unknown option"}, {"dev", "unexpected argument"},
		{"--namespace dev extra", "unexpected argument"},
	} {
		t.Run(tc.args, func(t *testing.T) {
			got, err := listCLI(t, strings.Fields("list "+tc.args), nil, 0)
			if got != "" || err == nil || !strings.Contains(err.Error(), tc.message) {
				t.Fatalf("got %q, %v; want error containing %q", got, err, tc.message)
			}
		})
	}
}

func TestListHelpContract(t *testing.T) {
	const usage = `  list [--namespace NAME | -ns NAME | --all | -a] [--json]
      With no namespace options, list only keys in the default namespace.
      --namespace, -ns NAME   Filter keys by namespace.
      --all, -a               List keys across all namespaces.
      --json                  Output structured JSON.`
	const keys = `  Key format: KEY or NAMESPACE.KEY
  Allowed characters: A-Z, a-z, 0-9, underscore and internal hyphen.
  Key and namespace names are case-sensitive.
  Original spelling is preserved.`
	for _, args := range []string{"", "--help", "list --help", "list -h", "--profile test list --help"} {
		got, err := listCLI(t, strings.Fields(args), nil, 0)
		if err != nil || !strings.Contains(got, usage) || !strings.Contains(got, keys) {
			t.Fatalf("%q missing list options or key rules: %v\n%s", args, err, got)
		}
		if strings.Contains(args, "list") {
			for _, example := range []string{"alice list", "alice list -a", "alice list --all", "alice list --json", "alice list -ns dev", "alice list --namespace default", "alice list --namespace dev --json", "alice list -a --json"} {
				if !strings.Contains(got, example+"\n") {
					t.Fatalf("missing help example %q", example)
				}
			}
			for _, line := range strings.Split(got, "\n") {
				if example, ok := strings.CutPrefix(line, "  alice list"); ok {
					if _, err := listCLI(t, strings.Fields("list"+example), &signeripc.Result{}, 1); err != nil {
						t.Fatalf("invalid help example %q: %v", line, err)
					}
				}
			}
		}
	}
}
