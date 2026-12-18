//go:build !anb_v3_test

package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/kaka-milan-22/AnB/v5/internal/keyname"
	"github.com/kaka-milan-22/AnB/v5/internal/signeripc"
	"github.com/kaka-milan-22/AnB/v5/internal/term"
)

const keyHelp = `  Key format: KEY or NAMESPACE.KEY
  Allowed characters: A-Z, a-z, 0-9, underscore and internal hyphen.
  Key and namespace names are case-sensitive.
  Original spelling is preserved.
  Maximum length: 128 bytes including the namespace and separator.`

// The parser and both help screens use the same option names and aliases.
var listFlags = [...]struct{ long, short, value, description string }{
	{"--namespace", "-ns", "NAME", "Filter keys by namespace."},
	{"--all", "-a", "", "List keys across all namespaces."},
	{"--json", "", "", "Output structured JSON."},
	{"--help", "-h", "", "Show this help and exit."},
}

var listUsage = func() string {
	var b strings.Builder
	b.WriteString(`  list [--namespace NAME | -ns NAME | --all | -a] [--json]
      With no namespace options, list only keys in the default namespace.`)
	for _, f := range listFlags {
		label := f.long
		if f.short != "" {
			label += ", " + f.short
		}
		if f.value != "" {
			label += " " + f.value
		}
		fmt.Fprintf(&b, "\n      %-24s%s", label, f.description)
	}
	return b.String()
}()

var listHelp = `alice [--profile NAME] list

` + listUsage + `

alice list is equivalent to alice list --namespace default (unqualified keys).
Text shows short keys for one namespace and full keys with --all.
Matching is exact and case-sensitive.
--namespace and --all are mutually exclusive. Place --json before or after either.
JSON keeps full names and the existing schema. An empty result exits successfully.

` + keyHelp + `

Examples:
  alice list
  alice list --json
  alice list -a
  alice list --all
  alice list -ns dev
  alice list --namespace dev
  alice list --namespace default
  alice list --namespace dev --json
  alice list -a --json
  alice list --json -ns Dev_Team`

type listOptions struct {
	namespace       string
	all, json, help bool
}

func parseListOptions(args []string) (listOptions, error) {
	var opts listOptions
	for len(args) > 0 {
		arg := args[0]
		args = args[1:]
		flag, value, inline := strings.Cut(arg, "=")
		var name string
		for _, f := range listFlags {
			if flag == f.long || (f.short != "" && flag == f.short) {
				name = f.long
				if inline && f.value == "" {
					return opts, fmt.Errorf("list: %s does not accept a value", flag)
				}
				break
			}
		}
		switch name {
		case "--namespace":
			if opts.namespace != "" {
				return opts, errors.New("list: specify --namespace or -ns only once")
			}
			if !inline {
				if len(args) == 0 || strings.HasPrefix(args[0], "-") {
					return opts, errors.New("list: --namespace or -ns requires NAME")
				}
				value, args = args[0], args[1:]
			}
			// A qualified key must also have room for a dot and a key byte.
			if len(value) > 126 || !keyname.ValidNamespace(value) {
				return opts, errors.New("list: invalid namespace (expected 1-126 ASCII letters, digits, underscores or internal hyphens)")
			}
			opts.namespace = value
		case "--all":
			if opts.all {
				return opts, errors.New("list: specify --all or -a only once")
			}
			opts.all = true
		case "--json":
			if opts.json {
				return opts, errors.New("list: specify --json only once")
			}
			opts.json = true
		case "--help":
			opts.help = true
		default:
			if strings.HasPrefix(flag, "-") {
				return opts, fmt.Errorf("list: unknown option %q (see alice list --help)", flag)
			}
			return opts, errors.New("list: unexpected argument (use --namespace NAME or -ns NAME)")
		}
	}
	if opts.all && opts.namespace != "" {
		return opts, errors.New("list: --all (-a) and --namespace (-ns) are mutually exclusive")
	}
	return opts, nil
}

func (o listOptions) print(out *os.File, result *signeripc.Result) error {
	if result == nil {
		return signeripc.Invalid
	}
	if o.json && o.all {
		return printJSON(out, result)
	}
	if !o.all && o.namespace == "" {
		o.namespace = keyname.Default
	}
	// Preserve the original result and its metadata for structured output.
	filtered := *result
	filtered.Entries = nil
	var lines strings.Builder
	for _, entry := range result.Entries {
		if !keyname.ValidStored(entry.Key) {
			return signeripc.Invalid
		}
		key := entry.Key
		if !o.all {
			ns, short := keyname.Split(key)
			if ns != o.namespace {
				continue
			}
			key = short
		}
		if o.json {
			filtered.Entries = append(filtered.Entries, entry)
		} else {
			lines.WriteString(key)
			lines.WriteByte('\n')
		}
	}
	if o.json {
		return printJSON(out, &filtered)
	}
	if lines.Len() == 0 && term.IsTTY(out) {
		lines.WriteString("No keys found.\n")
	}
	_, err := io.WriteString(out, lines.String())
	return err
}
