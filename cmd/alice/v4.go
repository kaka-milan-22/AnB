//go:build !anb_v3_test

package main

import (
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/kaka-milan-22/AnB/v5/internal/access"
	"github.com/kaka-milan-22/AnB/v5/internal/keyname"
	"github.com/kaka-milan-22/AnB/v5/internal/pwgen"
	"github.com/kaka-milan-22/AnB/v5/internal/signeripc"
	"github.com/kaka-milan-22/AnB/v5/internal/term"
	"github.com/kaka-milan-22/AnB/v5/internal/version"
)

const help4 = `alice [--profile NAME] COMMAND       AnB v5 (wire 401)
Select an environment with --profile (default prod).
Keys are case-sensitive: KEY or NAMESPACE.KEY (e.g. OPENAI_API_KEY, dev.Api-Key).
Use ASCII letters, digits, underscores and internal hyphens. Maximum 128 bytes.
  identity enroll --name NAME --bob HOST:PORT --ca FILE [--label LABEL]
  identity current | identity inspect | approval status | doctor [--installation]
  doctor | status | list [--json] | has KEY | get KEY | audit | policy check | gen
  set [--stdin | --from-env NAME | --generate] KEY     create only
  exec --operation ID                                 fixed Bob capability
Native confirmation and Touch ID required:
  set --force KEY (replace only) | rm KEY | import JSON_FILE (insert only)
  get --reveal KEY | get KEY --reveal (interactive terminal)
  template SRC DST | write DST [--content TEXT] | read FILE | redact | scan FILE
  shell ENV KEY /absolute/path [args...] | run ENV KEY /absolute/path [args...]
File and process exports require an isolated operator console.
Registration and revocation are protected Bob administrator operations.
List prints one key per line. Use list --json for structured output.
No local allowlist, v3 fallback or caller-supplied ciphertext.`

func main() {
	if e := v4(os.Args[1:]); e != nil {
		fmt.Fprintln(os.Stderr, "alice:", e)
		os.Exit(1)
	}
}

func printVersion() {
	// Untagged worktrees still identify the CLI generation without claiming a release.
	fmt.Fprintln(os.Stdout, strings.Replace(version.Format("alice"), "alice (devel)", "alice v5.dev", 1))
}

func v4(args []string) error {
	name := "prod"
	if len(args) >= 2 && args[0] == "--profile" {
		name = args[1]
		args = args[2:]
	}
	if !access.Name(name) {
		return errors.New("invalid profile")
	}
	if len(args) == 0 {
		fmt.Println(help4)
		return nil
	}
	cmd, a := args[0], args[1:]
	doctor := false
	switch cmd {
	case "--help", "-h", "help":
		fmt.Println(help4)
		return nil
	case "version", "-V", "--version":
		printVersion()
		return nil
	case "gen":
		return cmdGen(a)
	case "identity":
		if len(a) == 0 {
			return signeripc.Invalid
		}
		switch a[0] {
		case "enroll":
			return signeripc.Enroll(name, a[1:])
		case "inspect", "current":
			cmd = "status"
			a = nil
		case "revoke":
			return errors.New("use bob revoke ID at the protected administrator console")
		default:
			return signeripc.Invalid
		}
	case "doctor", "approval":
		if cmd == "doctor" && len(a) == 1 && a[0] == "--installation" {
			if e := signeripc.CheckCompatibility(); e != nil {
				return e
			}
			fmt.Printf("IPC %d OK\n", signeripc.Version)
			return nil
		}
		if cmd == "approval" && (len(a) != 1 || a[0] != "status") {
			return signeripc.Invalid
		}
		if cmd == "doctor" && len(a) != 0 {
			return signeripc.Invalid
		}
		doctor = true
		printVersion()
		cmd = "status"
		a = nil
	case "policy":
		if len(a) != 1 || a[0] != "check" {
			return signeripc.Invalid
		}
		cmd = "status"
		a = nil
	}
	r, e := operation(cmd, a)
	if e != nil {
		return e
	}
	q := signeripc.New(name, r)
	if doctor {
		q.Operation = "doctor"
	}
	if r.Op == "reveal" && !exportTTY() {
		return signeripc.Terminal
	}
	response, e := signeripc.Call(q)
	if doctor && response.Signer != "" {
		fmt.Printf("alice-signer %s; installation, signature, Hardened Runtime and IPC %d OK\nSecure Enclave: %t; Keychain and profile loaded: %t; Bob registration and connectivity: %t\n", response.Signer, response.Version, response.Enclave, response.Keychain, e == nil)
	}
	if e != nil {
		return e
	}
	if rule, _ := access.Classify(r.Op); rule.ExposesPlaintext {
		return nil
	}
	return printPublic(os.Stdout, response.Result, r.Op == "list" && len(a) == 0)
}

func printPublic(out *os.File, result *signeripc.Result, list bool) error {
	if result == nil {
		return signeripc.Invalid
	}
	if list {
		var lines strings.Builder
		for _, entry := range result.Entries {
			if access.CheckKey(entry.Key) != nil {
				return signeripc.Invalid
			}
			lines.WriteString(entry.Key)
			lines.WriteByte('\n')
		}
		if lines.Len() == 0 && term.IsTTY(out) {
			lines.WriteString("No keys found.\n")
		}
		_, err := io.WriteString(out, lines.String())
		return err
	}
	b, e := json.Marshal(result)
	if e != nil {
		return signeripc.Invalid
	}
	_, e = fmt.Fprintln(out, string(b))
	return e
}

func operation(cmd string, a []string) (access.Request, error) {
	r := access.Request{Version: access.Version, Op: cmd}
	bad := signeripc.Invalid
	switch cmd {
	case "list", "audit", "status":
		if len(a) > 1 || len(a) == 1 && a[0] != "--json" {
			return r, bad
		}
	case "get", "has", "rm":
		if len(a) < 1 || len(a) > 2 {
			return r, bad
		}
		if len(a) == 1 && strings.HasPrefix(a[0], "--") {
			return r, bad
		}
		if cmd == "get" && len(a) == 2 && a[0] == "--reveal" {
			a = []string{a[1], a[0]}
		}
		r.Key = keyname.Canonical(a[0])
		if err := access.CheckKey(r.Key); err != nil {
			return r, err
		}
		if cmd == "get" {
			r.Op = "metadata"
			if len(a) == 2 && a[1] == "--reveal" {
				r.Op = "reveal"
				r.Target = access.TerminalTarget
			} else if len(a) == 2 && a[1] != "--json" {
				return r, bad
			}
		} else if len(a) != 1 {
			return r, bad
		} else if cmd == "rm" {
			r.Op = "delete"
		}
	case "set":
		fs := newFS("set")
		stdin := fs.Bool("stdin", false, "read stdin")
		env := fs.String("from-env", "", "environment name")
		gen := fs.Bool("generate", false, "generate password")
		overwrite := fs.Bool("force", false, "approved replacement")
		keys := parse(fs, a)
		if len(keys) != 1 {
			return r, bad
		}
		r.Op = "create"
		if *overwrite {
			r.Op = "overwrite"
		}
		r.Key = keys[0]
		if err := access.CheckKey(r.Key); err != nil {
			return r, err
		}
		switch {
		case *stdin && !*gen && *env == "":
			b, e := io.ReadAll(io.LimitReader(os.Stdin, 65538))
			if e != nil {
				return r, e
			}
			r.Value = strings.TrimSuffix(string(b), "\n")
		case *gen && !*stdin && *env == "":
			v, e := pwgen.Generate(pwgen.Full, 32)
			if e != nil {
				return r, e
			}
			r.Value = v
		case *env != "" && !*stdin && !*gen:
			r.Value = os.Getenv(*env)
		case !*stdin && !*gen && *env == "" && term.StdinIsTTY():
			v, e := term.ReadNewPassword("New secret: ")
			if e != nil {
				return r, e
			}
			r.Value = v
		default:
			return r, bad
		}
	case "exec":
		if len(a) != 2 || a[0] != "--operation" {
			return r, bad
		}
		r.Executor = a[1]
	case "shell", "run":
		if !exportTTY() {
			return r, signeripc.Terminal
		}
		if len(a) < 3 {
			return r, bad
		}
		r.Key = keyname.Canonical(a[1])
		if err := access.CheckKey(r.Key); err != nil {
			return r, err
		}
		r.Args = append([]string{a[0]}, a[2:]...)
	case "write", "template":
		if !exportTTY() {
			return r, signeripc.Terminal
		}
		if len(a) == 0 {
			return r, bad
		}
		dst := a[0]
		switch {
		case cmd == "template" && len(a) == 2:
			b, e := os.ReadFile(a[0])
			if e != nil {
				return r, e
			}
			r.Value = string(b)
			dst = a[1]
		case cmd == "write" && len(a) == 1:
			b, e := io.ReadAll(io.LimitReader(os.Stdin, 1<<20))
			if e != nil {
				return r, e
			}
			r.Value = string(b)
		case cmd == "write" && len(a) == 3 && a[1] == "--content":
			r.Value = a[2]
		default:
			return r, bad
		}
		path, e := filepath.Abs(dst)
		if e != nil {
			return r, e
		}
		r.Target = path
	case "read", "scan", "import", "redact":
		var b []byte
		var e error
		if cmd == "redact" && len(a) == 0 {
			b, e = io.ReadAll(io.LimitReader(os.Stdin, 1<<20))
		} else if len(a) == 1 {
			b, e = os.ReadFile(a[0])
		} else {
			return r, bad
		}
		if e != nil {
			return r, e
		}
		if cmd == "import" {
			if access.Decode(b, &r.Values) != nil {
				return r, errors.New("expected key/value JSON")
			}
		} else {
			r.Value = string(b)
		}
	default:
		return r, bad
	}
	return r, nil
}
