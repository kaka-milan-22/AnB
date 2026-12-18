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

const enrollmentUsage = `identity enroll [--name NAME] --bob HOST:PORT --ca FILE [--label LABEL]
      [--server-name NAME] [--approval-mode touch-id|device-password]
      Default: touch-id. Use device-password on an Apple Silicon Mac without Touch ID.`

const enrollmentHelp = `alice [--profile NAME] ` + enrollmentUsage + `
  --name          Operator identity (default operator)
  --label         New hardware key label (default identity)
  --bob           Bob address with port
  --server-name   Bob certificate name (default localhost)
  --ca            Trusted CA certificate
  --approval-mode Choose Touch ID or Device Password for this enrollment only.
                  Enter the Mac login password only in the macOS system prompt.
                  No automatic fallback. Changing modes requires new keys and registration.

Example for a Mac mini without Touch ID:
  alice --profile mini identity enroll --bob localhost:8443 --ca ca.crt --approval-mode device-password`

var help4 = `alice [--profile NAME] COMMAND       AnB v5 (wire 401)
Select an environment with --profile (default prod).

` + keyHelp + `

  ` + enrollmentUsage + `
      See alice identity enroll --help for enrollment and registration.
  identity current | identity inspect | approval status | doctor [--installation]
      doctor checks the enrolled approval mode and local availability.
  status [--json] | has KEY | get KEY [--json] | audit [--json] | policy check | gen
` + listUsage + `
      See alice list --help for examples.
  set [--stdin | --from-env NAME | --generate] KEY     create only
  exec --operation ID                                 fixed Bob capability
Native confirmation and the enrolled Touch ID or Device Password required:
  set --force KEY (replace only) | rm KEY | import JSON_FILE (insert only)
  get --reveal KEY | get KEY --reveal (interactive terminal)
  template SRC DST | write DST [--content TEXT] | read FILE | redact | scan FILE
  shell ENV KEY /absolute/path [args...] | run ENV KEY /absolute/path [args...]
File and process exports require an isolated operator console.
Registration and revocation are protected Bob administrator operations.
No local allowlist, v3 fallback or caller-supplied ciphertext.`

func main() {
	if e := v4(os.Args[1:]); e != nil {
		fmt.Fprintln(os.Stderr, "alice:", e)
		os.Exit(1)
	}
}

func printVersion(out io.Writer) {
	// Untagged worktrees still identify the CLI generation without claiming a release.
	fmt.Fprintln(out, strings.Replace(version.Format("alice"), "alice (devel)", "alice v5.dev", 1))
}

func v4(args []string) error {
	return runAlice(os.Stdout, args, signeripc.Call)
}

func runAlice(out *os.File, args []string, call func(signeripc.Request) (signeripc.Response, error)) error {
	name := "prod"
	if len(args) >= 2 && args[0] == "--profile" {
		name = args[1]
		args = args[2:]
	}
	if !access.Name(name) {
		return errors.New("invalid profile")
	}
	if len(args) == 0 {
		fmt.Fprintln(out, help4)
		return nil
	}
	cmd, a := args[0], args[1:]
	doctor := false
	var list listOptions
	switch cmd {
	case "--help", "-h", "help":
		fmt.Fprintln(out, help4)
		return nil
	case "version", "-V", "--version":
		printVersion(out)
		return nil
	case "list":
		var err error
		list, err = parseListOptions(a)
		if err != nil {
			return err
		}
		if list.help {
			_, err = fmt.Fprintln(out, listHelp)
			return err
		}
		// All list flags are local. Send the same unfiltered request once.
		a = nil
	case "gen":
		return cmdGen(a)
	case "identity":
		if len(a) == 0 {
			return signeripc.Invalid
		}
		switch a[0] {
		case "enroll":
			if len(a) == 2 && (a[1] == "--help" || a[1] == "-h") {
				_, err := fmt.Fprintln(out, enrollmentHelp)
				return err
			}
			return signeripc.Enroll(name, a[1:])
		case "inspect", "current":
			if len(a) != 1 {
				return signeripc.Invalid
			}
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
			fmt.Fprintf(out, "IPC %d OK\n", signeripc.Version)
			return nil
		}
		if cmd == "approval" && (len(a) != 1 || a[0] != "status") {
			return signeripc.Invalid
		}
		if cmd == "doctor" && len(a) != 0 {
			return signeripc.Invalid
		}
		doctor = true
		printVersion(out)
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
	response, e := call(q)
	if doctor && response.Signer != "" {
		fmt.Fprintf(out, "alice-signer %s; installation, signature, Hardened Runtime and IPC %d OK\nSecure Enclave: %t; Keychain and profile loaded: %t; Bob registration and connectivity: %t\n", response.Signer, response.Version, response.Enclave, response.Keychain, e == nil)
		if response.Mode.Valid() {
			fmt.Fprintf(out, "Approval mode: %s (%s), available: %t\n", response.Mode.Label(), response.Mode, response.ApprovalAvailable)
			if !response.ApprovalAvailable && e == nil {
				if !response.Enclave {
					return errors.New("Secure Enclave unavailable")
				}
				return fmt.Errorf("%s unavailable for this profile", response.Mode.Label())
			}
		} else if response.Keychain && strings.HasPrefix(response.Signer, "1.0.") {
			fmt.Fprintln(out, "Approval mode: Touch ID (legacy signer, availability unknown)")
		}
	}
	if e != nil {
		return e
	}
	if rule, _ := access.Classify(r.Op); rule.ExposesPlaintext {
		return nil
	}
	if r.Op == "list" {
		return list.print(out, response.Result)
	}
	return printJSON(out, response.Result)
}

func printJSON(out io.Writer, result *signeripc.Result) error {
	if result == nil {
		return signeripc.Invalid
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
