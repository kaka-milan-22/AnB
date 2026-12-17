// Command alice is AnB's client CLI — the agent-facing tool. It keeps only
// ciphertext locally, runs the redaction engine, and asks Bob (over mTLS) to
// encrypt/decrypt. Agent-safe operations include metadata, redaction,
// non-interactive set with a value source and allowlisted exec.
// Human-only exports: write, template, get --reveal, shell and mnemonic output.
//
//	setup:                    enroll  install-cert
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/kaka-milan-22/AnB/v5/internal/aclrules"
	"github.com/kaka-milan-22/AnB/v5/internal/client"
	"github.com/kaka-milan-22/AnB/v5/internal/crypto"
	"github.com/kaka-milan-22/AnB/v5/internal/localvault"
	"github.com/kaka-milan-22/AnB/v5/internal/term"
	"github.com/kaka-milan-22/AnB/v5/internal/version"
)

var envKeyRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

func legacyMain() {
	if len(os.Args) < 2 {
		usage()
	}
	switch os.Args[1] {
	case "version", "--version", "-V":
		version.Print(os.Stdout, "alice")
		return
	}

	// One-shot migration of v2.x JSON allowlist to v3.0 rules format.
	// Cheap (just a stat) when nothing to do; runs once per session.
	// NOTE: This runs against the default dir before --dir is parsed (which
	// happens inside each command function). Operators using a custom --dir
	// can run ANB_ALICE_DIR=<dir> alice status to migrate it.
	// Export commands must not touch files (even legacy rules) before
	// checking their terminals. Other invocations still migrate on startup.
	switch os.Args[1] {
	case "write", "template", "get", "shell", "eth":
	default:
		dir := os.Getenv("ANB_ALICE_DIR")
		if dir == "" {
			if home, herr := os.UserHomeDir(); herr == nil {
				dir = filepath.Join(home, ".anb", "alice")
			}
		}
		if dir != "" {
			_ = aclrules.MigrateLegacy(dir) // best-effort; errors logged inside
		}
	}

	cmds := map[string]func([]string) error{
		"read": cmdRead, "redact": cmdRedact, "write": cmdWrite, "has": cmdHas, "list": cmdList, "status": cmdStatus, "exec": cmdExec,
		"set": cmdSet, "get": cmdGet, "rm": cmdRm, "desc": cmdDesc, "import": cmdImport, "gen": cmdGen,
		"completion": cmdCompletion, "__complete-keys": cmdCompleteKeys,
		"init": cmdInit, "scan": cmdScan, "template": cmdTemplate, "shell": cmdShell,
		"rekey": cmdRekey, "rekey-status": cmdRekeyStatus,
		"backfill-meta": cmdBackfillMeta, "audit": cmdAudit,
		"enroll": cmdEnroll, "install-cert": cmdInstallCert,
		"allowlist-check": cmdAllowlistCheck,
		"eth":             cmdEth,
	}
	fn, ok := cmds[os.Args[1]]
	if !ok {
		if os.Args[1] == "-h" || os.Args[1] == "--help" || os.Args[1] == "help" {
			usage()
		}
		fmt.Fprintf(os.Stderr, "alice: unknown command %q\n", os.Args[1])
		usage()
	}
	if err := fn(os.Args[2:]); err != nil {
		// errExecDenied: caller (cmdExec TTY-confirm path) already
		// printed the deny output before reading the prompt. Exit
		// non-zero silently — no second print.
		// "✓ " prefix: intentional non-zero exit with a success-marker
		// (alice exec auto-append asks the operator to re-run). Print
		// without the ✗ wrapping but keep the non-zero exit so script
		// chains do not proceed as if the child ran.
		switch {
		case errors.Is(err, errExecDenied):
			// silent
		case strings.HasPrefix(err.Error(), "✓ "):
			fmt.Fprintln(os.Stderr, err.Error())
		default:
			fmt.Fprintf(os.Stderr, "✗ %v\n", err)
		}
		os.Exit(1)
	}
}

func usage() {
	const row = "  %-36s%s\n" // 2-space indent + aligned command column + description
	w := os.Stderr
	fmt.Fprint(w, "Usage: alice [options] <command>\n\n")
	fmt.Fprint(w, "Human-only exports require TTYs on stdin, stdout and stderr. PTYs can satisfy this check.\n")
	fmt.Fprint(w, "https://github.com/kaka-milan-22/AnB\n\n")

	fmt.Fprint(w, "Options:\n")
	fmt.Fprintf(w, row, "-h, --help", "display help for command")
	fmt.Fprintf(w, row, "-V, --version", "print version and exit")

	fmt.Fprint(w, "\nCommands:\n")
	fmt.Fprintf(w, row, "read <file>", "Read a file with secrets redacted (safe for agents)")
	fmt.Fprintf(w, row, "redact", "Redact stdin → stdout (replace secret values with placeholders; safe for agents)")
	fmt.Fprintf(w, row, "write [options] <file>", "Human-only: restore placeholders from --content or terminal input (Ctrl-D)")
	fmt.Fprintf(w, row, "has <keys...>", "Check if secrets exist in the vault (safe for agents)")
	fmt.Fprintf(w, row, "list [-ns NAME | -a] [-l] [--json] [glob]", "List secret key names; -l adds length/strength/master-key columns; glob filters (safe)")
	fmt.Fprintf(w, row, "status [--json]", "Show enrollment and Bob reachability/unlock state (safe for agents)")
	fmt.Fprintf(w, row, "exec [--env KEY=V]... -- <cmd>", "Agent-safe: inject placeholders into an allowlisted child")
	fmt.Fprintf(w, row, "set [options] <key>", "Store a secret (safe; non-TTY needs --from-env/--stdin/--generate)")
	fmt.Fprintf(w, row, "get [options] <key>", "Agent-safe metadata (--json optional). Human-only: --reveal")
	fmt.Fprintf(w, row, "desc <key> [text] [--clear]", "Show/set/clear a secret's description (local metadata only)")
	fmt.Fprintf(w, row, "rm <key|glob>... [--yes]", "Remove one or more secrets (globs allowed; safe for agents with --yes)")
	fmt.Fprintf(w, row, "import [options] <file>", "Import secrets from a .env file (safe for agents with --yes)")
	fmt.Fprintf(w, row, "gen [options]", "Generate random passwords: --style apple|full|passphrase|pin|aes256 (safe)")
	fmt.Fprintf(w, row, "init", "Initialize a new vault (safe for agents)")
	fmt.Fprintf(w, row, "scan [options] <file>", "Audit a file for secrets (safe for agents)")
	fmt.Fprintf(w, row, "template [opts] <src> <dst>", "Human-only: render placeholders atomically with mode/owner")
	fmt.Fprintf(w, row, "shell [--env K=V]... [-- shell]", "Human-only: sub-shell with --env injected, no allowlist")
	fmt.Fprintf(w, row, "rekey-status", "Show per-K-version entry counts in vault.json (local)")
	fmt.Fprintf(w, row, "rekey [--reason R]", "Force-migrate every vault entry to Bob's current K version")
	fmt.Fprintf(w, row, "backfill-meta [--reason R]", "Populate lenBytes/entropyBits/keyEpoch for pre-existing secrets (measures only, never reveals)")
	fmt.Fprintf(w, row, "audit [--strict] [--ignore G]", "Local hygiene scan: flag weak / stale-master-key / metadata-missing secrets")
	fmt.Fprintf(w, row, "completion <zsh|bash>", "Print a shell completion script (completes commands + key names)")
	fmt.Fprintf(w, row, "enroll [options]", "Generate a keypair + CSR, install the CA, save the profile (setup)")
	fmt.Fprintf(w, row, "install-cert <client.crt>", "Install the signed client certificate (setup)")
	fmt.Fprintf(w, row, "allowlist-check [opts]", "Lint exec-allowlist.rules — report dangerous patterns")
	fmt.Fprintf(w, row, "eth <new|address|show|import>", "BIP-39/44 Ethereum wallet (mnemonic stored as a normal vault entry)")

	fmt.Fprint(w, "\nCommon: --dir DIR   state dir (default ~/.anb/alice or $ANB_ALICE_DIR)\n")
	os.Exit(2)
}

// dirFlag registers --dir on fs and returns a pointer resolved at use time.
func dirFlag(fs *flag.FlagSet) *string { return fs.String("dir", "", "alice state dir") }

func newFS(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ExitOnError)
	switch name {
	case "write", "template", "shell", "get", "eth new", "eth show":
		fs.Usage = func() {
			fmt.Fprintf(fs.Output(), "Usage of alice %s:\nHuman-only exports require TTYs on stdin, stdout and stderr.\n", name)
			if name == "write" {
				fmt.Fprintln(fs.Output(), "Enter text on the terminal (Ctrl-D to finish) or use --content. For files use alice template <src> <dst>.")
			}
			fs.PrintDefaults()
		}
	}
	return fs
}

// parse handles flags interspersed with positionals (stdlib flag stops at the
// first non-flag arg). It repeatedly parses, collecting positionals in order,
// so `set api-key --from-env X` and `set --from-env X api-key` both work.
func parse(fs *flag.FlagSet, args []string) []string {
	var pos []string
	for {
		_ = fs.Parse(args)
		if fs.NArg() == 0 {
			break
		}
		pos = append(pos, fs.Arg(0))
		args = fs.Args()[1:]
	}
	return pos
}

// loadClient builds an mTLS client from Alice's enrolled state.
func loadClient(s *localvault.Store) (*client.Client, *localvault.Config, error) {
	cfg, err := s.LoadConfig()
	if err != nil {
		return nil, nil, fmt.Errorf("not enrolled (no config.json) — run `alice enroll`")
	}
	cert, err := os.ReadFile(s.ClientCertPath())
	if err != nil {
		return nil, cfg, fmt.Errorf("no client cert — run `alice enroll`, have Bob sign the CSR, then `alice install-cert`")
	}
	key, err := os.ReadFile(s.ClientKeyPath())
	if err != nil {
		return nil, cfg, fmt.Errorf("no client key in %s — re-run `alice enroll`", s.Dir)
	}
	ca, err := os.ReadFile(s.CAPath())
	if err != nil {
		return nil, cfg, fmt.Errorf("no CA trust anchor (ca.crt) — provide it via `alice enroll --ca`")
	}
	cl, err := client.New(cfg.BobAddr, cfg.ServerName, cert, key, ca)
	if err != nil {
		return nil, cfg, err
	}
	return cl, cfg, nil
}

func requireTTY(cmd string) {
	if !term.StdinIsTTY() {
		fmt.Fprintf(os.Stderr, "✗ %s is Human-only: stdin must be an interactive terminal (TTY).\n", cmd)
		os.Exit(1)
	}
}

// A PTY can satisfy these checks. They prevent accidental non-interactive
// exports without authenticating the person controlling the terminal.
func exportTTY() bool { return term.StdinIsTTY() && term.StdoutIsTTY() && term.IsTTY(os.Stderr) }
func requireExportTTY(cmd string) {
	requireTTY(cmd)
	if !exportTTY() {
		fmt.Fprintf(os.Stderr, "✗ %s is Human-only: stdout and stderr must be interactive terminals (TTY).\n", cmd)
		os.Exit(1)
	}
}

// decryptAllValues returns a map of plaintext→keyName for every secret, asking
// Bob to decrypt the whole batch in one round-trip. Empty if the vault is empty.
// Opportunistic v2.6 migration: any rewrapped entries are written back to
// vault.json before returning (best-effort; failures don't block the caller).
func decryptAllValues(s *localvault.Store) (map[string]string, error) {
	v, err := s.Load()
	if err != nil {
		return nil, err
	}
	if len(v.Secrets) == 0 {
		return map[string]string{}, nil
	}
	keys := make([]string, 0, len(v.Secrets))
	packed := make([]string, 0, len(v.Secrets))
	for k, e := range v.Secrets {
		keys = append(keys, k)
		packed = append(packed, e.Value)
	}
	cl, _, err := loadClient(s)
	if err != nil {
		return nil, err
	}
	pts, rewraps, err := cl.DecryptMany(keys, packed)
	if err != nil {
		return nil, err
	}
	if n, werr := applyRewraps(s, keys, packed, rewraps); werr != nil {
		// Best-effort: log but don't fail the read path.
		fmt.Fprintf(os.Stderr, "warning: failed to write back %d rewrapped entries: %v\n", n, werr)
	}
	m := make(map[string]string, len(keys))
	for i := range keys {
		m[pts[i]] = keys[i]
	}
	return m, nil
}

// applyRewraps overwrites vault entries whose ciphertext was rewrapped on
// the fly if the stored value still matches the original request ciphertext.
// keys, original, and rewrapped are parallel arrays from DecryptMany (or
// length-1 from Decrypt). Empty entries in rewrapped are skipped. Atomic
// (single Save) so a partial migration doesn't leave a torn vault. Returns
// the number of entries updated.
func applyRewraps(s *localvault.Store, keys, original, rewrapped []string) (int, error) {
	if len(rewrapped) == 0 {
		return 0, nil
	}
	if len(keys) != len(original) || len(keys) != len(rewrapped) {
		return 0, fmt.Errorf("applyRewraps: mismatched keys (%d), original (%d), and rewrapped (%d)", len(keys), len(original), len(rewrapped))
	}
	var toUpdate []int
	for i, r := range rewrapped {
		if r != "" {
			toUpdate = append(toUpdate, i)
		}
	}
	if len(toUpdate) == 0 {
		return 0, nil
	}
	v, err := s.Load()
	if err != nil {
		return 0, err
	}
	updated := 0
	for _, i := range toUpdate {
		e, ok := v.Get(keys[i])
		if !ok || e.Value != original[i] {
			continue
		}
		e.Value = rewrapped[i]
		// The plaintext is unchanged — only the master-key version moved forward, so
		// refresh KeyEpoch but leave UpdatedAt/LenBytes/EntropyBits as-is.
		if epoch, _, perr := crypto.ParseVersion(rewrapped[i]); perr == nil {
			e.KeyEpoch = epoch
		}
		v.Set(keys[i], e)
		updated++
	}
	if updated == 0 {
		return 0, nil
	}
	if err := s.Save(v); err != nil {
		return 0, err
	}
	return updated, nil
}
