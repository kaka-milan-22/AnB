// Package aclrules implements alice's regex-based execution allowlist.
//
// An allowlist file is plain text. Each non-empty, non-comment line is a
// rule consisting of up to four tab-separated fields: a Go RE2 regex
// (implicitly anchored), a CSV of NAME=canonical-key bindings or literal names,
// an optional "#"-prefixed label for audit attribution, and an optional
// comma-separated scope (surfaces the rule applies to: "cli" and/or "mcp").
// A missing scope defaults to {"cli"}, so unscoped rules never apply to the
// agent-facing mcp surface.
//
// alice canonicalises each "alice exec" invocation as
//
//	shellescape(cmd) + " " + shellescape(arg1) + " " + ... + shellescape(argN)
//
// and tests it top-to-bottom against the rules' regexes. The first match
// wins. Vault bindings must match exactly. Literal-only rules allow subsets.
package aclrules

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strings"

	"github.com/kaka-milan-22/AnB/v3/internal/keyname"
)

// shellSafe matches every char that does not need shell quoting.
// Keep this conservative — POSIX sh treats more chars as special than
// most operators expect (notably !, ~, *, ?, $, etc.).
const shellSafeChars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-./:=@,"

func isShellSafe(s string) bool {
	if s == "" {
		return false // empty arg needs '' wrapping
	}
	for i := 0; i < len(s); i++ {
		if !strings.ContainsRune(shellSafeChars, rune(s[i])) {
			return false
		}
	}
	return true
}

func shellescape(s string) string {
	if isShellSafe(s) {
		return s
	}
	// POSIX single-quote: wrap in ' ... '. Embedded ' becomes '\''.
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// envNameRE validates env-var names: POSIX KEY syntax.
var envNameRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// Rule is one parsed allowlist entry.
type Rule struct {
	Regex    *regexp.Regexp // implicitly anchored ^(?:...)$
	EnvAllow []string       // NAME=key bindings or literal-only names, in source order
	EnvAny   bool           // "*" allows arbitrary literal env only
	Label    string         // audit label from field 3 (empty if no label)
	Scope    []string       // surfaces this rule applies to (field 4); defaults to {"cli"}
	LineNo   int            // 1-based line number in source file
	Raw      string         // original line, for error context
}

// knownSurfaces is the closed set of execution surfaces a rule may be scoped
// to. "cli" = the operator's interactive/CLI use; "mcp" = the agent-facing MCP
// server (untrusted). Unknown names are rejected at parse time to catch typos.
var knownSurfaces = map[string]bool{"cli": true, "mcp": true}

// AppliesTo reports whether this rule is active on the given execution surface.
// A rule with no explicit scope defaults to {"cli"}, so unscoped rules never
// apply to the mcp surface — agents see only rules the operator explicitly
// tagged "mcp".
func (r *Rule) AppliesTo(surface string) bool {
	for _, s := range r.Scope {
		if s == surface {
			return true
		}
	}
	return false
}

// IsKnownSurface reports whether s is a recognized execution surface.
func IsKnownSurface(s string) bool { return knownSurfaces[s] }

// FilterBySurface returns the subset of rules active on the given surface,
// preserving source order. Rules whose scope does not include surface are
// dropped, so on the "mcp" surface the default (cli-only) rules are invisible —
// the agent path is default-deny until the operator tags a rule "mcp".
func FilterBySurface(rules []Rule, surface string) []Rule {
	out := make([]Rule, 0, len(rules))
	for i := range rules {
		if rules[i].AppliesTo(surface) {
			out = append(out, rules[i])
		}
	}
	return out
}

// Parse reads rule lines from r and returns the parsed rules plus any
// per-line errors. Errors are non-fatal at the line level — Parse
// returns all valid rules it could parse plus a list of errors for
// lines that failed. Callers may decide whether to refuse the whole
// file (LoadFile does) or use the partial result.
func Parse(r io.Reader) ([]Rule, []error) {
	var rules []Rule
	var errs []error
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 4*1024), 4*1024) // 4 KB per line max
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := sc.Text()
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		rule, err := parseLine(line, lineNo)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		rules = append(rules, rule)
	}
	if err := sc.Err(); err != nil {
		errs = append(errs, fmt.Errorf("scan: %w", err))
	}
	return rules, errs
}

func parseLine(line string, lineNo int) (Rule, error) {
	fields := strings.Split(line, "\t")
	if len(fields) > 4 {
		return Rule{}, fmt.Errorf("line %d: %d tab-separated fields, max 4 (got %q)", lineNo, len(fields), line)
	}

	// rxRaw is kept verbatim — leading/trailing whitespace is significant
	// (it's a regex; a literal space at the start is a literal space match).
	// Operators with mis-paste'd trailing space at end of line get to see
	// their regex actually contains that space; better than a silent trim
	// that wouldn't match invocations the way the file visually suggested.
	rxRaw := fields[0]
	envCol := ""
	labelCol := ""
	scopeCol := ""
	if len(fields) >= 2 {
		envCol = fields[1]
	}
	if len(fields) >= 3 {
		labelCol = fields[2]
	}
	if len(fields) >= 4 {
		scopeCol = fields[3]
	}

	// Anchor implicitly. Operator may add their own ^ / $ — harmless
	// (RE2 collapses ^^ to ^ and $$ to $; escaped \$ stays literal and
	// the outer $ remains the anchor).
	anchored := "^(?:" + rxRaw + ")$"
	rx, err := regexp.Compile(anchored)
	if err != nil {
		return Rule{}, fmt.Errorf("line %d: invalid regex %q: %w", lineNo, rxRaw, err)
	}

	envAllow, envAny, err := parseEnvColumn(envCol, lineNo)
	if err != nil {
		return Rule{}, err
	}

	label, err := parseLabelColumn(labelCol, lineNo)
	if err != nil {
		return Rule{}, err
	}

	scope, err := parseScopeColumn(scopeCol, lineNo)
	if err != nil {
		return Rule{}, err
	}

	return Rule{
		Regex:    rx,
		EnvAllow: envAllow,
		EnvAny:   envAny,
		Label:    label,
		Scope:    scope,
		LineNo:   lineNo,
		Raw:      line,
	}, nil
}

// parseScopeColumn parses the optional 4th field: a comma-separated set of
// surfaces this rule applies to. Empty/absent defaults to {"cli"} — so existing
// and unscoped rules are invisible to the mcp surface (default-deny for agents;
// the operator must explicitly add "mcp" to expose a rule to the agent path).
func parseScopeColumn(col string, lineNo int) ([]string, error) {
	col = strings.TrimSpace(col)
	if col == "" {
		return []string{"cli"}, nil
	}
	parts := strings.Split(col, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		name := strings.TrimSpace(p)
		if name == "" {
			return nil, fmt.Errorf("line %d: empty surface in scope %q", lineNo, col)
		}
		if !knownSurfaces[name] {
			return nil, fmt.Errorf("line %d: unknown surface %q in scope (known: cli, mcp)", lineNo, name)
		}
		out = append(out, name)
	}
	return out, nil
}

func parseEnvColumn(col string, lineNo int) ([]string, bool, error) {
	col = strings.TrimSpace(col)
	if col == "" {
		return nil, false, nil
	}
	if col == "*" {
		return nil, true, nil
	}
	parts := strings.Split(col, ",")
	out := make([]string, 0, len(parts))
	seen := make(map[string]bool)
	bound := strings.Contains(col, "=")
	for _, p := range parts {
		name, key, hasKey := strings.Cut(strings.TrimSpace(p), "=")
		if name == "" {
			return nil, false, fmt.Errorf("line %d: empty env name in csv %q", lineNo, col)
		}
		if !envNameRE.MatchString(name) {
			return nil, false, fmt.Errorf("line %d: invalid env name %q (must match %s)", lineNo, name, envNameRE.String())
		}
		if seen[name] {
			return nil, false, fmt.Errorf("line %d: duplicate env name %q", lineNo, name)
		}
		seen[name] = true
		if bound {
			if !hasKey || !keyname.Valid(key) {
				return nil, false, fmt.Errorf("line %d: bind each env as NAME=key, or use a separate literal-only rule", lineNo)
			}
			name += "=" + keyname.Canonical(key)
		}
		out = append(out, name)
	}
	return out, false, nil
}

func parseLabelColumn(col string, lineNo int) (string, error) {
	if col == "" {
		return "", nil
	}
	if !strings.HasPrefix(col, "#") {
		return "", fmt.Errorf("line %d: field 3 must start with '#'; got %q", lineNo, col)
	}
	return strings.TrimSpace(strings.TrimPrefix(col, "#")), nil
}

// Canonicalize joins cmd and args into the match string used by Rule.Matches.
// Pure function — no I/O, no side effects.
func Canonicalize(cmd string, args []string) string {
	var sb strings.Builder
	sb.WriteString(shellescape(cmd))
	for _, a := range args {
		sb.WriteByte(' ')
		sb.WriteString(shellescape(a))
	}
	return sb.String()
}

// Matches reports whether this rule allows the given canonical match
// string and canonical env bindings (or literal-only names).
func (r *Rule) Matches(matchStr string, envKeys []string) bool {
	if !r.Regex.MatchString(matchStr) {
		return false
	}
	return r.envAllowed(envKeys)
}

// ErrRulesMissing is returned by LoadFile when the rules file does
// not exist. cmdExec catches this to print the dedicated init hint.
var ErrRulesMissing = errors.New("exec-allowlist.rules not found")

// LoadFile reads and parses an allowlist rules file. Refuses to load
// if any line failed to parse or if any rule trivially matches every
// possible invocation. Returns ErrRulesMissing if the file does not
// exist (callers may scaffold or hard-deny on this).
func LoadFile(path string) ([]Rule, error) {
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrRulesMissing
		}
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	defer f.Close()

	rules, errs := Parse(f)
	if len(errs) > 0 {
		// Refuse the whole file on any per-line error — partial loading
		// would silently drop rules the operator thought they had.
		// Surface ALL parse errors at once (errors.Join preserves the
		// errors.Is chain for each constituent) so a 10-line file with
		// errors on lines 3 and 8 doesn't force a fix-one-rerun cycle.
		return nil, fmt.Errorf("parse %s: %w", path, errors.Join(errs...))
	}

	for _, r := range rules {
		if isTrivialMatchEverything(r.Regex) {
			return nil, fmt.Errorf("%s line %d: rule matches every possible invocation (%q); refuse to load",
				path, r.LineNo, r.Raw)
		}
	}
	return rules, nil
}

// isTrivialMatchEverything heuristically detects rules that accept
// any string. Three sentinel inputs that should never simultaneously
// match a reasonable allowlist rule: empty string, "/", and a
// path-traversal-looking adversarial string.
func isTrivialMatchEverything(rx *regexp.Regexp) bool {
	return rx.MatchString("") &&
		rx.MatchString("/") &&
		rx.MatchString("../../etc/passwd")
}

// LiteralRule returns a fully-escaped, anchored rule line for the
// given invocation. Used by alice's auto-bless flow: when operator
// types 'yes' at the deny prompt, alice appends this line to
// exec-allowlist.rules. The generated regex matches *exactly* the
// original (cmd, args); operator can hand-edit later to widen it.
//
// Env names are sorted so identical invocations produce byte-identical
// lines (deterministic for tests and stable diffs).
func LiteralRule(cmd string, args []string, envKeys []string, label string) string {
	match := Canonicalize(cmd, args)
	rxBody := regexp.QuoteMeta(match)
	// Encode literal control chars that are significant as .rules field
	// separators or line terminators. regexp.QuoteMeta does not escape
	// \t/\n/\r because they are not RE2 metacharacters, but a literal tab
	// inside the regex column would be parsed as a field separator at
	// load time — poisoning the file. Replace each byte with its regex
	// escape sequence: \t matches tab, \n matches newline, \r matches CR.
	rxBody = strings.ReplaceAll(rxBody, "\t", `\t`)
	rxBody = strings.ReplaceAll(rxBody, "\n", `\n`)
	rxBody = strings.ReplaceAll(rxBody, "\r", `\r`)

	envSorted := append([]string(nil), envKeys...)
	sort.Strings(envSorted)

	var sb strings.Builder
	sb.WriteByte('^')
	sb.WriteString(rxBody)
	sb.WriteByte('$')
	if len(envSorted) > 0 || label != "" {
		sb.WriteByte('\t')
		sb.WriteString(strings.Join(envSorted, ","))
	}
	if label != "" {
		sb.WriteByte('\t')
		sb.WriteString("# ")
		sb.WriteString(label)
	}
	return sb.String()
}

func (r *Rule) envAllowed(envKeys []string) bool {
	if r.EnvAny {
		for _, k := range envKeys {
			if !envNameRE.MatchString(k) {
				return false
			}
		}
		return true
	}
	if len(r.EnvAllow) > 0 && strings.Contains(r.EnvAllow[0], "=") && len(envKeys) != len(r.EnvAllow) {
		return false
	}
	if len(envKeys) == 0 {
		return true
	}
	if len(r.EnvAllow) == 0 {
		return false // no env keys allowed, but operator passed some
	}
	allowed := make(map[string]struct{}, len(r.EnvAllow))
	for _, k := range r.EnvAllow {
		allowed[k] = struct{}{}
	}
	for _, k := range envKeys {
		if _, ok := allowed[k]; !ok {
			return false
		}
		delete(allowed, k)
	}
	return true
}
