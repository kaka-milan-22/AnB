# Changelog

## v3.7.1 — Authorization, redaction and password isolation

**Breaking changes for automation.** Update Alice, Bob and the recovery
scripts together. Validate policies and test each approved command with
the new binaries before switching over.

* Run the new `alice allowlist-check` against candidate rules. To inject a
  vault key, change a bare env name such as `GH_TOKEN` to `GH_TOKEN=gh-pat`.
  Bare names and `*` allow literals only. Secret rules require the complete
  binding set and a single whole placeholder per value. Use a vaulted DSN
  for composite credentials. The child receives only explicit env entries.
  It no longer inherits `HOME`, `PATH` or proxy settings.
* Run `bob check-authz --dir DIR` before restart. Both serve and restore
  reject missing rules objects, blank identities, null arrays, null elements
  and invalid prefixes. Use `[]` for an identity with no access.
* `alice read`, `redact` and `scan` require a readable initialized vault.
  They mask mixed JSON fields and multiline PEM blocks, preserve existing
  placeholders and report original line numbers in `scan`. When overlapping
  matches cannot be restored reliably, `write` refuses to overwrite the file.
  Detection of unvaulted values remains best effort.
* Bob prompts directly for interactive rotation. The rotation and restore
  scripts restrict a supplied password to the Bob command that requires it.

## v3.7.0 — Human-only plaintext exports

**Breaking change for CLI callers.** Alice now requires interactive terminals
on stdin, stdout and stderr for these operations.

| Command | v3.6.2 required TTYs | v3.7.0 required TTYs |
|---|---|---|
| `template`, `write` (including `--content`) | None | All three |
| `get --reveal`, `eth show --reveal-mnemonic` | stdout | All three |
| `shell` | stdin and stderr | All three |
| `eth new` | stdin | All three |

A failed terminal check exits 1 with a Human-only diagnostic on stderr,
before Vault access, Bob requests or file writes. No override is provided.

### Migration

For automation, replace plaintext rendering with an allowlisted consumer
that reads the credential from its environment. For example, with a matching rule
and the indicated executable installed, run
`alice exec --env GH_TOKEN='<agent-vault:gh-pat>' -- /opt/homebrew/bin/gh api user`.
If a file is essential, prepare a placeholder-only source and have an operator
run `alice template app.tpl app.conf` in a private directory at a terminal.
Replace piped or redirected `write` input with that workflow or use
`alice write app.conf` interactively and press Ctrl-D on an empty line.
Use `get --reveal` for visual inspection only.

Metadata, redacted reads, scans, audits and explicit non-interactive
`set` sources remain available. Existing v3.6.2 Bob deployments need no restart,
credential changes or Vault migration. Upgrade Alice wherever it is invoked.

TTY checks are Defense in Depth. An agent with PTY access can pass them.
See [security boundaries](SECURITY.md).
