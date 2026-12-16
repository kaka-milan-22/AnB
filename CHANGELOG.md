# Changelog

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
