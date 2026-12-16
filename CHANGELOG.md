# Changelog

## v4.0.0-rc.1 — capability isolation

**Breaking.** Go module `/v4`, protocol version 4 and service-owned vault.
No v3 listener, plaintext decrypt RPC, client ciphertext submission, local
rule authorization or automatic legacy migration. A separate administrator
registers the exact client leaf and SPKI. Human P-256 TLS and approval keys
are independent. CA, Bob and Agent remain ML-DSA-65.

Replace arbitrary `exec --env ... -- cmd` with `exec --operation github-read`
for reviewed repository access only. Other external consumers require separate
implementation. Agent writes are insert-only. Human overwrite uses `set --force`
with fresh approval. Import accepts a JSON key/value map and refuses collisions.
File output uses atomic replacement at 0600. Named scopes replace list globs.
The v3 ETH wallet, descriptions, completions, local rekey and backfill commands
are absent from the v4 CLI. Old script workflows require manual review.

See [migration and rollback](docs/v4/operations.md) and
[hardware acceptance](docs/v4/acceptance.md). No production cutover is automatic.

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
