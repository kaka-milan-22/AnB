# Changelog

## v3.8.1 — Case-sensitive keys and underscores

2026-12-25

Keys and namespaces now accept uppercase ASCII letters and internal
underscores. `api_key`, `API_KEY`, `apiKey` and `api-key` can coexist.
Placeholders, exec bindings, history markers and Bob's policy prefixes
preserve case. A prefix such as `Team_1.API_` matches `Team_1.API_KEY`.

Use `alice import FILE --preserve-names` to keep environment variable names.
The default import still converts `API_KEY` to `api-key`.

Upgrade Bob first and then Alice before using the new names. Existing
v3.8.0 vaults, certificates and policies need no migration.

## v3.8.0 — Secret History and per-identity TOTP

2026-12-22

Secret history keeps ten prior ciphertexts by default. Use `alice history`
to inspect metadata, `alice rollback KEY --revision N` to create a fresh active
revision and `alice history KEY --prune --keep N` for confirmed cleanup.
Redaction, scan, backup, audit and rekey cover retained revisions.

Bob administrators can enroll individual certificate identities with
`bob totp enable ID` and adjust `bob totp policy` per operation. Existing
identities keep working without enrollment. Default exec remains unattended with the v3.7.1
explicit ENV binding and allowlist. Enrolled CLI operations now contact
Bob for policy checks, including local metadata commands. Existing
three-stream TTY checks still apply.

Back up both sides first. Upgrade Bob, Alice and recovery scripts together.
No new certificate or Vault initialization is required for v3.7.1.
Upgraded state is one-way. See the [upgrade and recovery guide](README.md#secret-history-and-per-identity-totp)
and [trust boundaries](SECURITY.md#history-and-totp-trust-boundaries).
The [validation report](docs/v3.8-validation.md) covers both platforms.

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
