# Changelog

## AnB v4.0.0 — Server-Side Authorization and Hardware-Backed Approval

### Overview

This major release moves vault ownership and access decisions to Bob. Alice requests capabilities using mutually authenticated TLS. No automatic upgrade or data migration occurs.

### What's new

Shared and dedicated agent identities, create-only access, native SwiftUI review on Apple Silicon, a fixed GitHub access check and encrypted live Docker backups.

### Architecture changes

Bob owns the authoritative vault, checks the identity registry, applies scoped policy, enforces rate limits and records decisions. Administrator operations stay off the network API.

### Security improvements

ML-DSA-65 CA and software identities, TLS 1.3 with X25519MLKEM768, independent Human authentication and approval keys, single-use channel-bound challenges, policy checkpoints and revocation checks.

### Breaking changes

Protocol 4 rejects legacy RPCs. General decryption and local Agent allowlists are gone. Use named operations. Plaintext export requires Human approval and some operations additionally require an isolated console. Legacy wallet, description, completion and rekey workflows are outside the v4 CLI.

### Migration instructions

[Back up and rehearse migration](https://github.com/kaka-milan-22/AnB/blob/v4.0.0/docs/v4/operations.md). Preserve the envelope and required epochs. Establish a fresh CA, migrate ciphertext, enroll clients and validate grants before disabling legacy access.

### Docker deployment

Use the [non-root deployment guide](https://github.com/kaka-milan-22/AnB/blob/v4.0.0/docs/v4/docker.md). Pin the multi-platform digest, select the matching platform ID and unlock manually.

### Backup and recovery

[Verify encrypted archives](https://github.com/kaka-milan-22/AnB/blob/v4.0.0/docs/v4/backup.md) with age 1.4, independent SHA-256 records and the internal manifest. Restore to a fresh directory or quarantined volume. Remote upload is opt-in.

### Supported platforms

Apple Silicon macOS including CryptoKit and native review, Linux amd64 and arm64 for Bob and automation. Keep the package intact for offline codec support.

### Known limitations

Human P-256 signatures lack post-quantum signature security. Mac binaries are ad-hoc signed without notarization or provisioned Keychain entitlements. Hardware enrollment is witnessed without remote attestation. Same-UID software credentials are copyable. Docker administrators control the service. Hardware keys cannot be transferred to new devices. Keep external rollback records. Only github-read is implemented.

### Checksums

Download SHA256SUMS and the desired assets. Verify the checksum file independently before checking the matching entries with shasum or sha256sum.


### Detailed v4 compatibility notes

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
