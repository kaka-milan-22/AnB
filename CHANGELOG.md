# Changelog

## v5.1.0 — Device Password for Apple Silicon Macs

AnB v5.1.0 adds [Device Password enrollment](docs/cryptokit.md) for Apple Silicon Macs without Touch ID. Use `alice identity enroll --approval-mode device-password` with the normal enrollment arguments. Touch ID remains the default. Both modes require a fresh approval for each sensitive operation. `alice doctor` reports the registered mode and local capability. macOS handles password entry.

The new signer 1.1.0 needs administrator enrollment, independent key verification and credential rotation when replacing the previous ad-hoc signer. Wire 401, IPC 1, Bob authorization and Vault formats remain compatible. Recovery accepts older profiles and supports an explicit mode for a new Mac. Windows and Linux have no active approval provider. Mac mini hardware acceptance is pending.

[`alice list`](docs/cli-messages.md#alice-list) and `alice list --json` now select only the `default` namespace. Scripts that need all namespaces should use `alice list -a` or `alice list -a --json`. This change only requires updating the Alice CLI.

## v5.0.5 — Case-sensitive Vault keys and namespace filtering

Alice, alice-signer, Bob and the backup codec preserve ASCII case, digits, underscores and internal hyphens in both parts of a key. `OPENAI_API_KEY`, `openai_api_key` and `OPENAI-API-KEY` are independent entries. Existing names and ciphertext remain unchanged. Profile, Identity and Executor IDs retain their previous rules.

[`alice list`](docs/cli-messages.md#alice-list) still lists all full keys by default. Explicit `--all` and `-a` do the same. Use `--namespace NAME` or `-ns NAME` for exact, case-sensitive filtering and short text names. Select `default` for unqualified keys. JSON retains the existing schema and full names. Alice filters one response locally. The main help and `alice list --help` share option descriptions and key rules.

Use the [v5.0.3 upgrade guide](https://github.com/kaka-milan-22/AnB/blob/v5.0.5/docs/upgrade.md) to enroll signer 1.0.2 and upgrade both Alice and Bob before using extended names. Older versions reject these names when opening a Vault or Policy. Wire 401, IPC 1 and the Vault format are unchanged.

## v5.0.3 — Maintenance and cold recovery

The recovery tool accepts missing or null revocation lists and preserves valid history. It verifies the archived image even when Docker has a cached copy. CI exercises a cold restore, offline rotation and isolated startup. Full backups capture the latest stopped predecessor log and can read earlier archive layouts.

Use [upgrade and rollback](docs/upgrade.md) for the standard v5.0.2 deployment. The installer moved to scripts/install.sh. Use scripts/vault.sh for backups. Retired v3 scripts remain available through historical Git tags. Signer 1.0.1, IPC 1, Wire 401 and Vault formats are unchanged.

## v5.0.2 — Encrypted backup sets and disaster recovery

The macOS arm64 archive doubles as a recovery kit. It includes full-set backup with remote read-back, ten-generation retention, offline verification, quarantine restore and administrator-guided enrollment on a new Mac. See [disaster recovery](docs/disaster-recovery.md).

The release reuses the exact v5.0.1 signer 1.0.1. Keep the enrolled signer in place. IPC 1, Wire 401, Policy and Vault formats are unchanged. Operations guides now live under docs/ and scripts/vault.sh is the current entry point. The prior v4 script name forwards to it.

## v5.0.1 — English CLI diagnostics

* Output change: `alice list` prints one key per line, including through pipes. Scripts parsing JSON must use `alice list --json`.
* Alice reports ambiguous legacy failures as `operation refused` in English. It never infers key absence or makes a follow-up request. Known errors retain nonzero exit status. The wire code `OUTCOME_UNKNOWN` displays as `operation outcome unknown; verify before retrying`.
* Bob returns the existing `KEY_NOT_FOUND` for authorized has and metadata lookups on a readable vault. A missing or invalid vault returns `VAULT_UNAVAILABLE`.
* Signer 1.0.1 passes approved error codes to Alice and uses English confirmation text. Bob distinguishes a locked key store from an unreadable vault and invalid approval signatures from policy refusals. Wire 401, IPC v1 and the vault format are unchanged.
* CLI-only upgrades preserve the enrolled signer. Full diagnostics require the new Bob and signer. Plan fresh enrollment, certificate issuance and policy rotation before changing an ad-hoc signer.
* See [compatibility and rollback](docs/cli-messages.md).

## AnB v5.0.0 — One identity, independent hardware signer

Alice now starts alice-signer 1.0.0 on demand over private IPC v1. The signer owns mTLS, native confirmation, Secure Enclave keys and terminal delivery. Compatible CLI updates keep the installed signer and its Keychain ACL.

### Breaking changes

* Wire and Policy 401 use one operator per environment. Every process under the same UID can see metadata and create new keys. Review namespace squatting and automation trust before migration.
* Overwrite, delete and plaintext access require fresh approval. Reveal writes to the foreground terminal and may remain in scrollback. Fixed executor IDs require a Bob allowlist entry.
* The Go module is now /v5. Compatibility paths docs/v4 and scripts/anb-vault-v4.sh remain. The encrypted vault format is unchanged.

### Upgrade safely

Back up and test recovery first. For Wire 4, enroll fresh dual keys, revoke old credentials and use offline policy-upgrade. For an existing split Wire 401 installation, keep the installed signer. Replacing an ad-hoc signer can invalidate hardware access even at the same version. Never roll back revocations.

See [migration](https://github.com/kaka-milan-22/AnB/blob/v5.0.0/docs/v4/operations.md), [signer installation](https://github.com/kaka-milan-22/AnB/blob/v5.0.0/docs/v4/signer.md) and [Docker](https://github.com/kaka-milan-22/AnB/blob/v5.0.0/docs/v4/docker.md). macOS arm64 is required for hardware operations. Linux arm64 and amd64 packages support Bob and offline administration. Verify SHA256SUMS before use. The macOS signer is ad-hoc signed, with no notarization.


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

See [migration and rollback](docs/operations.md) and
[hardware acceptance](docs/acceptance.md). No production cutover is automatic.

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
