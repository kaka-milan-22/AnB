# Plaintext export boundaries

Since v3.7.0, Alice checks stdin, stdout and stderr before rendering files
(`write`, `template`), printing stored values (`get --reveal`), displaying
mnemonics (`eth new`, `eth show --reveal-mnemonic`) or starting an
unrestricted `shell`. Human-only describes the intended use.

This is **Defense in Depth** against non-interactive misuse. TTY detection
cannot authenticate a human or isolate humans from agents. An agent that
can allocate a PTY or drive an existing terminal can satisfy all three
checks. Bob authenticates the client identity. It cannot enforce the CLI
checks against old binaries or another client using the same credentials.

Use a trusted launcher to fix the Alice identity, state directory, allowed
paths, working directory and execution surface. Restrict filesystem access
outside Alice. The CLI accepts caller-specified paths. Prefer `scan` for
unfamiliar files. Redaction is best effort even with a readable vault.

Review each approved program, argument and env-to-key binding. Keep rules,
executables, tool configuration and client credentials outside agent control.
`alice exec` passes only approved env entries. Child output and logs are
unfiltered, and same-user processes may access the environment. Prefer
Bob's terminal prompt for rotation. Setting `ANB_BOB_PASSWORD` still exposes
the initial environment of the wrapper and the receiving Bob process.

Treat rendered files as plaintext. Use trusted paths in private directories.
`template` defaults to 0600 and replaces the target atomically. `write`
creates files with mode 0600 and updates existing files in place with
their existing permissions. A shell can truncate a redirection target
before Alice starts. The refusal guarantee covers Alice's own writes.

See [CLI migration](CHANGELOG.md) and the [trust boundary](README.md#trust-boundary-read-this).

## History and TOTP trust boundaries

Bob derives identity from the verified mTLS leaf CN. Authorization is still
checked on each key. A CLI operation starts on one TLS connection. A required
code is checked against that identity and the pending operation on that
connection. Bob restricts the allowed RPC, binds single-key reveals and
rollback targets, invalidates sessions on policy changes and permits multiple
frames only for bulk operations. No bearer token or cross-command login is
issued. A rollback RPC reseals the selected plaintext inside Bob. Prune and
other local writes are performed by Alice. Bob records authorization, not
proof that Alice's subsequent filesystem commit succeeded.

**Defense in depth.** Purpose is asserted by the client. A custom client with
a valid certificate and key permissions can claim an unprotected purpose
such as exec and use generic DecryptMany to obtain plaintext, including
retained ciphertexts. Bob cannot attest to an allowlist match, a human, the
binary, destination or intended child. Old unscoped RPCs are denied for an
enabled identity. Old clients can still read local files and use unprotected
identities. Treat the Alice private key, same-UID processes, terminal, PTY,
child ENV, logs, stdout and stderr as separate risks. Neither TOTP nor
redaction contains a compromised endpoint. Only give an identity access to
values that its owner is trusted to read.

Bob generates 160 random bits per enrollment and uses the six-digit
[RFC 6238](https://www.rfc-editor.org/rfc/rfc6238) HMAC-SHA1 profile with a
30-second period and one adjacent step either way. A strictly increasing
accepted step prevents replay, including across process restarts. Five
failures per identity in a 60-second window throttle attempts. Keep clocks
synchronized. The code and seed are never command arguments or audit fields.
Keep secrets out of free-form reasons, descriptions, labels and key names.

The current Master Key seals the seed, last accepted step and throttle
state together using AES-256-GCM with a NUL-prefixed domain and the identity
as AAD. These names are outside the vault key grammar. A second seal covers
the roster, encrypted records, generation and policy digest. Bob serializes
verification and admin changes with the state-directory lock and commits
the envelope before returning success. A missing or malformed active policy
fails closed. Interactive enrollment uses a local QR encoder. No URL is
sent to a QR service. Protect the screen and authenticator backups.

New value AAD includes the canonical key, revision and UTC value timestamp.
Legacy v3.7.1 ciphertext retains key-only AAD until it is archived. Validation
checks ordering, header consistency and key epochs. Ciphertext authenticity
is verified on use. Descriptions and local metadata summaries are not signed.
A complete old snapshot can replace newer files. There is no external
monotonic counter. Restrict filesystem writers, keep a trusted backup
inventory and isolate restores. Restoring old state can resurrect revoked
enrollments or forget later code consumption. Before reconnecting, wait at
least 90 seconds after the last live use and reset any obsolete enrollments.
Revoke leaked credentials at the provider even if local history was pruned.
