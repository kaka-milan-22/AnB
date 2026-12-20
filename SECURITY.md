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
