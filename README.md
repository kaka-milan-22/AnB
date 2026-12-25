# Alice and Bob (AnB)

**Use secrets without putting plaintext passwords or tokens in agent prompts or commands.**

`alice` (the CLI your agents, scripts, and cron jobs call) keeps only
AES-256-GCM ciphertext on disk and runs a redaction engine. The master key lives
in a separate mTLS daemon, **`bob`**, which handles encryption and decryption.

`alice exec` resolves placeholders into environment variables for the allowlisted
program. The program inherits stdout and stderr directly. AnB does not capture
or redact either stream. The program is responsible for keeping secrets out of
its output and any logs it writes.

![AnB demo — read redacts secrets, the TTY gate refuses to pipe a reveal, and an agent injects a secret into a child process without it ever being printed](docs/anb-demo.gif)

```sh
# The agent references the token by name:
alice exec --env GH_TOKEN='<agent-vault:gh-pat>' -- /opt/homebrew/bin/gh api user
#   → the real token is injected into gh's environment when gh starts

# Read a trusted config with a known vault value:
$ alice read config.yaml
api_token: <agent-vault:stripe-key>

# Explicit reveal requires a TTY:
$ alice get stripe-key --reveal          # refuses when stdout is piped
```

**Upgrading from v3.7.1?** Back up both sides and read the
[history and TOTP migration guide](#secret-history-and-per-identity-totp).
Use the new Bob, Alice and recovery scripts together.

**Upgrading from an earlier version?** Review the [migration guide](CHANGELOG.md).
Existing `exec` rules need explicit env-to-key bindings to inject secrets.
Children receive only approved env entries. Validate Bob's policy with
`bob check-authz --dir DIR` before restarting.

**Since v3.7.0**, direct exports require an interactive terminal
on stdin, stdout and stderr. This is Defense in Depth against non-interactive
misuse. Agents can allocate PTYs, so the check cannot distinguish a human from
an agent. See [migration](CHANGELOG.md) and [security boundaries](SECURITY.md).

> **Successor to [agent-vault](https://www.npmjs.com/package/@kaka-milan-22/agent-vault)**
> (TypeScript): same command surface and redaction model, but key custody is
> split into a separate authenticated service. agent-vault stored its AES master
> key in a plaintext file next to the ciphertext — any process running as you
> could decrypt everything. AnB removes the key from the client entirely.

---

## Why

agent-vault stored its 256-bit AES master key in a plaintext file next to the
ciphertext, so any process running as the same user could read it and decrypt
everything. AnB removes the key from the client entirely:

- **Alice** stores AES-256-GCM ciphertext + metadata locally, runs redaction on
  `read`, restores placeholders on `write`, and asks Bob to encrypt/decrypt
  individual values over mTLS.
- **Bob** holds the master key (Argon2id-wrapped at rest, unlocked once by an
  operator, held with best-effort `mlock` with an optional idle TTL) and serves
  crypto operations only to authenticated, authorized clients.

This is the envelope-encryption / KMS pattern (AWS KMS, HashiCorp Vault transit),
scoped down to a single self-hosted binary you fully control.

---

## Architecture

```
            mTLS (private CA, mutual cert verification, any network)
 ┌──────────────────┐   Alice sends ciphertext ─────►  ┌───────────────────────────┐
 │ alice (client)   │                                  │ bob (KMS daemon)          │
 │ • vault.json     │   ◄──── Bob returns plaintext     │ • master key K             │
 │   (AES-GCM)      │                                  │   mlock, idle TTL          │
 │ • redaction      │   Alice sends plaintext ──────►   │ • operator unlocks once    │
 │ • client cert/key│                                  │   with a master password   │
 │   (0600)         │   ◄──── Bob returns ciphertext    │ • private CA / authz /audit│
 └──────────────────┘                                  └───────────────────────────┘
```

The client cert's CommonName **is** the caller's identity. Bob authorizes every
request against it (like Kubernetes client-cert auth).

---

## Features

- **Full agent-vault command surface** — `read`, `write`, `has`, `list`, `set`,
  `get`, `rm`, `import`, `init`, `scan`.
- **Redaction engine** — `read` and `redact` mask exact vault values and
  suspected tokens. Detection of unvaulted, escaped or transformed values is
  best effort. Use `scan` for hit metadata on unfamiliar formats. All three
  commands require a readable initialized vault. Use `alice init` for a new,
  intentionally empty vault. Investigate unexpected missing state first.
- **Human-only exports** — `write`, `template`, `get --reveal`, `shell`,
  `eth new` and `eth show --reveal-mnemonic` require three TTY streams.
  Agents can inspect metadata, scan, read redacted files and store secrets
  with an explicit value source.
- **Agent-safe exec (operator-allowlisted)** — `alice exec --env KEY=<agent-vault:k> -- <cmd> <args>`
  is default-deny since v2.0.0. Operator pre-blesses exact
  Go RE2 regex rules in `~/.anb/alice/exec-allowlist.rules`.
  Matched invocations resolve placeholders into the child's env and
  `syscall.Exec` the child without further prompting (agent-autonomous);
  rules bind each secret env name to a canonical vault key. The child
  receives only explicitly approved `--env` entries.
- **Post-quantum mTLS** — Alice and Bob require TLS 1.3 with the hybrid
  X25519MLKEM768 key exchange. Both endpoints verify the peer against the AnB
  private CA and require ML-DSA-65 public keys and signatures throughout the
  verified chain. Alice verifies Bob's SAN, and Bob authorizes the verified
  client certificate's CommonName.
- **OOB enrollment pairing** — `bob sign-csr` shows the CSR identity, the
  public-key fingerprint, and a one-shot 8-digit pairing code; the Bob operator
  reads the code to Alice over a side channel. `alice install-cert` re-prompts
  for it and refuses the cert if it doesn't match. The code is bound to the
  issued cert's public key (commitment in a non-critical X.509 extension) and
  expires 10 minutes after sign-csr. `--no-pair` on both sides bypasses for
  scripted use.
- **Per-identity authorization** — map each identity to the key prefixes it may
  touch. Every request is audited.
- **Master key custody** — Argon2id-wrapped at rest. Bob requests a separate locked mapping for each held key, disables core dumps, and requests `PR_SET_DUMPABLE=0` on Linux. Failures produce warnings. Idle expiry (when enabled) and shutdown wipe the owned mappings. Runtime and cipher-internal copies are outside that guarantee.

---

### Key namespaces

Use `alice set kaka.eth` and `alice get kaka.eth` for key `eth` in namespace `kaka`. A single dot separates the namespace from the key. Bare names belong to `default`, so `eth` and `default.eth` address the same entry. Upgrading from v3.4.1 preserves the existing vault and ciphertext. For older ciphertext, see [the AAD migration instructions](#upgrading-to-v341-aad-ciphertext-binding).

Starting with v3.8.1, keys and namespaces are case-sensitive and accept ASCII letters, digits, `-` and `_`. Each component must begin and end with a letter or digit. `api_key`, `API_KEY`, `apiKey` and `api-key` are four distinct entries. Only lowercase `default` is special. Upgrade Bob first, then Alice, before using the new names.

Use the exact spelling in placeholders and exec bindings. For example, `TOKEN=<agent-vault:Team_1.API_KEY>` requires a `TOKEN=Team_1.API_KEY` binding. Bob's policy prefix `Team_1.API_` matches this key and excludes `Team_1.api_key`.

`alice list` lists the default namespace. `alice list -ns kaka` shows short names in `kaka`. `alice list -a` shows canonical names across all namespaces. Glob filters match the displayed names. With `rm`, a bare glob selects only default keys, and `kaka.*` selects keys in `kaka`. Placeholders accept qualified names such as `<agent-vault:kaka.eth>`.

Bob binds ciphertext to the canonical key name. In Bob's prefix policy, `kaka.` grants access to the entire namespace, `kaka.api-` grants a prefix within it, bare prefixes apply to default keys, and `*` still grants all keys. Upgrade Bob along with Alice before relying on namespace-scoped authorization.

## Trust boundary (read this)

mTLS protects the **wire** and mutually authenticates both ends. It does **not**
protect the endpoints:

- Plaintext exists in Bob's memory (it decrypts) and in Alice's process (it
  receives results). A compromised Alice process gets the plaintext it asks for —
  unavoidable.
- **Alice's client private key is the new secret-zero.** Anyone who steals it can
  impersonate Alice to Bob. Keep it `0600`; revoke it (rotate the CA / reissue) if
  lost.
- **Bob is a centralized, high-value single point** — it holds the master key and sees
  all plaintext that flows through it. Harden and audit it accordingly.
- **Enrollment pairing is a human OOB check, not a hard gate.** The 8-digit code
  defends against in-flight cert swaps and operator misclicks; it does *not*
  stop an attacker with filesystem access on Alice (who can copy `client.crt`
  past `install-cert` entirely) or on Bob (who can mint anything). 8 decimal
  digits ≈ 26.6 bits — enough for one-shot OOB inside a 10-minute window, not
  enough to lean on as a credential.
- **`alice exec` env values are same-uid visible.** Resolved plaintexts
  reach the child via env vars; same-uid processes can read them via
  `/proc/<pid>/environ` (Linux, 0o400 owner-only — i.e. same uid + root)
  or `ps eww` (macOS). This is strictly stronger than argv (Linux
  `/proc/<pid>/cmdline` is world-readable 0o644) but is NOT a
  memory-only channel. The allowlist limits *which* (cmd, args, env)
  triples can run, not what those processes do once running — the
  trust boundary is "alice + the operator-blessed binaries + same-uid
  process access". The TTY confirm-and-append flow added in v2.1
  gates on `isatty(stdin) && isatty(stderr)` — agents and pipes (the
  common case) never reach the prompt, so the allowlist cannot be
  widened from typical agent harnesses. An agent that explicitly
  allocates a pty (e.g. `expect`, `pty.spawn`, an agent driving
  tmux/screen) WOULD pass the gate and could send `yes\n`; if your
  agent runtime owns a pty, treat the prompt as "anyone with this
  TTY can widen the allowlist" and gate the binary itself, not just
  AnB.

---

## Secret history and per-identity TOTP

Upgrade both binaries and recovery scripts together. Back up Alice and Bob
first. A v3.7.1 vault and its ML-DSA-65 certificates work without another
`init` or enrollment. Start the new Bob before using the new Alice. Existing
identities begin with TOTP disabled. An enrolled Alice contacts Bob for
command policy even for metadata, completion and local changes. If Bob is
unavailable the check fails. Plan for this when scheduling jobs.

### Secret revisions

```sh
alice history github.token
alice history github.token --json
alice rollback github.token --revision 3
alice history github.token --prune --keep 10
alice history github.token --prune --keep 0
```

A new or legacy entry starts at revision 1 with no synthetic history.
`set`, `import`, `eth new` and `eth import` archive the previous value on a
change. Bob compares the authenticated value in memory. A repeated value,
description change or rekey leaves the counter unchanged. The Master Key
version identifies the encryption key and advances independently. History
prints revision metadata only. The CLI has no archive reveal command.

The default is 10 archived revisions **plus** the active one. Set the optional
integer `historyLimit` in Alice's existing `config.json` to change it. A lower
positive limit applies at the next changed value or rollback. Zero stops new
archiving and leaves existing archives intact. Editing config does not prune.
Pruning needs three TTYs and explicit confirmation. It keeps the newest N
archives without renumbering or removing the active revision.

Rollback creates a fresh revision under the current Master Key. For example,
restoring 3 over 11 creates 12. An active, pruned, absent or invalid revision
is refused. Provider revocation still applies to the restored token.
Concurrent writers receive an explicit conflict if their snapshot changed.
Reload history before retrying. `rm` removes online history too. Recreating
a deleted key starts a new lineage. Backups and filesystem snapshots can
retain deleted or pruned values. This is not secure erase.

`read`, `scan` and `redact` include retained values in bounded batches.
An archived match such as `<agent-vault:HISTORY:github.token:3>` cannot
resolve to an old secret in `exec`, `template` or `write`. An active match
takes precedence for identical values. Normal reads and exec use active
values only. Treat files containing ambiguous or overlapping matches as
sensitive. Review all redacted output before sharing.

### Enroll and recover an authenticator

Give each machine a distinct certificate CommonName in Bob's `authz.json`.
Sharing an identity also shares its policy, seed, throttle and replay state.
On a private Bob terminal, authenticate with the master password. Scan the
QR or enter the private otpauth URI using a standard authenticator, then
confirm with a six-digit code. Avoid screen sharing, terminal recording and
persistent scrollback. No code is accepted from flags, environment variables
or pipes. Enrollment consumes that time step. Wait for the next code.

```sh
bob totp enable alice-macbook
bob totp enable alice-linux
bob totp list
bob totp status alice-macbook
bob totp policy show
bob totp policy show alice-macbook
bob totp policy add alice-macbook exec
bob totp policy remove alice-macbook exec
bob totp policy inherit alice-macbook
bob totp policy validate
```

Lost a phone? From the trusted Bob host run `bob totp reset alice-macbook`
and authenticate with the master password. Confirm the replacement device
to invalidate the old seed. Cancelled or failed binding leaves the previous
state intact. Emergency `bob totp disable alice-macbook` removes the encrypted
record but preserves any policy override for re-enrollment. These operations
require a local interactive administrator. Review `totp-admin.log`, protect
the audit trail and take a new backup. Before deleting an identity from
authz, disable it and clear any override with `policy inherit`.

### Operation registry and policy

The default required set for **enabled** identities is `get.reveal`, `shell`,
`write`, `template`, `eth.new`, `eth.reveal-mnemonic`, `rollback` and
`history.prune`. All other configurable IDs start unprotected.

| Category | Additional operation IDs |
|---|---|
| Metadata and hygiene | `get`, `list`, `has`, `status`, `history`, `audit`, `rekey-status` |
| Value processing | `exec`, `read`, `redact`, `scan`, `set`, `import`, `rm`, `desc`, `rekey`, `backfill-meta` |
| Wallet | `eth.address`, `eth.show`, `eth.list` (also ls), `eth.import` |
| Local utilities | `gen`, `completion`, `__complete-keys`, `allowlist-check`, `init` |
| Existing certificate replacement | `enroll`, `install-cert` |

Initial enrollment and first certificate installation have no authenticated
identity yet. Build information, help and formatting an exec match string
are informational only. Standalone utilities on a fresh, empty profile have
no identity to check. For an expired certificate, bootstrap a fresh profile
in a separate directory and migrate the backed-up vault after verifying
identity, CA, endpoint and authorization.

Use `bob totp policy default-add OP` and `default-remove OP` to change
the inherited set. The first per-identity change copies the effective
list. An explicit override replaces the default in full. An empty array
requires no codes. A missing override inherits. A missing required array,
unknown or repeated operation, duplicate identity or damaged referenced file
is an error. `inherit` deletes an override. Bob writes immutable
`totp-policy-<digest>.json` files and atomically switches the reference in
`envelope.json`. Do not edit them by hand. Changes take effect on the next
check without a daemon restart. The enrollment flag comes from the encrypted
record, independently of the rule list.

Default automation is unchanged.

```sh
alice exec --env GH_TOKEN='<agent-vault:gh-pat>' -- /opt/homebrew/bin/gh api user
```

Adding `exec` to a required list makes unattended invocations fail. The same
applies to pipelines, completion and JSON consumers when their IDs require
a code. Use a separate restricted automation identity. See
[security boundaries](SECURITY.md) before relying on command policy.

## Install

Building v3.8.1 requires **Go 1.27.5 or later**. Update Alice, Bob and the
recovery scripts together. From a source checkout, use `go install ./cmd/...`.
To install the tagged release directly, run both commands below.

```sh
go install github.com/kaka-milan-22/AnB/v3/cmd/bob@v3.8.1
go install github.com/kaka-milan-22/AnB/v3/cmd/alice@v3.8.1
```

After install, `alice version` / `bob version` (also `-V` / `--version`)
prints the build info — tag, commit, Go version, platform — read from the
binary's embedded `runtime/debug.BuildInfo`.

### Upgrade an existing v3.5.0 vault

v3.6.0 requires new ML-DSA-65 credentials for both endpoints. The existing
AES-256-GCM ciphertext, AAD, key versions and Argon2id-wrapped master keys
remain usable. **Running `bob init --force` replaces the master-key envelope
and can make your existing vault unreadable.** Use `--server-cert-only` below.

For a local installation, stop the old Bob and wait for it to exit. Run these
commands with the new binaries, your existing authorized identity, and the SAN
and address from your Alice configuration. The example reads only that identity
from `config.json` using `jq`.

```sh
alice_dir="${ANB_ALICE_DIR:-$HOME/.anb/alice}"
bob_dir="${ANB_BOB_DIR:-$HOME/.anb/bob}"
identity="$(jq -er '.identity' "$alice_dir/config.json")"
cert_dir="$(mktemp -d)"

bob ca init --dir "$bob_dir" --force
bob init --dir "$bob_dir" --server-cert-only --host localhost,127.0.0.1
alice enroll --dir "$alice_dir" --identity "$identity" \
  --bob 127.0.0.1:8443 --server-name localhost --ca "$bob_dir/ca.crt"
bob sign-csr --dir "$bob_dir" --out "$cert_dir/client.crt" "$alice_dir/client.csr"
alice install-cert --dir "$alice_dir" "$cert_dir/client.crt"
```

Confirm the CSR identity before signing. Compare the SPKI fingerprints printed
by Bob and Alice and enter Bob's 8-digit pairing code within 10 minutes.
For additional clients, distribute the new CA and repeat enrollment and pairing
for each identity before reconnecting it.

```sh
bob serve -D --dir "$bob_dir" --addr 127.0.0.1:8443
alice status --dir "$alice_dir" --json
```

Use the existing master password and any previous serve options such as
`--ttl`. Once Bob is listening, `bob_reachable` and `bob_unlocked` should
both be `true`. If the first check reports `connection refused` immediately
after daemonizing, retry it after startup.

---

## Quick start

> **New here?** AnB lets your scripts and AI agents *use* secrets (API tokens,
> DB passwords, kubeconfigs) by name. Use `<agent-vault:KEY>` in the command
> and Alice resolves the value into the target program's environment or a
> rendered file. Bob holds the master key.

### Local quick start (5 minutes)

Everything on one machine. (Multi-machine / over-a-network uses the out-of-band
pairing flow detailed below.)

```sh
# Fresh installation, using the binaries installed above and default state directories.
bob ca init                           # → ~/.anb/bob/{ca.crt,ca.key}
bob init --host localhost             # prompts for a master password (or $ANB_BOB_PASSWORD)
# Grant alice-local access to the example key on this fresh installation.
printf '%s\n' '{"rules":{"alice-local":["gh-pat"]}}' > ~/.anb/bob/authz.json
bob serve -D --addr 127.0.0.1:8443    # prompts password, then detaches
                                      # stop later: kill $(cat ~/.anb/bob/bob.pid)

# --- alice: enroll on the same box ---
alice enroll --identity alice-local --bob localhost:8443 --ca ~/.anb/bob/ca.crt
#   → writes ~/.anb/alice/client.csr
bob sign-csr ~/.anb/alice/client.csr --out alice-local.crt --no-pair
#   → asks: Sign "alice-local" without pairing? [y/N]   — type y
alice install-cert ./alice-local.crt --no-pair
alice status                          # → Bob status: unlocked

# --- store a secret (interactive prompt; or non-TTY with --from-env/--stdin/--generate) ---
alice set gh-pat                      # prompts for the value
```

Then use it three ways — pick by *who* runs the command:

```sh
# (a) agent / script (no TTY): inject a secret into a program that reads it from the environment.
#     The command must be an ABSOLUTE path, and an operator must first bless a
#     matching rule with GH_TOKEN=gh-pat in ~/.anb/alice/exec-allowlist.rules.
alice exec --env GH_TOKEN='<agent-vault:gh-pat>' \
  -- /opt/homebrew/bin/gh api user

# (b) human at a terminal, in a private directory
alice write ./config.yaml --content 'token: <agent-vault:gh-pat>'
# For an existing template, use alice template ./config.tpl ./config.yaml

# (c) human one-off: reveal the value (TTY required)
alice get gh-pat --reveal
```

**For AI agents:** install the bundled skill at `skills/anb-secrets/` into your
agent (`~/.claude/skills/` or a project's `.claude/skills/`). It teaches the
agent to use metadata, redacted reads and allowlisted `exec`. Leave file
rendering to the operator.

---

### Full setup (multi-machine, with out-of-band pairing)

### 1. Set up Bob (operator, once)

```sh
# create the private CA (trust root for everyone)
bob ca init

# generate + wrap the master key, mint the server cert.
# --host lists the SANs Alice will verify (add your real hostname/IP for remote use)
bob init --host bob.internal,10.0.0.5
#   → prompts for a master password (or set $ANB_BOB_PASSWORD)

# Copy authz.json.example to authz.json and edit its rules for your identities.
# Then run the oracle (foreground)
bob serve --addr :8443
#   → prompts for the master password, then listens on mTLS

# …or daemonize: prompt for the password on the TTY, then detach into the background
bob serve -D --addr :8443
#   → ✓ bob daemonized (pid N) → ~/.anb/bob/bob.log
#     stop with: kill $(cat ~/.anb/bob/bob.pid)   (SIGTERM zeroizes the key)
```

`-D` reads the master password interactively, validates it, then re-execs a
detached child and hands it the password over a pipe — so the key material never
lands in the environment or on disk. `--log` overrides the log path.

State lives in `~/.anb/bob/` (override with `--dir` or `$ANB_BOB_DIR`):
`ca.crt ca.key server.crt server.key envelope.json authz.json` (plus
`bob.log` / `bob.pid` when run with `-D`).

**Configure authorization before serving.** `bob init` writes an
`authz.json.example` next to the other state files; copy it to `authz.json` and
edit the `rules` block so each Alice identity gets only the key prefixes it
needs. **Without `authz.json`, `bob serve` refuses to start** (fail-closed) — so
an unconfigured box can't silently grant every trusted-cert client every key.
For local/dev where allow-all is intended, opt in explicitly with
`bob serve --insecure-allow-all` (or `ANB_BOB_ALLOW_ALL=1`). See
[Authorization](#authorization-authzjson-in-bobs-dir) below for the schema.

Hand `ca.crt` to each Alice out of band (it's the public trust anchor).

### 2. Enroll Alice (with operator pairing)

`bob sign-csr` and `alice install-cert` exchange a one-shot 8-digit pairing
code out-of-band: Bob shows it to its operator at sign time, the operator
reads it to Alice's operator over a separate channel (voice / Signal / QR),
and Alice types it back at install time. The code is bound to the issued
cert's public key, so an in-flight cert swap detunes it; it expires 10 minutes
after sign-csr.

```sh
# 1) on Alice's machine — generate keypair + CSR, install the CA, save profile
alice enroll \
  --identity alice-laptop \
  --bob bob.internal:8443 \
  --server-name bob.internal \
  --ca ./ca.crt
#   → writes client.key (0600), client.csr, ca.crt, config.json

# 2) send client.csr to the Bob operator; Bob reviews + signs interactively
bob sign-csr alice-laptop.csr --out alice-laptop.crt
#   CSR identity:  alice-laptop
#   CSR pubkey fp: 5f8a…c1   (sha256 of SubjectPublicKeyInfo)
#   Pairing code:  47281930  (show to Alice OOB; expires in 10m at 14:23 UTC)
#   Sign? [y/N]: y
#   ✓ wrote alice-laptop.crt

# 3) Bob operator transmits 47281930 to Alice operator via a side channel

# 4) on Alice's machine — install the signed cert and verify the code
alice install-cert ./alice-laptop.crt
#   Cert identity:  alice-laptop
#   Cert pubkey fp: 5f8a…c1
#   Enter the 8-digit pairing code: 47281930
#   ✓ pairing verified — installed client cert

# 5) verify the whole chain end-to-end
alice status
#   Identity:   alice-laptop
#   Bob:        bob.internal:8443 (server-name bob.internal)
#   Bob status: unlocked
```

**Wire format.** The cert carries one non-critical X.509 extension under a
project OID in the `2.25.…` arc (concrete UUID-derived value chosen in
source). Its value is ASN.1 `SEQUENCE { commit OCTET STRING (SIZE(32)),
expiresAt GeneralizedTime }`, where `commit = SHA-256(code ‖ pubkey_fp)`,
`code` is the 8 ASCII digits Bob displayed, and `pubkey_fp` is the SHA-256 of
the cert's `SubjectPublicKeyInfo` DER. Cert distribution stays a single file
and Bob's signature covers `expiresAt`, so the deadline can't be extended
after issuance.

**Automation escape hatch.** When Alice and Bob are both scripted (CI,
bring-up of many clients) and no OOB channel exists, pass `--no-pair` to
**both** `bob sign-csr` and `alice install-cert`. Bob will WARN on each
unpaired sign-out and the trust model degrades to "anyone with shell on Bob
can mint Alices". To keep Bob interactive but skip Alice's prompt (you already
relayed the code into the environment), set `ANB_PAIR_CODE=47281930` before
`alice install-cert`.

### 3. Daily use

```sh
# store a secret (interactive, human only — encrypted by Bob, ciphertext stored locally)
alice set stripe-key
alice set db-url --from-env DATABASE_URL

# list / inspect
alice list                       # default namespace
alice list -ns kaka              # short names in kaka, e.g. eth
alice list -a                    # all keys, e.g. eth and kaka.eth
alice list -l                    # long: KEY / LENGTH / STRENGTH / MK(master-key ver) / DESC columns
alice list 'kfk-*'               # filter names by a shell glob
alice get stripe-key             # metadata only
alice get stripe-key --json      # metadata as JSON (for scripts)
alice get stripe-key --reveal    # shows the value (TTY required)
alice desc stripe-key "prod pay" # set a description without re-entering the value
alice audit                      # local hygiene scan: weak / stale-master-key / missing-metadata
alice audit --strict             # same, but exit non-zero if anything is flagged (CI)
alice audit --ignore '*user*'    # exclude matching keys (e.g. usernames) from findings
alice rm 'test-*' old-key --yes  # remove by glob and/or multiple names at once
alice completion zsh             # print a shell completion script (commands + key names)

# `alice get <key>` (no --reveal) prints metadata, never the value:
#   Key:        stripe-key
#   Desc:       prod payments
#   Set at:     2026-06-02T13:25:19Z   # first stored
#   Updated:    2026-06-02T18:40:02Z   # last value change (omitted if same as Set at)
#   Master key: v2                     # the master-key version that sealed this value
#   Length:     20 bytes               # exact plaintext length
#   Strength:   ~128 bit (excellent)   # charset-estimated, 8-bit-quantized
# "Master key" is the version of the data-encrypting master key K (the v<N>
# ciphertext prefix) — NOT the password-derived envelope KEK. Length is exact —
# the GCM ciphertext already implies it. Strength is kept coarse (charset
# composition is NOT recoverable from the ciphertext). `alice list --json` also
# reports each entry's keyEpoch, so you can spot entries lagging the current master key.
#
# Secrets stored before these fields existed show only Key/Set at. To populate
# them in one pass (Bob decrypts each entry to MEASURE it; values are never
# printed; createdAt/updatedAt are untouched):
#   alice backfill-meta

# Three ways to deliver a vault secret to a process. Pick by *who* runs the
# command — see "Choosing between alice exec, alice shell, and alice get"
# below. NOTE: single-quote --env values so the shell doesn't expand `<` / `>`.

# (a) Agent / script / non-TTY — gated by exec-allowlist.rules
#     (v3.0+ regex-per-line; first call prompts on TTY, hard-deny otherwise)
alice exec --env 'GH_TOKEN=<agent-vault:gh-pat>' \
  -- /opt/homebrew/bin/gh api user

# (b) Operator running multiple commands — alice shell injects env once
#     for the session. TTY-only, no allowlist. The cleaner answer for
#     interactive batches (e.g. encrypting a folder of files).
alice shell --env 'GH_TOKEN=<agent-vault:gh-pat>'
$ gh api user
$ gh issue list --repo foo/bar
$ exit

# (c) Operator viewing a value directly on the terminal
alice get gh-pat --reveal

# Agent reading a file
alice read config.yaml           # secret values → <agent-vault:key>

# audit a file for vaulted + unvaulted secrets
alice scan config.yaml

# Choose one import mode
alice import .env                    # API_KEY becomes api-key
alice import .env --preserve-names   # API_KEY stays API_KEY

# Remove a key
alice rm old-key
```

---

## Migrating from agent-vault

With Bob serving, `scripts/migrate-from-agent-vault.sh` moves your existing
secrets across:

```sh
scripts/migrate-from-agent-vault.sh --dry-run   # show the plan, change nothing
scripts/migrate-from-agent-vault.sh             # migrate
```

It bulk-imports all keys (restores `<agent-vault:key>` placeholders into a
temp file, runs `alice import --min-length 1`, then `rm -P`s it). Key
names are preserved, so existing `<agent-vault:key>` placeholders keep resolving.
It migrates only — it never uninstalls or deletes agent-vault. `alice set --stdin` accepts piped input, but the legacy reveal command requires a terminal.

---

## Command reference

### bob (operator)

| Command | Description |
|---|---|
| `bob ca init [--cn N] [--ttl-years N] [--force]` | Create the private CA |
| `bob init [--host h1,h2] [--force]` | Generate + wrap the master key, mint the server cert |
| `bob init --server-cert-only [--host h1,h2]` | Issue a fresh server certificate and key using the current CA, preserving the vault master key |
| `bob sign-csr <csr> [--out F] [--ttl-days N] [--no-pair]` | Sign an Alice CSR → client cert. Interactive by default: prints CSR identity + pubkey fingerprint + an 8-digit OOB pairing code (10-minute TTL), confirms y/N before signing. `--no-pair` skips pairing and warns. |
| `bob serve [--addr :8443] [--ttl SECONDS] [-D] [--log FILE]` | Unlock + run the mTLS oracle (`-D` detaches into the background) |
| `bob rotate-master-password [--keep-key]` | New password + a fresh K version (lazy rewrap); `--keep-key` retains the v2.3 behavior (password only, no new K). See "Master key rotation" below. |
| `bob rotate-master-key [--finalize <id>] [--yes]` | Add a fresh K under the same password; `--finalize <id>` retires an old K (after every alice has rekey'd off it). |
| `bob list-keys` | Show K versions in `envelope.json` (no password needed). |
| `bob migrate-aad [--dir D] [--vault-dir D]` | One-time: re-seal every vault entry AAD-bound to its key name (v3.4.1+ upgrade). Offline; idempotent; backs up the vault first. See "Upgrading to v3.4.1" below. |

### alice — non-interactive commands

These commands can run without a TTY under the default policy. `exec` passes resolved values to the
allowlisted program through its environment. Review child output and logging.

| Command | Description |
|---|---|
| `alice read <file>` | Print a numbered file with exact values and suspected tokens masked (best effort) |
| `alice redact` | Filter stdin with the same rules as `read` and emit unnumbered output |
| `alice has <keys...> [--json]` | Check existence (local metadata) |
| `alice list [-ns NAME or -a] [-l] [--json] [glob]` | List stored key names. `-l` adds length/strength/master-key-version columns; a glob filters names. |
| `alice status` | Enrollment + Bob reachability/unlock state |
| `alice scan <file> [--json]` | Audit a file for vaulted + unvaulted secrets (redacted output — line numbers + key names, no values) |
| `alice get <key> [--json]` | Secret **metadata** (no value); `--json` for scripts. The value needs `--reveal` — TTY only, see below. |
| `alice desc <key> [text] [--clear]` | Show/set/clear a description (local metadata after policy check, no decryption) |
| `alice audit [--strict] [--ignore G,…]` | Local hygiene scan: weak / stale-master-key / missing-metadata. `--strict` exits non-zero on findings; `--ignore` excludes matching globs. |
| `alice backfill-meta [--reason R]` | Populate length/strength/master-key-version for pre-existing secrets — decrypts to **measure** only (never reveals); leaves set/updated times. |
| `alice completion <zsh\|bash>` | Print a shell completion script (completes commands + existing key names) |
| `alice exec [--env KEY=V]... [--reason R] [--show-match-string] -- <cmd> [args...]` | Match `~/.anb/alice/exec-allowlist.rules` (Go RE2); on hit, resolve placeholders and `syscall.Exec` the child. Default-deny; cmd must be an absolute path. `--show-match-string` prints the canonical match string. |
| `alice set <key> (--from-env V \| --stdin \| --generate) [--desc D] [--style S] [-l N] [--force]` | Store/rotate a secret (encrypted by Bob). **Non-TTY needs a value source**; `--force` to overwrite. Authorized by Bob's per-identity authz. |
| `alice gen [--style S] [-l N] [-n N]` | Generate & print random password(s) — see below |
| `alice import <file> --yes [--min-length N] [--preserve-names]` | Bulk-import a `.env`. By default names are lowercased and `_` becomes `-`. Use `--preserve-names` to keep the original spelling. Key naming rules still apply. Non-interactive imports require `--yes`. |
| `alice init` | Initialize an empty local vault |
| `alice rm <key\|glob>... --yes` | Remove one or more secrets (globs + multiple names; `--yes` when non-interactive). **Local delete, no server-side authz** — recover from an `anb-vault.sh` backup. |

### alice — human-only (TTY required)

Keep stdin, stdout and stderr attached to terminals. Piping, redirection and
command substitution fail. For `write`, enter text then press Ctrl-D on an
empty line, or pass placeholders via `--content`. New files use mode 0600.
Existing files retain their permissions. Prefer `template` for atomic replacement.

| Command | Description |
|---|---|
| `alice write <file> [--content C] [--quiet]` | Restore `<agent-vault:…>` placeholders (terminal input if no `--content`) |
| `alice template <src> <dst> [--mode 0600] [--owner u:g] [--reason R]` | Render `<src>`'s placeholders into `<dst>` (atomic; explicit mode/owner; decrypts only referenced keys). See "Templating". |
| `alice eth new` / `alice eth show --reveal-mnemonic` | Display mnemonic words. Address-only queries remain scriptable. |
| `alice get <key> --reveal [--reason R]` | Print the secret **value** — gated to a TTY (can't pipe/redirect). `--reason` logged in Bob's ALLOW line. |
| `alice shell [--env K=V]... [--reason R] [-- shell args...]` | Interactive sub-shell with `--env` injected; **no allowlist**, so TTY-only; sets `ALICE_SHELL=1`. See "Sub-shell". |

### alice — migration

| Command | Description |
|---|---|
| `alice rekey-status` | Per-K-version entry counts in vault.json (active and archived after policy check) |
| `alice rekey [--reason R]` | Force-migrate every vault entry to Bob's current K version |

### alice — setup

| Command | Description |
|---|---|
| `alice enroll --identity N --bob HOST:PORT --ca ca.crt [--server-name SAN]` | Generate keypair + CSR, install CA, save profile |
| `alice install-cert <client.crt> [--no-pair]` | Verify the 10-minute OOB pairing code embedded in the cert, then install it. `--no-pair` accepts certs signed without pairing. Code may also come from `$ANB_PAIR_CODE` instead of the prompt. |

Flags may appear before or after positional arguments.

---

## Generating passwords

`alice gen` prints fresh random passwords to stdout and supports pipes. `alice set <key> --generate` generates one and stores it
**without ever printing it**. Both take `--style` and `-l`; `gen` also takes `-n`.

| `--style`    | `-l` controls     | default | range |
|--------------|-------------------|--------:|-------|
| `apple`      | groups of 6 chars |       3 | 1–8   |
| `full`       | total characters  |      20 | 8–100 |
| `passphrase` | words             |       5 | 3–12  |
| `pin`        | digits            |       6 | 4–32  |

`-n` (gen only) prints that many candidates (1–10, default 1).

```sh
alice gen                            # apple style, 3 groups → Hub3vx-mzg5fc-9kqpw2
alice gen --style full -l 32 -n 3    # three 32-char passwords with symbols
alice gen --style passphrase -l 6    # tidy-Cobra-mellow-quartz-vivid-half-09
alice set stripe-key --generate --style full -l 24   # generate + store, never printed
```

- **`apple`** — Apple-style hyphenated alphanumeric, guaranteed lower/upper/digit.
- **`full`** — adds shell-safe symbols (`!#$%&*+-=?@^_~`), guaranteed all four classes.
- **`passphrase`** — EFF large wordlist, one word capitalized + a trailing number.
- **`pin`** — digits only.

All randomness comes from `crypto/rand`.

---

## Backup & restore

Use the current scripts and both current CLI binaries for recovery. The
paired backup includes Alice's revision counters and archived ciphertexts
and Bob's encrypted TOTP records, replay state and policy snapshots.
`bob list-keys --vault-dir DIR` checks Alice's key dependencies offline.
`bob totp policy validate` checks the referenced policy against authz.
The authenticated seal is verified when Bob unlocks. If status needs a
code, use offline restore and check interactively before resuming service.
A Bob restore over an existing TOTP configuration refuses a different
policy, roster or administration generation even with `--force`. Recover
such sets to a new directory with `--no-restart` and reconcile first.
Keep audit logs separately. Make new backups after enrollment, rotation
and reset. See [restore precautions](SECURITY.md#history-and-totp-trust-boundaries).

The first save upgrades a v1 vault to schema 38. TOTP management upgrades
the Bob envelope from schema 3 to 4. Older binaries reject the corresponding
new files. Never strip the version fields. Downgrade only by restoring an
isolated, verified pre-upgrade pair with matching keys and old binaries.
This discards later changes and TOTP protections. Reconcile them before
switching, or keep using the new binaries with a restored older snapshot.

`scripts/anb-vault.sh` is the full backup/restore tool for both sides' state.
It packs the *entire* state directory (minus volatile `*.log`/`*.pid`/`*.sock`/
`*.lock`), embeds a SHA-256 `MANIFEST.txt` for content-integrity, and encrypts
timestamped archives with [age](https://filippo.io/age). With `backup both`,
both state directories must exist and Alice's ciphertext key versions must be
present in Bob's envelope before the archives are published.

```
anb-vault.sh backup  <alice|bob|both> [-o DIR] [-r RECIP | -R FILE | -p] [-k N] [--armor]
                                [--upload REMOTE | --no-upload]
anb-vault.sh restore <alice|bob>  <file.age> [-d STATE_DIR] [-i IDENTITY] [--addr H:P]
                                 [--alice-dir DIR] [--ttl SEC] [--log FILE] [--no-restart] [--force]
anb-vault.sh decrypt <file.age> [-i IDENTITY]
anb-vault.sh verify  <file.age> [-i IDENTITY]
anb-vault.sh list    [-o DIR]
```

### Encryption: prefer an age recipient

The CA / mTLS private keys (`ca.key`, `server.key`, `client.key`) live as
**plaintext at rest** (0600), so the age layer is their *only* protection in a
backup. Treat the backup's age key like the CA key itself.

- **Recipient mode (recommended)** — `-r age1...` / `-R file` /
  `$ANB_AGE_RECIPIENT`. Only the **public** key is needed to back up, so it can
  sit in cron/env with no secret online; the **private** identity (needed only
  to restore) stays offline. No weak-passphrase risk.
- **Passphrase mode** — `-p` (TTY only). Simple, but security rides entirely on
  the passphrase.
- **Fail-closed** — with no recipient and no TTY (e.g. a misconfigured cron),
  the tool *refuses* rather than silently falling back to weak/no encryption.

```sh
# generate a backup keypair once; keep the identity file offline
age-keygen -o ~/anb-age-key.txt          # prints "Public key: age1..."

export ANB_AGE_RECIPIENT=age1...         # public key — safe in env/cron
anb-vault.sh backup both                 # → ~/anb-backups/anb-{alice,bob}-<UTC>.age, keeps newest 10
anb-vault.sh backup bob -k 30            # bob only, keep 30
anb-vault.sh list
scripts/anb-vault.sh verify "$archive" -i ~/anb-age-key.txt
```

Output goes to `${ANB_BACKUP_DIR:-~/anb-backups}` (mode 700), files are 0600,
named `anb-<side>-<UTCtimestamp>.age`. The script uses `rclone` to upload the
encrypted archives to the configured Google Drive folder `gdrive:macbookpro`.
Use `ANB_BACKUP_REMOTE` or `--upload REMOTE` to change the destination, or
`--no-upload` for local-only backups.

Retention keeps the newest 10 regular backups per side in each location.
Pass `-k 0` to disable pruning. Expired Google Drive backups go to Drive trash.
The script preserves `prerestore` snapshots and starts retention only after
all uploads succeed. An upload failure returns a nonzero status and preserves
the local archives.

### Decrypt a backup for inspection

`anb-vault.sh decrypt <file.age>` verifies the SHA-256 manifest and prints the
absolute path to a new private directory beside the archive. The extracted
state includes `MANIFEST.txt` with the file checksums and, for newer backups,
the age CLI version used for encryption. Use `-i IDENTITY` to override
`ANB_AGE_IDENTITY`. Use `restore` when you want to install state for Alice or Bob.

### Restore checks and rollback

1. Restore requires Bash, `jq`, both AnB CLIs, and OpenSSL with
   ML-DSA-65 support. It checks the archive integrity, role, required state
   files, and certificate chain before replacing state. For pre-v3.6 credentials,
   [reissue the mTLS certificates](#upgrade-an-existing-v350-vault) using the
   old state in a separate directory.
2. The script saves a `prerestore` archive when it has an age recipient or a
   terminal. It moves existing state to `<dir>.bak-<ts>` and moves it back if
   installing the verified directory fails.
3. When restarting Bob, the script checks the selected Alice profile's endpoint
   and key versions first and requires `alice status --json` to confirm a
   reachable, unlocked Bob after startup. A restart or health-check failure
   exits nonzero and reports the path to the previous state when available.

```sh
export ANB_AGE_IDENTITY=~/anb-age-key.txt        # private key, to decrypt

# Bob prompts for the master password on the terminal when restarting.

# bob: verify → snapshot current → stop daemon → swap → restart → alice status
scripts/anb-vault.sh restore bob "$archive"

# Install an offline copy into a fresh directory for inspection:
scripts/anb-vault.sh restore bob "$archive" -d /tmp/rt/bob --no-restart
```

`--addr` (default `127.0.0.1:8443`, or `$ANB_BOB_ADDR`) sets Bob's listener.
`--alice-dir` selects the Alice profile for the health check. Pass `--ttl` and
`--log` to preserve custom serve settings. `--no-restart` leaves Bob stopped
after restoration. `--force` skips the interactive confirmation.

> Restoring `bob` writes plaintext private keys to `<dir>.bak-<ts>`. Once you've
> confirmed `alice status` reports `unlocked`, delete those `.bak` dirs so
> plaintext key copies don't linger.

### Single-file backup

Run `scripts/backup_pass.sh` (or `scripts/backup_pass.sh backup`) to encrypt
`~/.ssh/xc_pass_key.keyx` with `ANB_AGE_RECIPIENT` and upload it to
`gdrive:macbookpro`. The script removes its local temporary archive on exit.
It retains the latest 10 remote versions across the current `.tar.age` and
legacy `.age` formats. Current archives contain the file and a `MANIFEST.txt`
with the age CLI version and UTC creation time.

To recover a downloaded archive, pass its local path to `restore`. It uses
`ANB_AGE_IDENTITY` or an explicit `-i IDENTITY`, accepts both formats, and
prints the full path to the recovered file (mode 0600) in a fresh private
directory beside the archive.

```sh
scripts/backup_pass.sh restore "$archive"
```

### Dotfiles backup

`scripts/dotfiles-backup.sh` backs up selected shell, Git, Claude and Codex
configuration and skills. Run `scan` to review the configured paths and
credential-pattern findings. The `backup` command also scans before packing.
It stores encrypted archives in `~/dotfiles-backups` and uploads them to
`gdrive:dotfiles-backup`, keeping seven versions in each location by default.
Use `-k N` to change retention, `--upload REMOTE` to choose another destination,
or `--no-upload` for a local backup. An upload failure leaves the local archive
available and emits a warning.

```sh
scripts/dotfiles-backup.sh backup
scripts/dotfiles-backup.sh list
scripts/dotfiles-backup.sh restore "$archive" -C ./restored-dotfiles
```

Set `archive` to the downloaded or local archive path before running a restore
example. Dotfiles restore creates a new directory containing the saved files
and `MANIFEST.txt`, which records the age CLI version and UTC creation time.

---

## Upgrading to v3.4.1 (AAD ciphertext binding)

> **Use `@v3.4.1`, not `@v3.4.0`.** The `v3.4.0` tag was moved after first
> publish, so the Go module cache/proxy may serve a stale build that lacks the
> AAD code while still printing `v3.4.0` from `bob version`. Such a build has no
> `migrate-aad` command and fails to decrypt a migrated vault. `v3.4.1` is the
> same code at a clean tag. If you already pulled a bad `v3.4.0`, run
> `go clean -modcache` (or build from source: `cd <repo> && go install ./cmd/...`).

v3.4.1 binds every secret's ciphertext to its key name via AES-GCM additional
authenticated data (AAD). Before, a ciphertext was a free-floating blob under
the master key, so anyone with vault **write** access could swap one entry's
ciphertext into another's slot (ciphertext substitution) without the key. Now
the wrong slot fails authentication.

This is a **strict, no-backward-compat** change: the runtime (`bob serve`) only
reads AAD-bound ciphertext. A vault written by v3.3.x (no AAD) must be migrated
**once per machine** before the new daemon can read it. The legacy no-AAD read
path lives **only** in the offline `bob migrate-aad` command — it is never
exposed over the mTLS oracle.

### One-time migration (run on every machine that has a vault)

Order matters — the strict daemon can't read the old vault until you migrate:

```bash
# 0. Back up the vault (migrate-aad also writes its own .pre-aad-* backup).
cp ~/.anb/alice/vault.json ~/vault.json.bak.$(date +%s)

# 1. Install v3.4.1 binaries (does NOT touch the vault or the running daemon).
#    The upstream repo is public, so `go install` works against the public
#    proxy + checksum DB with no extra setup. (Only if you maintain your OWN
#    fork as a *private* repo do you need to skip the public checksum DB:
#    `go env -w GOPRIVATE=github.com/<your-user>/*`.)
go install github.com/kaka-milan-22/AnB/v3/cmd/bob@v3.4.1 \
           github.com/kaka-milan-22/AnB/v3/cmd/alice@v3.4.1

# Confirm the binary actually has the AAD code (a stale build lacks this):
bob 2>&1 | grep -q migrate-aad && echo "AAD build OK" || echo "STALE — go clean -modcache"

# 2. Stop the old daemon, then migrate offline (prompts for the master password).
kill "$(cat ~/.anb/bob/bob.pid)"
bob migrate-aad            # defaults: bob ~/.anb/bob, vault ~/.anb/alice

# 3. Start the new (strict) daemon — it now reads the AAD-bound vault.
bob serve -D --addr 127.0.0.1:8443

# 4. Verify.
alice list                 # lists keys
alice get <some-key>       # metadata; or `alice exec`/`alice shell` to decrypt
```

> **For AI agents:** steps 2 and 3 (`bob migrate-aad`, `bob serve`) prompt for
> the master password on a TTY — these are the **human operator's** steps. An
> agent must leave these steps to the operator, and must **not** set
> `$ANB_BOB_PASSWORD` to work around the prompt (that would pull the master
> password into the agent's environment/context). Run non-interactively, both
> commands fail closed with `needs the master password: run on a TTY`. The agent
> can do step 0 (backup), step 1 (`go install`), and step 4 (verify).

`migrate-aad` is **idempotent** (re-running is a no-op once everything is
bound) and **fail-safe**: on any per-entry error it aborts *without writing* —
the original vault and the timestamped `.pre-aad-*` backup are intact.

**Roll back** by restoring the backup and reinstalling the previous tag:

```bash
cp ~/vault.json.bak.* ~/.anb/alice/vault.json   # or the .pre-aad-* file
go install github.com/kaka-milan-22/AnB/v3/cmd/bob@v3.3.12 \
           github.com/kaka-milan-22/AnB/v3/cmd/alice@v3.3.12
```

> Multi-machine note: each enrolled machine has its own `~/.anb/alice/vault.json`
> and must be migrated on its own (the secrets/ciphertext are local; only the
> master key lives with Bob). Migrate each box with the steps above.

---

## Master key rotation (v2.6+)

Both Master Key and password rotation rewrap TOTP state with the envelope.
Restart Bob after rotation. Run `alice rekey`, then `alice rekey-status`,
on **every** Alice, including offline copies. Both active and archived
ciphertexts count. Lazy rekey only migrates values actually read. Audit
compares each active and archived version with Bob’s current key, even
before the first lazy rekey. A zero count on one Alice says nothing about
the others. Bob cannot enumerate
remote vaults. Retire an old key only after verifying all dependencies
and preserving the matching encrypted envelope for historical backups.
A rekey changes neither the secret revision nor the revision timestamp.

Since v2.6 Bob stores the master key as a **versioned set** (`envelope.json`
schema v3 or v4 with TOTP) and `bob rotate-master-password` **also adds a fresh K version by
default**. Old vault.json ciphertext still decrypts (Bob can open any version
it holds); on the next alice access of an old-K entry, Bob also returns the
same plaintext re-sealed under the current K — alice writes it back to
vault.json transparently. This is the "lazy rewrap" model from AWS KMS /
Vault Transit, scoped down to a single self-hosted binary.

### Three knobs

| Command | Effect |
|---|---|
| `bob rotate-master-password` | New password + new K (default). Bumps `current`. Old K versions are re-wrapped under the new password and stay around until you `--finalize` them. |
| `bob rotate-master-password --keep-key` | v2.3 behavior — just change the password; no new K. |
| `bob rotate-master-key` | New K under the SAME password (no password change). Useful for hygiene rotation between password changes. |
| `bob rotate-master-key --finalize <id>` | Retire K_<id>. Refuses to retire `current`. Restart Bob to remove this version from the running daemon. |
| `bob list-keys` | List K versions + creation time + KDF params + which is current. No password needed. |
| `alice rekey-status` | Local count of vault.json entries by K version (run on every enrolled alice before `--finalize`). |
| `alice rekey` | Force-migrate every vault.json entry to the current K (otherwise it happens lazily on access). |

### Lazy vs. eager migration

- **Lazy** (default): alice reads `get`/`read`/`exec`/`template`/`shell` decrypt
  old-K entries on demand; Bob's response carries a `rewrappedPacked` field
  with the same plaintext under the current K, which alice writes back to
  `vault.json`. Over time the vault drifts to the current K with zero operator
  effort. Operator visibility via `alice rekey-status`.
- **Eager**: `alice rekey` decrypts every stored entry via `DecryptMany` and
  writes back all rewrapped values in a single `vault.json` `Save`. Used right
  before `--finalize` to confirm zero non-current entries.

### When to `--finalize`

Old K versions stay in `envelope.json` (re-wrapped under the current
password) until you explicitly retire them. There's no rush — they're
encrypted at rest. But two reasons to clean up:

1. **Hygiene** — every K version on disk is one more KDF target if an
   attacker steals `envelope.json` + the master password.
2. **Suspected leak** — if you think K_<id> was exposed (e.g. an attacker
   briefly had filesystem + memory access), `--finalize` removes Bob's
   ability to decrypt under that K. Attackers who already extracted the
   K bytes can still decrypt offline; what `--finalize` defends is Bob
   being used as a decrypt oracle going forward, plus any future
   `envelope.json` leak no longer containing K_<id>.

> ### When a secret leaks: revoke at the source first; rotate the key only if needed
>
> **Step 1 — always, and it has nothing to do with AnB:** invalidate the
> credential where it lives (regenerate the Telegram token in BotFather, rotate
> the DB password, revoke the API key in the provider's console). A leaked
> *value* is already out; no vault operation un-leaks it. Then `alice set <key>`
> the new value and restart whatever injects it at launch. **For an ordinary
> leak, you're done here — don't rotate the master key.**
>
> **Step 2 — only sometimes:** rotate + finalize the master key. This is the
> only *hard* revocation AnB has, but it defends a specific thing — **the old
> ciphertext**, not the leaked plaintext. `alice set` overwrites the entry but
> doesn't revoke the old blob: it's still valid under the same master key, and
> `vault.json` has no freshness marker, so anyone who can write that file (any
> process running as you) can roll an **old vault.json** back into place — from
> `.pre-aad-*`, a `*.bak.*`, Time Machine, git — and the old value is live
> again. (AAD binds a ciphertext to its *name*, not to being the *latest*.)
> After retirement and restart, this Bob can no longer decrypt entries under the retired version.
>
> **Do Step 2 when:**
> - the **master key or `envelope.json`** may have been exposed (a process had
>   Bob's memory/filesystem; you ran Bob on a machine you no longer trust);
> - you need the revocation to **survive a vault rollback** (your threat model
>   includes an attacker who can write old files into `~/.anb`);
> - **the local machine was compromised** — then also re-issue every upstream
>   credential (Step 1 for all of them);
> - **routine key hygiene** (e.g. quarterly), which also refreshes KDF cost.
>
> For a value that merely leaked, with normal trust, Step 2 is overkill — skip
> it. Rotation re-keys the **whole vault** (AnB has one master key), so it's a
> deliberate, vault-wide operation, not a per-secret one.
>
> The mechanism (order-sensitive — the restarts are not optional):
>
> ```sh
> bob rotate-master-key                                 # new current K (same password)
> # Restart Bob using its existing service manager configuration to load the new K.
> alice rekey                                           # migrate every entry onto it (per identity)
> alice rekey-status                                    # repeat for every vault; all must show zero on the old K
> bob rotate-master-key --finalize <old-id>             # retire this version from the active envelope
> # Restart the same service to drop the retired key from memory.
> ```
>
> Pass the restart command for the existing Bob service after `--`. For example,
> run `scripts/anb-revoke.sh -- systemctl --user restart anb-bob.service`
> in a terminal to rotate Bob, restart the daemon, and migrate and verify the
> selected vault. Substitute the deployed unit name or the corresponding launchd
> command. The service supplies its usual unlock mechanism, listen address, and
> idle TTL. Bob reads the password directly from the terminal. When automation
> supplies `ANB_BOB_PASSWORD`, only the rotation command receives it from
> the wrapper. Environment-based input can still be visible to same-user
> processes. The script retains all old keys and creates no backup.
> Run `alice rekey` and `alice rekey-status` on every remaining vault before
> manually finalizing a version and restarting Bob. If any vault is unaccounted
> for, keep its key available. Anyone with a historical envelope containing
> the retired key and the matching password can still decrypt old ciphertext,
> including from backups created by earlier versions of this script.

Routine workflow:

```sh
scripts/anb-vault.sh backup bob                       # 0. recovery snapshot (see Backup & restore)

bob rotate-master-password                            # 1. new pw + new K (default)
# ... or: bob rotate-master-key                       #    new K only, no pw change

bob list-keys                                         # 2. see what's there
alice rekey-status                                    # 3. see what's still on old K (per alice)
alice rekey                                           # 4. force-migrate this alice
# repeat on every enrolled alice if you have more than one identity

bob rotate-master-key --finalize 1                    # 5. retire K_1 (NOT current)
# Restart Bob with its original service manager configuration to drop K_1 from memory.
```

### Inputs (same env-var convention as the rest of bob)

| Field | Env var (for automation) | Interactive default |
|---|---|---|
| Current password (rotate-pw, rotate-key, --finalize) | `$ANB_BOB_PASSWORD` | `Current master password:` / `Master password:` |
| New password (rotate-master-password only) | `$ANB_BOB_NEW_PASSWORD` | `New master password:` (entered twice) |
| Bypass `--finalize` confirm | `--yes` flag | interactive `Type 'yes' to confirm:` |

### Atomic failure modes

Every rotation/finalize is atomic at the disk level: if any unwrap fails
(wrong password, malformed envelope, bad K_id), `envelope.json` is
byte-for-byte unchanged.

### Bonus: free KDF cost refresh

Every wrapped K carries its own Argon2id salt + params (`m`, `t`, `p`).
Every rotation re-randomizes the salt and picks up the current
`crypto.DefaultParams()`, so if the project ever bumps the KDF cost
the next rotation transparently upgrades the new K to it. Old K versions
keep their original params — useful as historical record but also another
reason to `--finalize` eventually.

---

## Audit clarity (`--reason`, allowlist `label`)

Bob's audit log (whatever sink it points at — stderr in the foreground, the
`-D` log file in daemon mode) records every authorized access. Two v2.4 fields
make that log answer **why**, not just *who/when/what*:

- **`alice get <key> --reveal --reason "<why>"`** and
  **`alice exec --reason "<why>" -- …`** add a free-text reason that Bob logs
  in the ALLOW line as `reason="..."`.
- **Allowlist entries may carry `"label": "<short-name>"`** —
  purely operator metadata (it doesn't participate in matching). When a
  labeled entry runs without an explicit `--reason`, alice automatically uses
  `[<label>]` as the audit reason, so blessed agent paths get free attribution.

```sh
alice get reminder-bot-token --reveal --reason "rotating reminder bot creds"

# allowlist entry with "label": "n9e-login":
alice exec --env N9E_USER='<agent-vault:n9euser>' \
           --env N9E_PASSWORD='<agent-vault:n9epassword>' \
           -- /Users/.../node /Users/.../n9e-auth.js
```

**Important: `--reason` is audit-only, not an authorization input.** A
compromised agent can forge any reason it wants. The value is for the
*operator* reading the log: anomalous reasons (or expected ones missing) are
the signal. AnB never gates access on reason content.

See "Audit log format" below for the JSON shape these calls produce in
`bob.log`.

---

## Audit log format (v2.5+, JSON one-event-per-line, **breaking from v2.4**)

Every bob log line is a self-contained JSON object — no `audit ` prefix, no
`log.LstdFlags` timestamp prefix, the timestamp lives **inside** the payload
as RFC3339Nano `ts`. Designed for Loki / n9e blackbox / Grafana / jq.

Pre-v2.5 consumers that grepped `ALLOW`/`DENY` lines need to switch to JSON
parsing; this is the v2.5 breaking change.

### Event kinds

| `kind` | Fields |
|---|---|
| `ALLOW` | `identity`, `op`, `keys` (array), `reason` (operator-supplied, omitted when empty) |
| `DENY` | `identity`, `op`, `key`, `cause` (e.g. `"unauthorized"`) |
| `RATELIMIT` | `identity`, `op`, `cause: "limit-exceeded"` |
| `KEY_REWRAP` | `identity`, `op`, `key` (or `keys` for `decryptMany`), `count` — lazy K migration happened (v2.6+) |
| `HANDSHAKE_FAIL` | `remote`, `err` |
| `DROP` | `identity`, `cause` (e.g. `"request-too-large"`) |
| `PANIC` | `err`, `stack` |
| `SERVING` | `addr`, `dir` |
| `SHUTDOWN` | — |
| `AUTOLOCK` | `msg` |
| `WARN_ALLOW_ALL` | `msg` |

### `jq` cookbook

```sh
LOG=~/.anb/bob/bob.log

# the most recent ALLOW with a reason
jq -c 'select(.kind=="ALLOW" and .reason)' "$LOG" | tail -1

# top 10 identities by decrypt count today
jq -c 'select(.kind=="ALLOW" and (.op|test("^decrypt"))) | .identity' "$LOG" |
  sort | uniq -c | sort -rn | head

# rate-limit events in the last hour
jq -c --argjson cutoff "$(date -u -v-1H +%s)" \
  'select(.kind=="RATELIMIT") | select((.ts | fromdate) > $cutoff)' "$LOG"

# anything that mentions a specific vault key
jq -c 'select((.keys // [.key] // []) | index("stripe-key"))' "$LOG"
```

---

## Rate limiting (v2.5+)

Bob caps each identity's decrypt-class requests (`decrypt` + `decryptMany`).
Default is **100 ops/minute** (built-in); operators can override per identity
in `authz.json`. Encrypt and Status are not rate limited.

```json
{
  "rules":       { "alice-laptop": ["*"], "agent-ci": ["ci-"] },
  "rate_limits": {
    "default":      100,
    "alice-laptop": 500,
    "agent-ci":     20
  }
}
```

Resolution: `rate_limits[<identity>]` > `rate_limits.default` > built-in `100`.
A bucket starts full and refills at `cap/60` tokens/second. Exhausting the
bucket returns a `rate-limit` response code and emits a `RATELIMIT` audit
event; bucket state lives in memory and resets on bob restart.

Use this to bound the blast radius of a runaway agent without taking the
service down. For interactive operators, 100/min is generous; CI / agent
identities are good candidates for tighter caps.

---

## Templating (`alice template`)

`alice template <src> <dst> [--mode 0600] [--owner u:g] [--reason R]` renders a
source file's `<agent-vault:k>` placeholders into a destination file with
explicit permissions. Atomic write (tmp + rename), default mode `0600`. The
deploy-style sibling of `alice write` (which is stdin-driven).

```sh
cat > /tmp/myapp.tpl <<'EOF'
DB_URL=postgres://app:<agent-vault:db-password>@host/myapp
API_TOKEN=<agent-vault:api-token>
EOF

alice template /tmp/myapp.tpl /etc/myapp/env --mode 0640 --owner myapp:myapp \
  --reason "deploy myapp"
# ✓ Rendered /tmp/myapp.tpl → /etc/myapp/env (2 placeholders restored, mode 0640)
```

`--owner` typically requires root. Human-only (TTY required) — writes
plaintext secrets to disk.

---

## Sub-shell (`alice shell`)

`alice shell [--env K=V]... [--reason R] [-- shell-cmd args...]` spawns an
interactive sub-shell with `--env` values (placeholder-restored) injected,
plus `ALICE_SHELL=1` so your rc files can change PS1 to mark the session.
Human-only (stdin, stdout and stderr must all be terminals). No allowlist applies.

```sh
alice shell --env GH_TOKEN='<agent-vault:gh-pat>'
# → shell /bin/zsh with env=[GH_TOKEN] (set ALICE_SHELL=1)
$ echo $ALICE_SHELL
1
$ gh api user
…
```

The operator is responsible for all child commands. A PTY can satisfy the checks. Audit reason defaults to `[shell]` when `--reason` isn't given.

---

## Choosing between `alice exec`, `alice shell`, and `alice get`

Choose the path based on whether you need automation, an interactive session or visual inspection.

| Path | Who | Review gate | When to reach for it |
|---|---|---|---|
| **`alice exec --env KEY=<agent-vault:k> -- cmd args...`** | Agent **or** operator; non-TTY OK | **Allowlist** — Go RE2 regex per line in `exec-allowlist.rules`; first-miss prompts on TTY, hard-denies otherwise | Scripts, agents, CI, cron — anything that runs without a human at the keyboard. The allowlist is the only thing reviewing argv when no human is. |
| **`alice shell --env KEY=<agent-vault:k>`** | Operator only | **TTY on all three streams** | Interactive batch work: encrypting a folder of files, running 50 `kubectl` calls with a token, an afternoon of `gh` API exploration. One bless, many commands, env evaporates on `exit`. |
| **`alice get <name> --reveal`** | Operator only | **TTY on all three streams** | Inspect a value on the terminal. Use allowlisted exec for automation. |

### Why the allowlist isn't a universal answer

`alice exec`'s strict per-invocation matching is **deliberately inconvenient
for repeated operator work**. It's calibrated for the threat model where an
agent under prompt-injection crafts a malicious invocation — there, every
review pass matters. For an operator at the keyboard running the same shape
of command 50 times in a row, that calibration is wrong: the operator audits
the command shape once (mentally), and asking them to type `yes` 50 times
trains them into reflex-yes. Reach for `alice shell` instead — bless the env
injection once for the session, then iterate freely.

### Concrete examples

```sh
# Batch encryption with encipherr — operator iterating over many files.
# Wrong: alice exec each time (allowlist prompts per file or needs a strict entry per file).
# Right: alice shell once, then unlimited encipherr invocations in the session.
alice shell --env 'ENCIPHERR_KEY=<agent-vault:encipherr-key>'
$ encipherr encrypt file ~/photos/2026-05.tar
$ encipherr encrypt file ~/docs/q2-report.pdf
$ encipherr decrypt file ~/backup/old.enc
$ exit
```

```sh
# Operator inspection only
alice get encipherr-key --reveal
```

```sh
# Agent-driven workflow (cron, CI, Claude Code Bash tool, etc.) — alice exec
# with allowlist. Non-TTY callers structurally can't reach the prompt.
alice exec --env 'GH_TOKEN=<agent-vault:gh-pat>' \
  -- /opt/homebrew/bin/gh api user
# First call: deny + TTY prompt (if you happen to be at one). After yes,
# /Users/you/.anb/alice/exec-allowlist.rules holds a literal-regex entry and
# the agent path runs without further interaction.
```

### A pitfall to avoid

Review allowlist prompts individually. Operators may use `alice shell` for interactive work. Never automate approvals or use a PTY to work around a refusal.

---

## Allowlist rules format

`alice exec` consults `~/.anb/alice/exec-allowlist.rules` to decide
whether to inject vault secrets into a given child invocation.

Each non-comment rule has up to four tab-separated fields.

    <regex>	<env-csv>	#<label>	<scope-csv>

Alice shell-escapes the absolute command and each argument, joins them
with spaces and anchors the RE2 pattern at both ends. It uses the first rule
matching the surface, argv and env. Scope defaults to `cli`. Only explicit
`mcp` or `cli,mcp` rules apply to `--surface mcp`. Keep the surface, state
directory, working directory and identity under the trusted launcher's control.

| Env column | Permission |
|---|---|
| empty | No `--env` flags |
| `GH_TOKEN=gh-pat` | Exactly `--env 'GH_TOKEN=<agent-vault:gh-pat>'`. The `default.gh-pat` alias resolves to the same key. |
| `USER=ci.user,PASS=ci.pass` | Both bindings required, in either order |
| `NAME` or `NAME,OTHER` | Any subset of those names with literal values only |
| `*` | Any literal env name. Avoid this even for commands without vault access. |

Review old rules with the new `alice allowlist-check` before rollout. Bare names and
`*` can no longer authorize vault references. Bind the specific key for each
approved env. Each secret must be one whole placeholder. Duplicate names,
literal overrides alongside secrets and composite templates are rejected.
For a DSN, vault the complete value. The child inherits no parent environment,
including `HOME`, `PATH`, proxy and tool configuration. Test the target program
under these conditions before rollout. Restrict token permissions and use a
trusted executable with fixed arguments. Child output is still unfiltered.

**Authoring rules:**

`alice exec --show-match-string -- /path/to/cmd args...` prints the
exact canonical string your regex must match. Build your regex from
that string with `^…$`-bounded patterns.

**Example file:**

```text
# Fixed operation, least-privilege token
^/opt/homebrew/bin/gh api user$	GH_TOKEN=gh-pat	# gh profile	cli,mcp

# Fixed login script with two required keys
^/usr/bin/node /Users/me/work/n9e-login\.js$	N9E_USER=n9euser,N9E_PASSWORD=n9epassword	# n9e login
```

**Auto-bless:**

On the CLI surface, when no rule matches and both stdin and stderr are
TTYs, Alice prompts for approval. MCP never offers this prompt.

    Append this entry to exec-allowlist.rules? Type 'yes' to confirm [y/N]:

On `yes`, Alice appends a CLI-only rule with literal argv and canonical
key bindings. For literal-only requests it stores the names and omits
their values. Review the rule and rerun the command to execute it.

**Migration from v2.x:** On first run of v3.0+ alice, an existing
`exec-allowlist.json` is converted to `exec-allowlist.rules`
in place. The original is renamed `exec-allowlist.json.bak`. Migrated
names authorize literals only. Review and add key bindings manually.

### Linting your allowlist

`alice allowlist-check` (v3.1+) runs heuristic checks over your rules
file and reports operator footguns:

```text
$ alice allowlist-check
Checking /Users/you/.anb/alice/exec-allowlist.rules
4 rules loaded, 3 findings.

🚨 line 3: script-host (DANGER)
  ^/bin/sh -c .+$	*	# debug shell
  Hint: remove this rule, OR allowlist a specific script file path (e.g. ^/bin/sh /Users/me/safe.sh$	KEY) instead of '-c'.

⚠ line 7: env-wildcard (WARNING)
  ^/usr/bin/curl .+$	*	# debug curl
  Hint: list specific literal names. For vault access bind NAME=key in a separate rule

ℹ line 12: no-label (INFO)
  ^/usr/bin/cat .+$
  Hint: add `\t# <label>` as third column for audit attribution.

Summary: 4 rules, 1 danger, 1 warnings, 1 info
```

**Severities:**

| Level | When | Exit code (default) | Exit code (`--strict`) |
|---|---|---|---|
| `DANGER` | regex matches everything, or covers a script-host with arbitrary `-c` argument | 1 | 1 |
| `WARNING` | env column is `*`, or regex has unescaped `.` in a path component | 0 | 2 |
| `INFO` | missing `# label` or literal-only env names | 0 | 0 |

Plus parse errors (lines that fail `aclrules.Parse`) always exit 1.

**Flags:**

- `--file PATH` — check a specific file (useful for testing candidate rules before committing)
- `--strict` — exit non-zero on WARNINGs too (suitable for CI / pre-commit hooks)

**When to run:** before adding a hand-written rule, before a release, or in a pre-commit hook on the same machine that holds the rules file. Linting reads local rules after the command policy check, without decrypting secrets.

---

## Configuration

| Env var | Default | Purpose |
|---|---|---|
| `ANB_BOB_DIR` | `~/.anb/bob` | Bob's state directory |
| `ANB_ALICE_DIR` | `~/.anb/alice` | Alice's state directory |
| `ANB_BOB_PASSWORD` | _(prompt)_ | Master password for `bob init`/`serve` (automation; otherwise prompted on a TTY) |
| `ANB_PAIR_CODE` | _(prompt)_ | 8-digit pairing code for `alice install-cert` (automation; otherwise prompted on a TTY) |

`--dir` overrides the state directory on any command.

### Authorization (`authz.json` in Bob's dir)

```json
{
  "rules": {
    "alice-laptop": ["*"],
    "agent-ci":     ["ci-", "deploy-"]
  }
}
```

Run `bob check-authz --dir DIR` to validate a policy without unlocking Bob.
The restore script uses the same check. `rules` is a required object mapping
nonblank client certificate CommonNames to arrays of key prefixes. An empty
array denies all. `ci-` matches only the default namespace, `stage.` covers
one namespace and `*` covers all. Empty strings, `null` entries and malformed
prefixes stop startup even with `--insecure-allow-all`.

**If `authz.json` is absent, `bob serve` refuses to start** by default.
For local development, `bob serve --insecure-allow-all` or
`ANB_BOB_ALLOW_ALL=1` enables allow-all and logs `WARN_ALLOW_ALL` at startup.

---

## Remote deployment

Bob is designed to run anywhere reachable. For a remote/cloud Bob:

1. `bob init --host bob.example.com` so the server cert SAN matches.
2. `bob serve --addr :8443` behind your firewall / VPN.
3. Each Alice enrolls with `--bob bob.example.com:8443 --server-name bob.example.com`.

Because trust comes entirely from the private CA, you don't need public DNS or
ACME. Running Bob over a private overlay (e.g. WireGuard/Tailscale) adds an
encrypted, node-authenticated transport beneath the application-layer mTLS.

---

## Testing

```sh
go test ./...        # unit + library-level e2e over real loopback mTLS
go vet ./...
go test -race ./...
gofmt -l .
```

`e2e/full_test.go` exercises the whole stack (set → read/redact → write/restore,
locked refusal) against a real Bob over mTLS. `e2e/export_test.go` covers PTYs, partial redirection, untouched files and zero connections to a mock Bob on denial.

---

## Status & roadmap

v2 is functional. Not yet implemented (planned):

- Bob master key sealed to a TPM / cloud KMS for unattended restart (v2 still
  unlocks with an operator master password).
- Alice's client key on hardware (PKCS#11 / Secure Enclave).
- Certificate revocation lists / short-lived client certs.
- `alice exec` allowlist patterns: wildcards / regex / args-prefix matching
  (v2 is strict byte-for-byte; per-entry patterns are a future iteration).

---

## License

MIT — see [LICENSE](LICENSE).
