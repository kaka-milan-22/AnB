---
name: anb-secrets
description: Use when an AI agent needs to work with secrets kept in AnB / alice (the agent-vault successor) — running a command that needs an API token / DB password / kubeconfig, writing or rendering a config file that embeds secrets, auditing a file for leaked secrets, storing or rotating a secret, checking what exists, or auditing secret hygiene (weak / stale-master-key / missing-metadata entries). Keywords: alice, AnB, agent-vault, secret, vault, <agent-vault:key> placeholder, exec allowlist, mTLS KMS, ANB_BOB, alice audit, list -l, backfill-meta, secret strength, weak secret, master-key version.
---

# AnB secrets (alice) for agents

## Agent-safe use

On v3.8, `alice history KEY --json` returns metadata only. Archived
`<agent-vault:HISTORY:KEY:N>` markers never resolve. Use active bindings
only. Changing a value normally retains ten older encrypted revisions.
Online deletion and pruning cannot erase backups or revoke provider tokens.

Bob decides the per-identity TOTP policy. Default exec stays unattended.
If a command requests a code, stop and leave it to the human operator on
a trusted terminal. Never request a code, seed or QR in chat, drive a PTY
to enter one, change policy, or try another identity. Rollback and prune
need explicit operator direction. A rollback creates a new revision.
Never treat these protections as a sandbox for a client certificate.

Keep values out of prompts, logs and files. Use `<agent-vault:KEY>` only with
an approved `alice exec` consumer. The child inherits stdout and stderr.
Check that it will not echo credentials. Bob authorizes requests by identity.

In v3.8.1, keys and namespaces accept uppercase letters and internal
underscores. Copy the exact spelling into placeholders and exec bindings.
`api_key`, `API_KEY`, `apiKey` and `api-key` are distinct keys.

**Read / inspect (no writes):**
| Command | Use it to |
|---|---|
| `alice list [-l] [--json] [glob]` | See which secret names exist (no values). `-l` adds length / strength / master-key-version columns; `--json` includes those fields; a glob (e.g. `'kfk-*'`) filters names. |
| `alice has KEY... [--json]` | Check specific keys exist. |
| `alice get KEY [--json]` | Show a secret's **metadata** (no value): desc, set + last-updated time, master-key version, exact length, strength estimate (`⚠ weak` flagged). `--json` for machine parsing. |
| `alice audit [--strict] [--ignore G,…]` | Local hygiene scan over stored metadata (no values): flags weak secrets, active and archived entries using a different master key from Bob’s current version, and entries missing metadata. `--strict` exits non-zero on any finding (CI); `--ignore` drops matching globs (e.g. `'*user*'`). |
| `alice status` | Check bob is reachable + unlocked. |
| `alice read FILE` | Mask exact values and suspected tokens in authorized files. Detection is best effort. Prefer `scan` for unfamiliar formats. |
| `alice scan FILE [--json]` | Audit a file for vaulted + suspected-unvaulted secrets (output is redacted — line numbers + key names, no values). |

**Inject into an allowlisted child**
| Command | Use it to |
|---|---|
| `alice exec [--env K='<agent-vault:KEY>']... -- CMD ARGS` | Run a command with secrets injected as env vars. Allowlist-gated (see below). |

**Write the vault (authorized by Bob's per-identity authz):**
| Command | Use it to |
|---|---|
| `alice set KEY (--from-env V \| --stdin \| --generate) [--force]` | Store/rotate a secret. **Non-TTY requires a value source flag** (you can't be prompted). `--force` to overwrite. |
| `alice gen [--style apple\|full\|passphrase\|pin\|aes256] [-l N]` | Generate random password(s) to stdout (no vault access). |
| `alice import FILE --yes [--preserve-names]` | By default `API_KEY` becomes `api-key`. Use `--preserve-names` to retain case and underscores. Non-interactive imports require `--yes`. |
| `alice init` | Initialize an empty vault. |
| `alice desc KEY [text] [--clear]` | Show/set/clear a secret's description. Pure local metadata — no Bob, no decryption, value untouched. |
| `alice rm KEY\|glob... --yes` | Remove one or more secrets (globs + multiple names; e.g. `alice rm 'tmp-*' old --yes`). `--yes` required when non-interactive. See caveat below. |
| `alice backfill-meta [--reason R]` | Populate length/strength/master-key-version for secrets stored before those fields existed. Decrypts each entry only to **measure** it (value never printed); leaves set/updated times untouched; applies any lazy rewrap. Idempotent. Needs Bob + decrypt authz on every key. |

## Human-only exports (v3.7.0 breaking change)

Leave `alice template`, `alice write` (including `--content`), `alice get --reveal`,
`alice shell`, `alice eth new` and `alice eth show --reveal-mnemonic` to the operator.
All require TTYs on stdin, stdout and stderr. This is Defense in Depth against
non-interactive misuse. A PTY can pass and does not prove human identity.
Never allocate a PTY to bypass these checks or automate approvals.

## Recommended scenarios

1. **Run anything needing a secret** — `alice exec --env PGPASSWORD='<agent-vault:pg-prod>' -- /usr/bin/psql ...` (cmd must be an absolute path; allowlist-gated).
2. **Prepare a config** — save placeholders only. Ask an operator to run `alice template <src> <dst>` interactively. Replace automated file rendering with allowlisted `alice exec` where the consumer supports environment variables.
3. **Audit before committing** — `alice scan FILE` to catch leaked/hardcoded secrets; replace hits with `<agent-vault:KEY>` placeholders.
4. **Store / rotate** — `alice gen --style aes256 | alice set new-key --stdin --force`, or `alice set token --from-env CI_TOKEN`.
5. **Plan** — `alice list` + `alice status` before wiring anything.
6. **Audit hygiene** — `alice audit` to spot weak / stale-master-key / metadata-missing secrets; then `alice backfill-meta` for any missing metadata and ask the operator to run `alice rekey` for stale-master-key entries. (Username-type entries flagged "weak" are usually fine — they aren't passwords.)

## Pattern: drive an external crypto tool with a vault-held key

A symmetric key can live in the vault and be injected via `alice exec` into any
CLI that reads its key from the environment — the tool encrypts/decrypts while
the key's plaintext never enters your context. Works for `encipherr`, an `age`
passphrase, `openssl`, `gpg --batch`, etc.

Example — **encipherr** (an AES CLI; its key stored once as `encipherr-key`):
```sh
EC=$(command -v encipherr)   # alice exec needs an ABSOLUTE path; this expands to one
alice exec --env ENCIPHERR_KEY='<agent-vault:encipherr-key>' -- "$EC" encrypt file data.txt -o data.enc
alice exec --env ENCIPHERR_KEY='<agent-vault:encipherr-key>' -- "$EC" decrypt file data.enc -o data.txt
```

- The operator approves the exact argv and binds `ENCIPHERR_KEY=encipherr-key`
  in the env column. Bare names and `*` allow literals only. The child
  gets only explicit env entries. Each secret requires one whole placeholder.
  Never mix literals and vault references or repeat env names.
- Store the key once (human, or non-TTY via `--stdin`):
  `encipherr genkey | alice set encipherr-key --stdin`.
- Only use trusted tools and arguments that keep the key out of their output.

## Important notes

- `read`, `redact` and `scan` require a readable, initialized vault. Report missing or unreadable state to the operator. Never initialize a replacement to bypass a refusal.

- **`set` non-TTY needs a value source**: one of `--from-env`, `--stdin`, `--generate`. Without it (and no TTY) it errors — you can't be prompted for a value.
- **`rm`/`import` need `--yes`** when non-interactive (fail-closed otherwise).
- **`rm` has no server-side authz** — it deletes the local ciphertext entry and never contacts Bob, so Bob's per-identity authz can't gate it. Deletion is recoverable from an `anb-vault.sh` backup, but be deliberate: don't `rm --yes` keys you don't own.
- **Writes (`set`/`import`) ARE authorized by Bob** per-identity (the encrypt op checks which key prefixes your identity may write). An allowlist/authz error on `set` means your identity isn't authorized for that key — tell the human.
- **exec is default-deny**: the operator must pre-bless a regex rule in `~/.anb/alice/exec-allowlist.rules`. If `exec` is denied, stop retrying — tell the human the exact command + env keys you need (`--show-match-string` prints the pattern). cmd must be an absolute path.
- Never print a resolved secret to stdout/logs; keep it in the placeholder.

## Setup state (when nothing works)

If every command errors, alice may not be enrolled or bob may be down — run
`alice status`. Enrollment and `bob serve` are operator tasks; see the AnB README.

One newer failure mode (v3.3.11+): **`bob serve` fails closed when `authz.json`
is missing** — an unconfigured Bob refuses to start rather than silently running
allow-all. So "cannot reach Bob" can mean the operator's daemon never came up
for lack of an `authz.json`. That's an operator fix (create `authz.json`, or run
`bob serve --insecure-allow-all` for local/dev) — surface it to the human, don't
retry.
