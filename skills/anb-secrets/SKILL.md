---
name: anb-secrets
description: Use for AnB Alice v4 server-authorized Agent capabilities, v3.7 compatibility, scoped metadata, secret creation and credential use. Always check the installed CLI version.
---

# AnB secrets for agents

Run `alice version` first. Match instructions to the installed major version.
Never change profiles to obtain additional rights. Never access the Bob state,
operator credentials or a Human profile. Never create a PTY to bypass controls.

## v4 — capability requests

Use the shared `agent` profile (maps to `agent-default`) unless the operator
provisioned a dedicated profile. This works with any shell tool.

```sh
alice --profile agent identity current
alice --profile agent policy check
alice --profile agent list
alice --profile agent get dev.github-token
alice --profile agent exec --operation github-read
```

The service enforces namespace, prefix, operation, executor and request budget.
Metadata and audit are scoped. Create with `alice set dev.scratch-test --generate`
only if authorized. Never supply secret values in arguments. A ticket needs
independent operator review. Stop on denial or OUTCOME_UNKNOWN. Never attempt
decryption, rendering, plaintext access, policy changes, automatic approvals,
credential enrollment or v3 fallback. A PTY is no proof of human presence.

## v3.7 only — legacy CLI

The following commands apply exclusively to v3.7 deployments. Never use this
section as a fallback for a rejected v4 operation.

## Agent-safe use

Keep values out of prompts, logs and files. Use `<agent-vault:KEY>` only with
an approved `alice exec` consumer. The child inherits stdout and stderr.
Check that it will not echo credentials. Bob authorizes requests by identity.

**Read / inspect (no writes):**
| Command | Use it to |
|---|---|
| `alice list [-l] [--json] [glob]` | See which secret names exist (no values). `-l` adds length / strength / master-key-version columns; `--json` includes those fields; a glob (e.g. `'kfk-*'`) filters names. |
| `alice has KEY... [--json]` | Check specific keys exist. |
| `alice get KEY [--json]` | Show a secret's **metadata** (no value): desc, set + last-updated time, master-key version, exact length, strength estimate (`⚠ weak` flagged). `--json` for machine parsing. |
| `alice audit [--strict] [--ignore G,…]` | Local hygiene scan over stored metadata (no values): flags weak secrets, entries lagging the newest master-key version, and entries missing metadata. `--strict` exits non-zero on any finding (CI); `--ignore` drops matching globs (e.g. `'*user*'`). |
| `alice status` | Check bob is reachable + unlocked. |
| `alice read FILE` | Read a file with secrets masked to placeholders. |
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
| `alice import FILE --yes` | Bulk-import a `.env`. `--yes` required when non-interactive. |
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

- The operator blesses an allowlist rule for that absolute path once
  (default-deny); `--show-match-string` prints the exact pattern to add.
- Store the key once (human, or non-TTY via `--stdin`):
  `encipherr genkey | alice set encipherr-key --stdin`.
- Only use trusted tools and arguments that keep the key out of their output.

## Important notes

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
