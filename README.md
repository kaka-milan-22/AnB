# AnB v4.0.0-rc.1

Human controls secrets. Agents consume authorized capabilities. Bob enforces policy.

**Evaluation branch.** Use a fresh trust domain and synthetic credentials for acceptance.
The [v3.7 manual](https://github.com/kaka-milan-22/AnB/blob/v3.7.0/README.md)
still applies to installed v3 clients. Do not point v4 at their state directory.

Bob owns the authoritative encrypted vault. Alice selects a profile and requests a
named operation over mTLS. A verified certificate, matching server-side pins and the
current policy determine access. A service on a second machine is optional.
On one Mac, run Bob under a separate non-login service account with administrator-controlled
executables. Keep the operator and all agents in the usual interactive account.
[Read the deployment assumptions before enrollment](SECURITY.md).

## Operator guide

| Task | Reference |
|---|---|
| Understand threats and roles | [ADR and matrix](docs/v4/ADR-001.md) · [Architecture](docs/Architecture.html) |
| Bring up the service or migrate from v3 | [Migration, identity management and recovery](docs/v4/operations.md) |
| Configure scope, protocol and approval | [Configuration reference](docs/v4/configuration.md) |
| Connect CLI agents or automation | [Agent integration](docs/v4/agents.md) · [Skill](skills/anb-secrets/SKILL.md) |
| Verify hardware and service boundaries | [RC acceptance](docs/v4/acceptance.md) |

## Build

Go 1.27.5 or newer. Native macOS arm64 Alice also needs CGO and the Apple SDK.
A local development build is suitable for Agent tests. The default hardware provider needs a
properly signed client with a dedicated Data Protection Keychain access group.
An [opt-in CryptoKit build](docs/v4/cryptokit.md) supports isolated Touch ID
tests with device-bound sealed keys on Apple Silicon.

```sh
go mod verify
go vet ./...
go test ./...
go test -race ./...
go run golang.org/x/vuln/cmd/govulncheck@v1.10.0 -test ./...
go build -o ./bin/ ./cmd/...
```

## After registration

```sh
export ANB_PROFILE=agent
alice identity current
alice policy check
alice list
alice get dev.github-token
alice exec --operation github-read
alice set dev.scratch-test --generate
```

The default shared profile is `agent-default`. Use `alice --profile ci status`
for a dedicated enrollment. `github-read` checks repository access and only
returns a status. It never returns the repository body. A brokered invocation
returns a ticket that a human can review with `alice --profile human approve TICKET`.

```sh
alice --profile human doctor
alice --profile human get dev.github-token --reveal
```

A human reveal requires a terminal, a hardware-authenticated connection and a
separate approval. The signed client displays the value in a local window.
Plaintext files, local commands and value-dependent redaction require a separate
isolated operator endpoint and explicit server permission.
There is no agent-accessible raw decryption operation.

## Compatibility

The Go module path is `github.com/kaka-milan-22/AnB/v4`. Production v4 paths have
no v3 RPC fallback. Historical command implementations and the v3 protocol remain
for regression tests. Only the v3 regression harness uses `-tags anb_v3_test`.
Do not distribute binaries built with that tag. The old backup and rotation
scripts target the v3 layout and cannot recover a complete v4 service.
See [breaking changes](CHANGELOG.md).
