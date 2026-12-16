# AnB

**Keep your secrets hidden from AI agents.**

[![Release](https://img.shields.io/github/v/release/kaka-milan-22/AnB)](https://github.com/kaka-milan-22/AnB/releases/latest)
[![Security verification](https://github.com/kaka-milan-22/AnB/actions/workflows/security.yml/badge.svg?branch=main)](https://github.com/kaka-milan-22/AnB/actions/workflows/security.yml)
[![Go](https://img.shields.io/github/go-mod/go-version/kaka-milan-22/AnB)](go.mod)
[![MIT](https://img.shields.io/github/license/kaka-milan-22/AnB)](LICENSE)

AnB is a local-first secret management and authorization system. Alice is the CLI. Bob holds the authoritative encrypted vault, authenticates each client and enforces policy. An agent can ask Bob to check access to a specific GitHub repository without receiving the token.

## Features

| Capability | Implementation |
|---|---|
| Server-side authorization | Pinned client identities, scoped grants, rate limits, revocation and structured audit events |
| Hardware-backed approval | Two Secure Enclave keys, a native macOS review window and per-operation signatures |
| Automation | Shared or dedicated agent certificates, metadata queries, create-only writes and fixed-purpose execution |
| Deployment | Local service account, Docker or remote Linux host. No mandatory cloud service or product-specific MCP server |
| Recovery | Consistent Docker snapshots, encrypted offline archives and optional rclone uploads |

## Why AnB

A shell can read files, capture output and start another client. A local allowlist or terminal check cannot enforce a secret boundary against that shell. In v4, Bob checks the certificate and the requested operation before touching a secret. Keep the service, policy and administrator credentials outside the agent's control.

## Architecture

```mermaid
flowchart LR
  H[Human on Mac] --> T[Secure Enclave TLS key]
  H --> A[Secure Enclave approval key]
  T --> C[Alice]
  A --> C
  C -->|mTLS and signed proof| B
  G[Agents and CI] -->|Restricted mTLS| B
  subgraph Trusted service
    B[Bob] --> I[Identity registry and rate limits]
    B --> P[Policy and challenge verification]
    B --> V[Authoritative vault]
    B --> E[Trusted executor]
    B --> L[Audit events]
  end
```

## How it works

One connection carries one request. Bob binds the verified certificate to a registered role, checks scope and rate, and rechecks authorization at commit. Sensitive Human requests also require a fresh signature. Agents never receive a general decrypt RPC.

```mermaid
flowchart LR
  Agent -->|Request| Bob
  Bob --> Scope{Allowed by policy?}
  Scope -->|No| Deny
  Scope -->|Read| Metadata
  Scope -->|Create| Insert{New and unreserved?}
  Insert -->|Yes| Store[Encrypt and commit]
  Insert -->|No| Deny
  Scope -->|Execute| Capability[Fixed operation or ticket]
```

## Quick start

From an unpacked archive, check the binaries and validate a policy with no registered clients. These commands are offline.

```sh
./alice version
./bob version
./bob policy-check deploy/deny.json
./scripts/anb-vault-v4.sh --help
```

For a new deployment, [initialize Bob and enroll the first clients](docs/v4/operations.md). After installing the signed Agent leaf and activating policy, check the effective grant before using it.

```sh
./alice --profile agent status
./alice --profile agent policy check
```

## Installation

Download the matching [release archive and SHA256SUMS](https://github.com/kaka-milan-22/AnB/releases/tag/v4.0.0). Use an independent trusted channel to authenticate the checksums. For Apple Silicon run the following in a fresh directory containing both files.

```sh
grep '  AnB-v4.0.0-darwin-arm64.tar.gz$' SHA256SUMS | shasum -a 256 -c -
tar -xzf AnB-v4.0.0-darwin-arm64.tar.gz
cd AnB-v4.0.0-darwin-arm64
```

Linux archives use `linux-amd64` or `linux-arm64`. Keep the directory intact and install it in an administrator-controlled location. The Mac build embeds SwiftUI and CryptoKit. It is ad-hoc signed, without Developer ID, notarization or provisioned Keychain group entitlements. Review [deployment requirements](SECURITY.md) before entrusting it with credentials. Linux Alice supports automation. Human approval currently requires Apple Silicon and Touch ID.

## Docker deployment

```mermaid
flowchart LR
  M[Mac Alice and Touch ID] -->|mTLS| L[Host loopback or protected tunnel]
  L --> D[Linux Bob UID 65532]
  D -->|Only writable state| V[Named volume at /state]
  O[Operator console] -->|Manual unlock| D
```

The [Docker guide](docs/v4/docker.md) covers CLI and Compose. Use a verified digest of `ghcr.io/kaka-milan-22/anb-bob:4.0.0`. The `4` and `latest` tags move. Check the multi-platform index, then compare the local **platform Image ID** against `scripts/trusted-images.txt` in the verified archive. The list distinguishes linux/amd64 and linux/arm64. An index digest identifies the release across platforms. It is not a local config digest.

Hot backup accepts the listed v4.0.0 images and the previously verified rc.1 arm64 deployment without flags. New releases distribute updated pins. Keep old pins only for deployments still under support. A custom `ANB_V4_BACKUP_IMAGE` replaces the list with one independently verified ID. Never derive a pin from the running container.

## Human identity

The operator witnesses generation of two P-256 keys and verifies both public keys independently. A separate administrator signs the TLS CSR and pins the leaf, SPKI and approval point. See [registration](docs/v4/operations.md) and the [CryptoKit provider](docs/v4/cryptokit.md). A profile selects credentials. It cannot grant a role.

## AI agent integration

Use `ANB_PROFILE=agent` for the shared `agent-default` credential or assign a dedicated profile such as `ci`. See the [integration guide](docs/v4/agents.md) and [portable Skill](skills/anb-secrets/SKILL.md). No v3 fallback is supported.

## Touch ID approval

```mermaid
sequenceDiagram
  actor Human
  participant Alice as Alice on Mac
  participant Bob
  Human->>Alice: Touch ID 1 · authenticate TLS key
  Alice->>Bob: mTLS request
  Bob-->>Alice: Bound single-use challenge
  Alice-->>Human: Review operation, keys, requester and destination
  Human->>Alice: Touch ID 2 · authorize with approval key
  Alice->>Bob: Signature on this challenge
  Bob->>Bob: Verify, consume once and commit
  Bob-->>Alice: Result
```

Status, list and metadata need only the first signature. For sensitive operations the second signature binds the exact request. Cancellation or expiration ends the operation. Both prompts remain on the Mac even when Bob runs in a Linux container or on a remote host.

## Authorization policy

| Operation | Agent | Human |
|---|---|---|
| Status and effective grant | Own | Own |
| Generate password | Local | Local |
| List, has, get metadata, audit findings | Scoped | Allowed |
| Create | Scoped, insert only | Approval |
| Replace, delete, JSON import | Denied | Approval, import is insert only |
| Fixed executor | Scoped, may need a Human ticket | Approval |
| Approve a ticket, reveal on screen | Denied | Approval |
| Template, write, run, shell | Denied | Isolated console plus approval |
| Read, redact, scan | Denied | Isolated console plus approval |
| Decrypt or DecryptMany | No RPC | No RPC |
| Change policy, executor definitions or registry, issue or revoke certificates | Denied | Separate administrator console |
| Master key, password and trust root management | Denied | Separate protected administration and offline custody |

[Policy reference](docs/v4/configuration.md). Namespace, literal short-key prefix, operation and applicable executor constraints must all match. `has` cannot distinguish absence from an unavailable vault when Bob returns `operation refused`. Audit findings describe secret metadata. Server event logs stay with the operator.

## Trusted executors

```mermaid
flowchart LR
  A[Agent] -->|github-read| B[Bob checks scope]
  B -->|If required| T[Human signs ticket]
  T --> E[Recheck and dispatch]
  B -->|Preauthorized| E
  E -->|Fixed GET with token| G[GitHub repository API]
  G --> E
  E -->|Status only| A
```

```sh
./alice --profile agent exec --operation github-read
```

The sole executor checks access to one configured repository. It returns `accessible` on HTTP 200, never the body. A ticket requires separate `alice --profile human approve TICKET`. No arbitrary child process, supplied URL or command arguments. Treat `OUTCOME_UNKNOWN` as requiring reconciliation before any retry.

## Cryptography

TLS 1.3 uses X25519MLKEM768. ML-DSA-65 protects the CA, Bob and Agent certificate system. Human TLS and approval signatures use ECDSA P-256 and **do not provide post-quantum signature security**. AES-256-GCM binds vault entries to their names. Argon2id derives the envelope wrapping key. See [security boundaries](SECURITY.md).

## Backup and recovery

```mermaid
flowchart LR
  B[Live Docker Bob] --> S[Read-only consistent snapshot]
  F[Stopped service directory] --> S
  S --> M[Manifest and age hybrid encryption]
  M --> L[Local archive]
  L --> R[Optional rclone remote]
  R --> C[Verify independent SHA-256 and manifest]
  L --> C
  C --> V[New quarantined volume]
  V --> T[Verify freshness and test isolated startup]
```

With a trusted pinned image and an age 1.4 hybrid recipient configured, run `./scripts/anb-vault-v4.sh backup bob --container NAME`. Upload is opt-in. Keep independent digests and separate CA, backup identity and master password custody. See [recovery procedures](docs/v4/backup.md).

## Migration from v3

This is a breaking release. Preserve the envelope and every required epoch, start a new CA, migrate the verified ciphertext and replace local allowlists with explicit grants. Follow the [cutover and rollback guide](docs/v4/operations.md). Do not leave the legacy decrypt service reachable.

## Security model

Assume clients can run arbitrary code, copy software credentials, allocate a PTY and use older binaries. Bob must run under a separate trusted service account or on a protected host. Enforce administrative separation outside AnB.

## Limitations

Shared UID credentials cannot establish which application acted. Docker administrators can replace the service. Hardware enrollment requires witnesses and has no remote attestation. Secure Enclave private keys cannot migrate between devices. Whole-disk rollback requires external freshness records. Fixed consumers can still leak credentials if compromised.

## Documentation

[Architecture](docs/Architecture.html) · [Threat model](docs/v4/ADR-001.md) · [Approval decisions](docs/v4/ADR-002-approval-ux.md) · [Hardware checks](docs/v4/acceptance.md) · [Changelog](CHANGELOG.md)

## Building from source

Use Go 1.27.5 or compatible newer tooling. On Apple Silicon install the Swift and macOS SDK command line tools.

```sh
go mod verify
go vet ./...
go test ./...
go test -race ./...
go build -o bin/bob ./cmd/bob
go build -o bin/alice ./cmd/alice
# Apple Silicon with CGO
scripts/cryptokit.sh build -trimpath -o bin/alice ./cmd/alice
scripts/cryptokit.sh test -race ./...
```

## Contributing

Include synthetic tests and update the threat model for changes to authorization, storage or trusted consumers. Never attach real credentials or vaults to reports. Run the [acceptance checks](docs/v4/acceptance.md).

## License

[MIT](LICENSE).
