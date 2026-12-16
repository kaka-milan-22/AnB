# AnB v4.0.0 — Server-Side Authorization and Hardware-Backed Approval

## Overview

This major release moves vault ownership and access decisions to Bob. Alice requests capabilities using mutually authenticated TLS. No automatic upgrade or data migration occurs.

## What's new

Shared and dedicated agent identities, create-only access, native SwiftUI review on Apple Silicon, a fixed GitHub access check and encrypted live Docker backups.

## Architecture changes

Bob owns the authoritative vault, checks the identity registry, applies scoped policy, enforces rate limits and records decisions. Administrator operations stay off the network API.

## Security improvements

ML-DSA-65 CA and software identities, TLS 1.3 with X25519MLKEM768, independent Human authentication and approval keys, single-use channel-bound challenges, policy checkpoints and revocation checks.

## Breaking changes

Protocol 4 rejects legacy RPCs. General decryption and local Agent allowlists are gone. Use named operations. Plaintext export requires Human approval and some operations additionally require an isolated console. Legacy wallet, description, completion and rekey workflows are outside the v4 CLI.

## Migration instructions

[Back up and rehearse migration](https://github.com/kaka-milan-22/AnB/blob/v4.0.0/docs/v4/operations.md). Preserve the envelope and required epochs. Establish a fresh CA, migrate ciphertext, enroll clients and validate grants before disabling legacy access.

## Docker deployment

Use the [non-root deployment guide](https://github.com/kaka-milan-22/AnB/blob/v4.0.0/docs/v4/docker.md). Pin the multi-platform digest, select the matching platform ID and unlock manually.

## Backup and recovery

[Verify encrypted archives](https://github.com/kaka-milan-22/AnB/blob/v4.0.0/docs/v4/backup.md) with age 1.4, independent SHA-256 records and the internal manifest. Restore to a fresh directory or quarantined volume. Remote upload is opt-in.

## Supported platforms

Apple Silicon macOS including CryptoKit and native review, Linux amd64 and arm64 for Bob and automation. Keep the package intact for offline codec support.

## Known limitations

Human P-256 signatures lack post-quantum signature security. Mac binaries are ad-hoc signed without notarization or provisioned Keychain entitlements. Hardware enrollment is witnessed without remote attestation. Same-UID software credentials are copyable. Docker administrators control the service. Hardware keys cannot be transferred to new devices. Keep external rollback records. Only github-read is implemented.

## Checksums

Download SHA256SUMS and the desired assets. Verify the checksum file independently before checking the matching entries with shasum or sha256sum.
