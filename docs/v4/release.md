# AnB v5.0.0 — One identity, independent hardware signer

Alice now starts alice-signer 1.0.0 on demand over private IPC v1. The signer owns mTLS, native confirmation, Secure Enclave keys and terminal delivery. Compatible CLI updates keep the installed signer and its Keychain ACL.

## Breaking changes

* Wire and Policy 401 use one operator per environment. Every process under the same UID can see metadata and create new keys. Review namespace squatting and automation trust before migration.
* Overwrite, delete and plaintext access require fresh approval. Reveal writes to the foreground terminal and may remain in scrollback. Fixed executor IDs require a Bob allowlist entry.
* The Go module is now /v5. Compatibility paths docs/v4 and scripts/anb-vault-v4.sh remain. The encrypted vault format is unchanged.

## Upgrade safely

Back up and test recovery first. For Wire 4, enroll fresh dual keys, revoke old credentials and use offline policy-upgrade. For an existing split Wire 401 installation, keep the installed signer. Replacing an ad-hoc signer can invalidate hardware access even at the same version. Never roll back revocations.

See [migration](https://github.com/kaka-milan-22/AnB/blob/v5.0.0/docs/v4/operations.md), [signer installation](https://github.com/kaka-milan-22/AnB/blob/v5.0.0/docs/v4/signer.md) and [Docker](https://github.com/kaka-milan-22/AnB/blob/v5.0.0/docs/v4/docker.md). macOS arm64 is required for hardware operations. Linux arm64 and amd64 packages support Bob and offline administration. Verify SHA256SUMS before use. The macOS signer is ad-hoc signed, with no notarization.
