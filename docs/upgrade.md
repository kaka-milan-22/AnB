# Upgrade from v5.0.5 to v5.1.0

Device Password is awaiting hands-on verification on a Mac mini without Touch ID. Complete [hardware acceptance](acceptance.md) before production use. For an older deployment, see the [v5.0.3 to v5.0.5 guide](https://github.com/kaka-milan-22/AnB/blob/v5.0.5/docs/upgrade.md).

This procedure covers the standard Apple Silicon OrbStack deployment with one operator, Policy revision 4 or higher and the official v5.0.5 arm64 Bob. Device Password requires Alice and signer 1.1.0. Bob v5.0.5 already verifies the same Wire 401 proof. The full package upgrade below also replaces the Bob image. Existing Vault names and ciphertext need no migration. Keep application writes paused until the upgrade has been verified.

## Prepare

Verify the Darwin archive against the independently recorded SHA-256 and pull [Bob by index digest](docker.md). Verify the target arm64 image ID. Extract the trusted archive to a new directory under the administrator-owned /Library/AnB. Use an administrator-controlled copy of the archive. Do not run an unverified checkout as root.

```sh
B=/Library/AnB
R="$B/AnB-v5.1.0-darwin-arm64"
test ! -e "$R" &&
  printf '%s  %s\n' "${DARWIN_SHA256:?}" "${ADMIN_ARCHIVE:?}" | shasum -a 256 -c - &&
  sudo tar -xzpf "$ADMIN_ARCHIVE" --no-same-owner -C "$B"
```

Set the [backup environment](backup.md). Before changing signer, use the installed v5.0.5 tools to make a full backup and rehearse a quarantine restore. Preserve the signed original, protected Profile, deployment, current volume and latest checkpoint.

## Enroll signer 1.1.0

Verify the new signer against the independently recorded SHA-256 and the package's `alice-signer.sha256`. Its new CDHash changes Keychain access. Follow the [Administrator procedure](signer.md) and [Enrollment guide](cryptokit.md) in a maintenance window. Keep the CLI inactive during the signer and pin switch. Generate fresh TLS and Approval keys in a staging Profile and verify the CSR before offline signing. On a Mac mini without Touch ID, run the verified new Alice from the package with `identity enroll --approval-mode device-password` and the normal enrollment arguments. Check the mode in the native window and the protected Profile. Never broaden the old ACL.

Install the new operator in a higher Policy revision, keep all previous revocations and revoke the old leaf and TLS SPKI. Activate the matching Profile and refresh the protected deployment fingerprint and revision, including the recovery record if present. Verify the existing v5.0.5 service with the new signer. The upgrade script checks the new signer pin and leaves hardware enrollment to the Administrator.

## Apply

```sh
"$R/scripts/upgrade.sh" --check
"$R/scripts/upgrade.sh" --apply
```

Preflight checks the existing service, deployment, resources, image, signer, CLI, age identity paths and remote listing. Only apply writes a complete encrypted set and verifies the remote digest. Apply stages the target container, saves rollback IDs, switches CLI, stops the old writer and checks its exit code. The old container becomes anb-bob-prod-previous-505. The new one uses the same volume and loopback port. Enter the Bob password at the terminal. Detach after SERVING with Ctrl+P then Ctrl+Q.

Check doctor, Policy revision and operator fingerprint. After verification, point any development checkout at the installed release using the local settings below. Run a new backup and verify its digest and checkpoint.

```sh
git config --local anb.release "$R"
git config --local anb.remote "${ANB_BACKUP_REMOTE:?}"
"$R/scripts/vault.sh" backup-all
```

Local Git settings apply to the checkout's full backup, startup and recovery commands. Packaged scripts run directly.

## Rollback

If interrupted, inspect both containers, the volume and /Library/AnB/rollback-510/ids. Automatic rollback is available only while the new container is still in the `created` state. Run the following from the same installed release in an interactive terminal.

```sh
"$R/scripts/rollback.sh"
```

Rollback restores the previous CLI and deployment pins and restarts the previous container. It keeps the new signer, current Profile and revocations. Continue using the v5.1.0 backup tools with signer 1.1.0.

Once the new Bob has run, keep a single writer and review the current Vault and Policy offline before considering a manual rollback. Never restore a stale checkpoint to reactivate a revoked identity.
