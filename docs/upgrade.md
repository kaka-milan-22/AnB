# Upgrade from v5.0.2 to v5.0.3

Use this procedure for the standard Apple Silicon OrbStack deployment with one operator, Policy revision 4 or higher, an official v5.0.2 arm64 Bob and the original v5.0.1 signer 1.0.1. Preserve the installed signer and the latest volume. Custom deployments require a manual review of all container settings.

## Prepare

Verify the Darwin archive against the independently recorded SHA-256 and pull [Bob by index digest](docker.md). Verify the target arm64 image ID. Extract the trusted archive to a new directory under the administrator-owned /Library/AnB. Use an administrator-controlled copy of the archive. Do not run an unverified checkout as root.

```sh
B=/Library/AnB
R="$B/AnB-v5.0.3-darwin-arm64"
test ! -e "$R" &&
  printf '%s  %s\n' "${DARWIN_SHA256:?}" "${ADMIN_ARCHIVE:?}" | shasum -a 256 -c - &&
  sudo tar -xzpf "$ADMIN_ARCHIVE" --no-same-owner -C "$B"
```

Set the [backup environment](backup.md) and rehearse a quarantine restore. Stop application writes and administrative changes during the maintenance window. Keep the old container, deployment and latest checkpoint.

## Apply

```sh
"$R/scripts/upgrade.sh" --check
"$R/scripts/upgrade.sh" --apply
```

Preflight checks the existing service, deployment, resources, image, signer, CLI, age identity paths and remote listing. Only apply writes a complete encrypted set and verifies the remote digest. Apply stages the target container, saves rollback IDs, switches CLI, stops the old writer and checks its exit code. The old container becomes anb-bob-prod-previous-502. The new one uses the same volume and loopback port. Enter the Bob password at the terminal. Detach after SERVING with Ctrl+P then Ctrl+Q.

Check doctor, Policy revision and operator fingerprint. After verification, point any development checkout at the installed release using the local settings below. Run a new backup and verify its digest and checkpoint.

```sh
git config --local anb.release "$R"
git config --local anb.remote "${ANB_BACKUP_REMOTE:?}"
"$R/scripts/vault.sh" backup-all
```

Local Git settings apply to the checkout's full backup, startup and recovery commands. Packaged scripts run directly. The compatibility wrapper scripts/anb-vault-v4.sh remains for existing jobs. Use scripts/vault.sh for new jobs.

## Rollback

If an interruption occurs after the IDs are recorded, inspect both containers, the volume and /Library/AnB/rollback-503/ids. Run the following from the same installed release in an interactive terminal.

```sh
"$R/scripts/rollback.sh"
git config --local anb.release /Library/AnB/AnB-v5.0.2-darwin-arm64
```

Rollback restores the previous CLI and deployment pins and restarts the previous container. It preserves current Vault data and revocations. Never restart a second writer. If no IDs were saved, inspect the staged container and directory before retrying. The tool refuses to overwrite an existing rollback record. If credentials or Policy changed, reconcile the current deployment first. Keep rollback evidence until acceptance.
