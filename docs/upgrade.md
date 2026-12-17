# Upgrade from v5.0.1

Verify a [full backup](backup.md) and run a [quarantine restore](disaster-recovery.md). Preserve the installed official signer 1.0.1 and CLI pin. Verify the new CLI SHA-256 and use the [administrator installer](signer.md) in cli mode. Check doctor and Policy before proceeding.

For [Bob](docker.md), stop the old writer and retain its container. Use the verified registry digest with the same state volume and loopback binding. Update the protected deployment record with the new container and image IDs, keeping operator and revision unchanged. If recovery.json exists, update matching IDs there too. Run `scripts/anb-start.command --check` and `scripts/vault.sh backup-all --check`.

Rollback switches the CLI manifest or compatible container and deployment pins. Preserve the latest state, checkpoint and revocations. Older monolithic installations require [migration](operations.md).
