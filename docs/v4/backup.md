# Backup and disaster recovery

Use the complete verified archive, Bash, age **1.4** or a compatible later release and shasum. The package supplies native codecs. A source checkout needs Go and the verified image list from the release for new official images. Use a trusted local Docker daemon. Keep its socket and the backup operator account away from agents.

| Setting | Meaning |
|---|---|
| ANB_AGE_RECIPIENT | One hybrid age1pq1 recipient. Override with `-r`. |
| ANB_AGE_IDENTITY | Path to a decryption identity. Repeat `-i FILE` for older identities. |
| ANB_BACKUP_REMOTE | rclone directory, for example `gdrive:anb/service-a`. Empty or unset disables upload. |
| ANB_V4_BACKUP_DIR | Local output directory. Defaults to `~/anb-backups/v4`. Use separate paths per source. |
| ANB_V4_DOCKER | Local Docker executable or trusted wrapper. Defaults to `docker`. |
| ANB_V4_BACKUP_IMAGE | Optional independently verified local sha256 Image ID. Overrides every bundled pin. |

Generate the backup identity on a secure recovery host with `age-keygen -o recovery.agekey`. Transfer only the public recipient to the backup host. Keep the identity and the Bob Master Password under separate custody. Encryption uses the hybrid ML-KEM-768 and X25519 age recipient. This does not change the signature security of any client.

## Online and offline snapshots

```sh
V4=./scripts/anb-vault-v4.sh
"$V4" backup bob --container anb-bob
"$V4" list
```

The default trust list includes the previously verified Linux arm64 rc.1 Image ID. The [official release](https://github.com/kaka-milan-22/AnB/releases/tag/v4.0.0) adds per-platform IDs verified against the registry. See [image verification](docker.md). Never copy an ID from container inspect into an override. Keep the scripts, codecs and pins together in a protected directory.

Live capture checks the image, process, start time, /bob serve arguments, one ordinary local volume mounted read-write at /state, and the sole running volume owner before and after capture. The helper has no network and mounts the source read-only. It requires the service directory lock, holds policy.lock shared, and opens vault.json last. Atomic replacement keeps that inode stable while writes continue. Keep administration, restarts and out-of-band file changes out of the window. A failed capture never publishes a partial archive.

Stop all writers before **offline** operations. Set the referenced paths explicitly. The service directory must exclude the CA signing key. Keep the offline archive on separate storage with an independent recipient.

```sh
"$V4" backup bob --volume "$BOB_VOLUME" --no-upload
"$V4" backup bob --dir "$SERVICE" --no-upload
"$V4" backup offline --dir "$OFFLINE" -r "$OFFLINE_RECIPIENT" -o "$OFFLINE_BACKUPS" --no-upload -k 0
"$V4" backup agent --dir "$AGENT_PROFILE" -o "$AGENT_BACKUPS" --no-upload
"$V4" backup human --dir "$ADMIN_HUMAN_PROFILE" -o "$HUMAN_BACKUPS" --no-upload
```

Bob archives contain CA certificate, server pair, envelope, policy, checkpoint and vault. Offline archives contain CA certificate, signing key and envelope. Agent archives contain a **usable private key**. Human archives contain public profile and certificates only. Secure Enclave keys and cryptokit.sealed are excluded. Revoke and enroll fresh keys after device loss or biometric invalidation. Audit logs and deployment configuration need separate retention. Only fixed regular files are admitted. Unencrypted tar size is limited to 256 MiB.

## Google Drive and retention

Configure a dedicated rclone remote separately. To upload encrypted archives, use `"$V4" backup bob --container anb-bob --upload gdrive:anb/service-a -k 10`. This uses checksum comparison and immutable copy. Default retention is ten per kind **per directory** locally and remotely, including this upload. `-k 0` disables both pruning passes. `--no-upload` still applies local retention. Only exact timestamped v4 archive names qualify. Google Drive deletions use Trash. Other remotes may delete permanently. Serialize writers and avoid shared folders. On upload or listing failure the new local file stays and pruning stops. A partial remote deletion cannot be undone by the tool.

## Recover to a new service

Record the full ciphertext SHA-256, current policy checkpoint, revision, revoked fingerprints, vault digest and epochs independently. Anyone with the public recipient can make new ciphertext. A valid old archive can still be stale. Retrieve the selected file with `rclone copyto --checksum --immutable "gdrive:anb/service-a/$FILE" "$ARCHIVE"` if necessary.

```sh
V4=./scripts/anb-vault-v4.sh
"$V4" verify bob "$ARCHIVE" --sha256 "$SHA256"
"$V4" restore bob "$ARCHIVE" --sha256 "$SHA256" --new-volume
```

Use `--dir "$NEW_DIRECTORY"` instead for a nonexistent directory owned by the recovery account. Replace bob with offline, human or agent for those archives. Test before cutover. Restore authenticates the age stream, validates manifest hashes and file set, checks policy and checkpoint, certificate pairing, envelope structure and referenced epochs. It does not unlock the master key. A new quarantine volume is populated by a network-disabled helper with only CHOWN added, leaving UID 65532 ownership. Recovery may require two identity operations. Keep interrupted destinations quarantined.

Compare independent records, update stale revocations and expired certificates on an isolated administrative system, then start the recovered Bob without exposing it to clients. Check unlock, expected identity, mTLS, scoped authorization and known synthetic records. Retain the previous restore point until verified. Never restore an earlier policy to bypass a denial. Without a matching age identity or master password, the tool cannot recover encrypted data.
