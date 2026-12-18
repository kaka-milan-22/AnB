# Bob on Docker

Use a trusted Linux daemon or an isolated Docker host. Access to the socket gives effective control over Bob. Remote clients need an authenticated tunnel or a protected network, plus a certificate SAN matching the configured server name. Touch ID and Device Password approvals stay on the operator's Mac.

## Verify the image

Use the index digest in the [release notes](https://github.com/kaka-milan-22/AnB/releases/tag/v5.1.0) after independent verification. Authenticate to GHCR separately if required by package visibility. Work from a verified, administrator-owned release directory.

```sh
export ANB_IMAGE="ghcr.io/kaka-milan-22/anb-bob@${INDEX_DIGEST:?include sha256 prefix}"
docker buildx imagetools inspect "$ANB_IMAGE"
docker pull "$ANB_IMAGE"
docker image inspect --format '{{.Os}}/{{.Architecture}} {{.Id}}' "$ANB_IMAGE" |
  grep -Fxf scripts/trusted-images.txt
```

Stop if there is no exact match. The multi-architecture index links separate linux/amd64 and linux/arm64 manifests. Each has a config digest used as Image ID by classic Docker. Other stores can expose a manifest or index ID. The release includes separately verified platform records. Never trust an observed container ID alone. If a store reports an unlisted ID, stop and independently verify the platform and image provenance. For a custom build, set ANB_V4_BACKUP_IMAGE only after confirming the locking and atomic write contract and independently pinning its immutable local ID. Updating a tag alone cannot authorize a new build.

## Prepare state

Follow [service initialization](operations.md) on a protected staging host. Use the [offline backup](backup.md) of the prepared service directory, verify its digest and restore it with `--new-volume`. Set ANB_VOLUME to the exact new volume name after checking the quarantine contents and independent freshness records. Never start with an empty volume or mount the offline CA. The daemon runs as 65532:65532. Choose one launch method below.

## CLI

```sh
docker volume inspect "${ANB_VOLUME:?}" >/dev/null &&
docker run --name anb-bob -it --read-only --cap-drop ALL --security-opt no-new-privileges \
  --mount "type=volume,src=$ANB_VOLUME,dst=/state,volume-nocopy" \
  -p 127.0.0.1:8443:8443 "$ANB_IMAGE"
```

## Compose

```sh
export ANB_VOLUME
docker compose -f deploy/compose.yaml config -q
docker compose -f deploy/compose.yaml run --name anb-bob --service-ports bob
```

Enter the Master Password only at the interactive console. Keep the terminal attached or detach using Docker's detach keys. Reattach for manual unlock on subsequent starts with `docker start -ai anb-bob` after a planned stop. Never store the password in the image, Compose, arguments or environment. Limit egress to the reviewed upstream. Back up with `./scripts/vault.sh backup bob --container anb-bob`. Rehearse upgrades against a restored volume first.

## Local image build

From a Linux release archive matching the target CPU use a fresh build context containing only the static binary. Independently review the resulting image before enabling the custom override.

```sh
context=$(mktemp -d)
cp ./bob "$context/bob"
docker build -f deploy/Dockerfile -t anb-bob:local "$context"
```
