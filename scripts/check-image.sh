#!/usr/bin/env bash
# Test only disposable volumes populated by scripts/v4backup fixtures.
set -euo pipefail
image=${1:?Docker reference}
platform=$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$image")
[[ $platform == "linux/$(go env GOHOSTARCH)" ]]
[[ $(docker image inspect --format '{{.Config.User}}' "$image") == 65532:65532 ]]
docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges "$image" version
export ANB_V4_BACKUP_IMAGE=$(docker image inspect --format '{{.Id}}' "$image")
export ANB_TEST_V4_CLI=1 ANB_V4_DOCKER=docker
go test -v -count=1 -run '^TestCLI$' ./scripts/v4backup
