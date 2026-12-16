#!/bin/bash
# Link the Swift bridge only into explicitly requested macOS builds.
set -euo pipefail
cd "$(dirname "$0")/.."
[[ $(go env GOOS) == darwin && $(go env GOARCH) == arm64 && $(go env CGO_ENABLED) == 1 ]] || { echo 'Requires darwin/arm64 with CGO' >&2; exit 1; }
work=$(mktemp -d /tmp/anb-swift.XXXXXXXX)
trap 'rm -f "$work/Enclave.o"; rmdir "$work"' EXIT
xcrun swiftc -parse-as-library -O -whole-module-optimization -emit-object -module-name AnBEnclave internal/hardware/swift/*.swift -o "$work/Enclave.o"
lib=$(dirname "$(xcrun --find swiftc)")/../lib/swift/macosx
flags="-linkmode external '-extldflags=$work/Enclave.o -L/usr/lib/swift -L$lib'"
case "${1:-}" in
  build|test) action="$1"; shift ;;
  *) echo 'Usage: scripts/cryptokit.sh build -o bin/alice ./cmd/alice | test ./...' >&2; exit 2 ;;
esac
go "$action" -tags anb_cryptokit -ldflags "$flags" "$@"
