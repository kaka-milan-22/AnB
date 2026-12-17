#!/bin/bash
# Link the Swift bridge only into explicitly requested macOS builds.
set -euo pipefail
cd "$(dirname "$0")/.."
[[ $(go env GOOS) == darwin && $(go env GOARCH) == arm64 && $(go env CGO_ENABLED) == 1 ]] || { echo 'Requires darwin/arm64 with CGO' >&2; exit 1; }
work=$(mktemp -d /tmp/anb-swift.XXXXXXXX)
trap 'rm -f "$work/Enclave.o" "$work/alice"; rmdir "$work"' EXIT
mode=
swiftFlags=()
case "${1:-}" in
  signer-build|local-test)
    swiftFlags=(-D ANB_LOCAL_ACL)
    mode="$1"; shift
    if [[ "$mode" == signer-build ]]; then
      [[ $# == 1 && ! -e "$1" && ! -L "$1" ]] || { echo 'Usage: signer-build NEW_OUTPUT_PATH' >&2; exit 2; }
      output="$1"
      set -- build -trimpath -buildvcs=false -o "$work/alice" ./cmd/alice-signer
    else
      set -- test "$@"
    fi ;;
esac
xcrun swiftc ${swiftFlags[@]+"${swiftFlags[@]}"} -parse-as-library -O -whole-module-optimization -emit-object -module-name AnBEnclave internal/hardware/swift/*.swift -o "$work/Enclave.o"
lib=$(dirname "$(xcrun --find swiftc)")/../lib/swift/macosx
flags="-linkmode external '-extldflags=$work/Enclave.o -L/usr/lib/swift -L$lib'"
case "${1:-}" in
  build|test) action="$1"; shift ;;
  *) echo 'Usage: scripts/cryptokit.sh signer-build NEW_PATH | local-test ./... | build -o bin/smoke ./scripts/cryptokit-smoke | test ./...' >&2; exit 2 ;;
esac
if [[ "$mode" == signer-build ]]; then
  flags="-buildid= $flags"
fi
go "$action" -tags anb_cryptokit -ldflags "$flags" "$@"
if [[ "${mode:-}" == signer-build ]]; then
  codesign --force --sign - --options runtime --timestamp=none --identifier org.anb.alice.signer "$work/alice"
  codesign --verify --strict "$work/alice"
  cp -n "$work/alice" "$output"
fi
