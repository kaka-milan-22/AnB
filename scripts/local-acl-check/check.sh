#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/../.."
work=$(mktemp -d /private/tmp/anb-acl-test.XXXXXXXX)
trap 'rm -rf "$work"' EXIT
for app in original other; do
  xcrun swiftc -O -D ANB_LOCAL_ACL -D "$app" scripts/local-acl-check/main.swift \
    internal/hardware/swift/LocalStorage.swift -o "$work/$app"
  codesign --force --sign - --options runtime --timestamp=none \
    --identifier org.anb.alice.signer "$work/$app"
done
"$work/original" "$work/other" "$work/disposable.keychain"
echo 'PASS: ACL read, different build denied, lock denied, unlock read'
