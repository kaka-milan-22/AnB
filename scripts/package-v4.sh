#!/usr/bin/env bash
# Run on an Apple Silicon builder from the clean, annotated release tag.
set -euo pipefail
cd "$(dirname "$0")/.."
dest=${1:?output directory outside checkout}
pins=${2:?verified registry pins file}
tag=$(git describe --exact-match HEAD)
[[ $tag =~ ^v5\.[0-9]+\.[0-9]+$ && -z $(git status --porcelain) ]]
[[ $(go env GOHOSTOS)/$(go env GOHOSTARCH) == darwin/arm64 ]]
[[ -s $pins && ! -L $pins ]]
for arch in amd64 arm64; do
  grep -Eq "^linux/$arch sha256:[a-f0-9]{64}$" "$pins"
done
mkdir -p "$dest"
dest=$(cd "$dest" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
unset GOOS GOARCH
export COPYFILE_DISABLE=1
mkdir "$tmp/codecs"
for target in darwin-arm64 linux-arm64 linux-amd64; do
  CGO_ENABLED=0 GOOS=${target%-*} GOARCH=${target#*-} go build -trimpath -o "$tmp/codecs/$target" ./scripts/v4backup
done
for target in darwin-arm64 linux-arm64 linux-amd64; do
  base="AnB-$tag-$target"
  pkg="$tmp/$base"
  mkdir -p "$pkg/scripts/codecs" "$pkg/docs"
  cp README.md SECURITY.md CHANGELOG.md LICENSE go.mod "$pkg/"
  cp -R docs/v4 docs/Architecture.html "$pkg/docs/"
  cp -R deploy skills "$pkg/"
  cp scripts/anb-vault-v4.sh "$pkg/scripts/"
  cat "$pins" scripts/trusted-images.txt > "$pkg/scripts/trusted-images.txt"
  cp "$tmp"/codecs/linux-* "$pkg/scripts/codecs/"
  if [[ $target == darwin-arm64 ]]; then
    cp "$tmp/codecs/$target" "$pkg/scripts/codecs/"
    CGO_ENABLED=0 go build -trimpath -o "$pkg/alice" ./cmd/alice
    CGO_ENABLED=1 scripts/cryptokit.sh signer-build "$pkg/alice-signer"
    "$pkg/alice-signer" version | grep -F "1.0.0 IPC 1 wire 401"
    cp -R scripts/candidates "$pkg/scripts/"
    go build -trimpath -o "$pkg/bob" ./cmd/bob
    for binary in "$pkg/alice" "$pkg/bob" "$pkg/scripts/codecs/darwin-arm64"; do
      codesign --verify --strict "$binary"
      "$binary" version | grep -F " $tag (commit $(git rev-parse --short=12 HEAD),"
    done
  else
    CGO_ENABLED=0 GOOS=linux GOARCH=${target#*-} go build -trimpath -o "$pkg/" ./cmd/alice ./cmd/bob
  fi
  for binary in "$pkg/alice" "$pkg/bob" "$pkg"/scripts/codecs/*; do
    go version -m "$binary" | grep -F "vcs.revision=$(git rev-parse HEAD)"
    go version -m "$binary" | grep -F "$tag"
  done
  tar --no-mac-metadata --no-xattrs --no-acls -czf "$dest/$base.tar.gz" -C "$tmp" "$base"
done
cp CHANGELOG.md "$dest/"
cat "$pins" scripts/trusted-images.txt > "$dest/trusted-images.txt"
(cd "$dest"; shasum -a 256 AnB-"$tag"-*.tar.gz CHANGELOG.md trusted-images.txt > SHA256SUMS)
