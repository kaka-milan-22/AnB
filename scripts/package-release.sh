#!/usr/bin/env bash
# Run on an Apple Silicon builder from the clean, annotated release tag.
set -euo pipefail
cd "$(dirname "$0")/.."
dest=${1:?output directory outside checkout}
pins=${2:?verified registry pins file}
[[ $# == 2 ]] || { echo "Usage: $0 DEST VERIFIED_PINS" >&2; exit 2; }
hash(){ shasum -a 256 < "$1" | awk '{print $1}'; }
# Registry evidence lists config, manifest, then index per platform.
image=$(awk '$1=="linux/arm64"{print $2;exit}' "$pins")
[[ $image =~ ^sha256:[a-f0-9]{64}$ ]]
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
  CGO_ENABLED=0 GOOS=${target%-*} GOARCH=${target#*-} go build -trimpath -o "$tmp/codecs/$target" ./scripts/backup
done
for target in darwin-arm64 linux-arm64 linux-amd64; do
  base="AnB-$tag-$target"
  pkg="$tmp/$base"
  mkdir -p "$pkg/scripts/codecs" "$pkg/docs"
  cp README.md SECURITY.md CHANGELOG.md LICENSE go.mod "$pkg/"
  cp docs/*.md docs/Architecture.html "$pkg/docs/"
  cp -R deploy skills "$pkg/"
  cp scripts/vault.sh scripts/anb-vault-v5.sh "$pkg/scripts/"
  cat "$pins" scripts/trusted-images.txt > "$pkg/scripts/trusted-images.txt"
  cp "$tmp"/codecs/linux-* "$pkg/scripts/codecs/"
  if [[ $target == darwin-arm64 ]]; then
    cp "$tmp/codecs/$target" "$pkg/scripts/codecs/"
    CGO_ENABLED=0 go build -trimpath -o "$pkg/alice" ./cmd/alice
    # The signer validates keys independently. Pin this exact signed artifact.
    CGO_ENABLED=1 scripts/cryptokit.sh signer-build "$pkg/alice-signer"
    codesign --verify --strict '-R=identifier "org.anb.alice.signer"' "$pkg/alice-signer"
    "$pkg/alice-signer" version | grep -Fx "alice-signer 1.1.0 IPC 1 wire 401"
    signer=$(hash "$pkg/alice-signer")
    printf '%s\n' "$signer" > "$pkg/alice-signer.sha256"
    echo "alice-signer SHA-256 $signer"
    cp scripts/{alice,install.sh,deployment.sh,rollback.sh} "$pkg/scripts/"
    go build -trimpath -o "$pkg/bob" ./cmd/bob
    cp scripts/{anb-start.command,anb-restore.command,anb-backup-sets.py} "$pkg/scripts/"
    for file in anb-backup-all.sh anb_restore.py upgrade.sh; do
      sed -e "s/@ALICE@/$(hash "$pkg/alice")/g" -e "s/@BOB@/$(hash "$pkg/bob")/g" \
          -e "s/@SIGNER@/$signer/g" \
          -e "s/@DARWIN_CODEC@/$(hash "$tmp/codecs/darwin-arm64")/g" \
          -e "s/@LINUX_CODEC@/$(hash "$tmp/codecs/linux-arm64")/g" \
          -e "s/@HELPER@/$(hash "$pkg/scripts/vault.sh")/g" -e "s/@IMAGE@/$image/g" \
          "scripts/$file" > "$pkg/scripts/$file"
    done
    chmod 755 "$pkg/scripts/anb-backup-all.sh" "$pkg/scripts/upgrade.sh"
    bash -n "$pkg/scripts/anb-backup-all.sh"
    bash -n "$pkg/scripts/upgrade.sh"
    "$pkg/scripts/anb-restore.command" --help >/dev/null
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
