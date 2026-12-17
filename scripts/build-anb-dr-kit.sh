#!/bin/bash -p
# The complete Darwin release is the offline recovery kit.
set -euo pipefail
umask 077
expected=${1:?Supply the independently verified Darwin SHA-256}
dst=${2:?Supply a new output directory}
[[ $expected =~ ^[0-9a-f]{64}$ ]]
mkdir -m 700 "$dst"
pkg=AnB-v5.0.3-darwin-arm64.tar.gz
curl -fsSL --proto '=https' --proto-redir '=https' -o "$dst/download" "https://github.com/kaka-milan-22/AnB/releases/download/v5.0.3/$pkg"
printf '%s  %s\n' "$expected" "$dst/download" | shasum -a 256 -c -
mv "$dst/download" "$dst/$pkg"
echo "Verified offline kit: $dst/$pkg"
