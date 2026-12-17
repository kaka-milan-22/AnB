#!/bin/bash -p
# Candidate only. Run a reviewed copy from an administrator-controlled directory.
set -euo pipefail
umask 022
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
base=/Library/AnB
fail(){ echo "AnB install: $*" >&2; exit 1; }
[[ $EUID == 0 ]] || fail 'administrator required'
secure(){
  [[ ! -L $1 && $(stat -f %u "$1") == 0 && $(ls -lde "$1" | wc -l) -eq 1 ]] || fail 'unsafe owner, symlink or ACL'
  local mode
  mode=$(stat -f %Lp "$1")
  (( (8#$mode & 0022) == 0 )) || fail 'writable installation'
}
for d in / /Library "$base" "$base/bin"; do
  if [[ ! -e $d && ! -L $d ]]; then install -d -o root -g wheel -m 0755 "$d"; fi
  [[ -d $d ]] || fail 'missing directory'
  secure "$d"
done
stage=$(mktemp -d "$base/.install.XXXXXXXX")
trap 'for file in "$stage"/*; do if [[ -f $file ]]; then unlink "$file"; fi; done; rmdir "$stage"' EXIT
pin(){
  [[ $1 =~ ^[a-f0-9]{64}$ ]] || fail 'expected independent SHA-256'
  printf '%s  %s\n' "$1" "$2" | shasum -a 256 -c - --quiet || fail 'SHA-256 mismatch'
}
publish(){
  [[ ! -L $2 && ! -d $2 ]] || fail 'unsafe destination'
  mv -f "$1" "$2"
}
stage_binary(){
  [[ -f $1 && ! -L $1 ]] || fail 'expected regular file'
  install -o root -g wheel -m 0755 "$1" "$stage/new"
  pin "$2" "$stage/new"
  codesign --verify --strict "$stage/new"
}
signer=$base/bin/alice-signer
case ${1:-} in
  launcher-init)
    [[ $# == 3 && ! -e $base/bin/alice ]] || fail 'initial launcher only'
    install -o root -g wheel -m 0755 "$2" "$stage/launcher"
    pin "$3" "$stage/launcher"
    publish "$stage/launcher" "$base/bin/alice"
    ;;
  signer-init)
    [[ $# == 3 && ! -e $signer && ! -e $base/alice-signer.sha256 ]] || fail 'initial install only'
    stage_binary "$2" "$3"
    codesign --verify --strict '-R=identifier "org.anb.alice.signer"' "$stage/new"
    info=$(codesign -d --verbose=3 "$stage/new" 2>&1)
    [[ $info == *'flags=0x10002(adhoc,runtime)'* ]] || fail 'signature flags'
    ent=$(codesign -d --entitlements - --xml "$stage/new")
    [[ -z $ent ]] || fail 'unexpected entitlements'
    printf '%s\n' "$3" >"$stage/pin"
    publish "$stage/new" "$signer"
    publish "$stage/pin" "$base/alice-signer.sha256"
    ;;
  cli|rollback)
    secure "$signer"; secure "$base/alice-signer.sha256"
    pin "$(cat "$base/alice-signer.sha256")" "$signer"
    codesign --verify --strict "$signer"
    if [[ $1 == cli ]]; then
      [[ $# == 3 ]] || fail 'cli BINARY SHA256'
      stage_binary "$2" "$3"
      sha=$3
      dest="$base/bin/alice-$sha"
      if [[ ! -e $dest ]]; then publish "$stage/new" "$dest"; fi
    else
      [[ $# == 2 && $2 =~ ^[a-f0-9]{64}$ ]] || fail 'rollback SHA256'
      sha=$2
      dest="$base/bin/alice-$sha"
    fi
    secure "$dest"; pin "$sha" "$dest"
    # Only query the two independently authenticated binaries. No profile or key access.
    [[ $("$signer" version) == *" IPC 1 wire 401" && $("$dest" doctor --installation) == "IPC 1 OK" ]] || fail 'incompatible CLI or signer'
    printf '%s\n' "$sha" >"$stage/manifest"
    publish "$stage/manifest" "$base/cli.sha256"
    ;;
  *) fail 'signer-init FILE SHA256 | launcher-init FILE SHA256 | cli FILE SHA256 | rollback SHA256' ;;
esac
