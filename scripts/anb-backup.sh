#!/usr/bin/env bash
#
# anb-backup.sh — pack alice or bob state into an age-encrypted tarball.
#
# Restore is just standard age + tar (no helper needed):
#
#     mkdir -p ~/.anb/alice && age -d alice.age | tar -C ~/.anb/alice -xf -
#
# Examples:
#     scripts/anb-backup.sh alice ~/bkp/alice.age              # passphrase (default)
#     scripts/anb-backup.sh alice ~/bkp/alice.age -p --armor   # passphrase, ASCII-armored
#     scripts/anb-backup.sh bob   ~/bkp/bob.age   -r age1xxxx  # to an age recipient
#
# Anything after <out.age> is forwarded to `age` so you can mix -p / -r /
# --armor / -R recipients-file etc. With no extra args the script
# defaults to passphrase mode (`age -p`). Output is chmod'd 0600.
#
# Requires: age (filippo.io/age — `brew install age`), tar.

set -euo pipefail
umask 077

side=${1:-}
out=${2:-}

case "$side" in
  alice)
    files="vault.json client.key client.crt ca.crt config.json exec-allowlist.json exec-allowlist.rules"
    dir="${ANB_ALICE_DIR:-$HOME/.anb/alice}"
    ;;
  bob)
    files="ca.crt ca.key server.crt server.key envelope.json authz.json"
    dir="${ANB_BOB_DIR:-$HOME/.anb/bob}"
    ;;
  ""|-h|--help)
    cat >&2 <<USAGE
Usage: $0 <alice|bob> <out.age> [age args...]

Defaults to passphrase mode. Extra args are forwarded to age, e.g.
   -r age1xxx          encrypt to a recipient (no passphrase prompt)
   -p --armor          passphrase + ASCII armor
   -R recipients.txt   one recipient per line

Restore:
   Extract into a fresh private directory, then validate before switching.
   Never overwrite live TOTP state with an older snapshot.
USAGE
    exit 2
    ;;
  *)
    echo "✗ side must be 'alice' or 'bob' (got $side)" >&2
    exit 2
    ;;
esac

[ -n "$out" ] || { echo "✗ missing <out.age> argument" >&2; exit 2; }
[ -d "$dir" ] || { echo "✗ $dir does not exist" >&2; exit 1; }
command -v age >/dev/null 2>&1 || { echo "✗ age CLI not on PATH (brew install age)" >&2; exit 1; }
shift 2

# Pick up only files that actually exist (some — exec-allowlist.json,
# authz.json — are optional and might not have been initialized).
if [ "$side" = bob ]; then
  for policy in "$dir"/totp-policy-*.json; do
    [ -f "$policy" ] || continue
    name=${policy##*/}
    [[ "$name" =~ ^totp-policy-[0-9a-f]{64}\.json$ ]] || exit 1
    files="$files $name"
  done
fi
present=""
for f in $files; do
  [ ! -L "$dir/$f" ] || { echo "refusing linked state file" >&2; exit 1; }
  [ -f "$dir/$f" ] && present="$present $f"
done
[ -n "$present" ] || { echo "✗ nothing to back up in $dir" >&2; exit 1; }

# Default to passphrase mode if the caller passed no age args.
[ $# -eq 0 ] && set -- -p

[ ! -d "$out" ] || exit 1
tmp=$(mktemp "$(dirname "$out")/.anb-backup.XXXXXXXX")
trap 'rm -f -- "$tmp"' EXIT
trap 'exit 1' HUP INT TERM
# shellcheck disable=SC2086
tar -C "$dir" -cf - $present | age "$@" > "$tmp"
# A concurrent policy commit can introduce a new file between the glob
# above and tar reading the envelope. Never publish an incomplete pair.
if [ "$side" = bob ]; then
  for policy in "$dir"/totp-policy-*.json; do
    [ -f "$policy" ] || continue
    case " $present " in
      *" ${policy##*/} "*) ;;
      *) echo "Bob policy changed during backup. Retry." >&2; exit 1 ;;
    esac
  done
fi
[ -s "$tmp" ]
mv -f -- "$tmp" "$out"

count=$(echo $present | wc -w | tr -d ' ')
printf '✓ %s backup → %s (%s files, %s bytes)\n' "$side" "$out" "$count" "$(wc -c <"$out" | tr -d ' ')" >&2
