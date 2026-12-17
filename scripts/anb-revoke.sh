#!/usr/bin/env bash
# Rotate Bob's master key and migrate the selected Alice vault. All old keys
# stay available for other vaults. Run once in a terminal (alice rekey needs
# a TTY). For each remaining vault run alice rekey and alice rekey-status.
# Usage: scripts/anb-revoke.sh [--bob-dir DIR] [--alice-dir DIR] [--yes] -- RESTART_COMMAND [ARG ...]

set -euo pipefail

restart=()
BOB_DIR="${ANB_BOB_DIR:-$HOME/.anb/bob}"
ALICE_DIR="${ANB_ALICE_DIR:-}"              # empty → alice's own default (~/.anb/alice)
ASSUME_YES=0
BOB_BIN="${BOB_BIN:-$(command -v bob || true)}"
ALICE_BIN="${ALICE_BIN:-$(command -v alice || true)}"

while [ $# -gt 0 ]; do
  case "$1" in
    --) shift; restart=("$@"); break ;;
    --bob-dir)   BOB_DIR="$2"; shift 2 ;;
    --alice-dir) ALICE_DIR="$2"; shift 2 ;;
    --yes|-y)    ASSUME_YES=1; shift ;;
    -h|--help)   sed -n '2,5p' "$0"; exit 0 ;;
    *) echo "anb-revoke: unknown arg: $1" >&2; exit 2 ;;
  esac
done

[ -n "$BOB_BIN" ]   || { echo "anb-revoke: 'bob' not found in PATH (set \$BOB_BIN)" >&2; exit 2; }
[ -n "$ALICE_BIN" ] || { echo "anb-revoke: 'alice' not found in PATH (set \$ALICE_BIN)" >&2; exit 2; }

# --dir is a per-subcommand flag, not global (`bob ca init --dir X`, not
# `bob --dir X ca init`). Pass state dirs via env instead — both binaries
# honor $ANB_BOB_DIR / $ANB_ALICE_DIR, and daemonized children inherit them.
export ANB_BOB_DIR="$BOB_DIR"
[ -n "$ALICE_DIR" ] && export ANB_ALICE_DIR="$ALICE_DIR"
bob_()   { "$BOB_BIN"   "$@"; }
alice_() { "$ALICE_BIN" "$@"; }

die() { echo "✗ anb-revoke: $*" >&2; exit 1; }
log() { echo "→ $*" >&2; }

# --- preflight ---------------------------------------------------------------
[ "${#restart[@]}" -gt 0 ] || die "supply the service manager restart command after -- (see --help)"
command -v "${restart[0]}" >/dev/null || die "restart command not found: ${restart[0]}"
[ -f "$BOB_DIR/envelope.json" ] || die "no envelope.json in $BOB_DIR — is this the right --bob-dir?"

# Master password: env if set (automation), else prompt once and hold it.
if [ -z "${ANB_BOB_PASSWORD:-}" ]; then
  [ -t 0 ] || die "no TTY and \$ANB_BOB_PASSWORD unset — can't get the master password"
  if ! IFS= read -rs -p 'Bob master password: ' ANB_BOB_PASSWORD; then echo >&2; exit 1; fi
  echo >&2
  [ -n "$ANB_BOB_PASSWORD" ] || die "empty password"
fi
export ANB_BOB_PASSWORD
# Best-effort scrub on exit.
trap 'unset ANB_BOB_PASSWORD 2>/dev/null || true' EXIT

# Parse `bob list-keys`: ID is column 1; the current row carries a "←".
current_kid() { bob_ list-keys | awk 'NR>1 && /←/ {print $1; exit}'; }
OLD_KID="$(current_kid || true)"
[ -n "$OLD_KID" ] || die "couldn't read the current K id from 'bob list-keys'"

# Check that the selected vault can be read before rotating.
N_ENTRIES="$(alice_ rekey-status | awk '$1=="total"{print $2}')"
log "current master key: K_$OLD_KID; vault entries: ${N_ENTRIES:-?}"

if [ "$ASSUME_YES" -ne 1 ]; then
  cat >&2 <<EOF

This rotates Bob's master key and migrates the selected Alice vault.
All previous key versions remain available until explicitly retired.

  bob dir:   $BOB_DIR
  alice dir: ${ALICE_DIR:-(alice default ~/.anb/alice)}
  restart:   ${restart[*]}

EOF
  printf "Type 'yes' to proceed: " >&2
  read -r reply; [ "$reply" = "yes" ] || die "cancelled — nothing changed"
fi

# --- daemon restart helper ---------------------------------------------------
restart_daemon() {
  # The service manager owns the daemon options and its unlock mechanism.
  (unset ANB_BOB_PASSWORD; "${restart[@]}") || die "service restart failed after rotation; old keys retained"
  for _ in $(seq 1 50); do
    if alice_ status 2>/dev/null | grep -Eq '^Bob status: unlocked( \(idle TTL [0-9]+s\))?$'; then return 0; fi
    sleep 0.2
  done
  die "restarted Bob did not become reachable and unlocked from the selected Alice; old keys retained"
}

# --- 1. rotate ---------------------------------------------------------------
log "1/4 rotate-master-key (adding a fresh current K)"
bob_ rotate-master-key >/dev/null || die "rotate-master-key failed (wrong password?) — envelope unchanged"
NEW_KID="$(current_kid || true)"
[ -n "$NEW_KID" ] && [ "$NEW_KID" != "$OLD_KID" ] || die "rotation did not advance the current K id"
log "    new current master key: K_$NEW_KID"

# --- 2. restart so the daemon HOLDS the new K --------------------------------
log "2/4 restart bob serve (load new K into memory)"
restart_daemon

# --- 3. rekey (migrate vault onto the new K) ---------------------------------
log "3/4 alice rekey (migrate every entry onto K_$NEW_KID)"
alice_ rekey || die "alice rekey failed — old K still intact, nothing destroyed"

log "4/4 verify the selected vault"
alice_ rekey-status | awk -v cur="v$NEW_KID" '
  $1 == cur && $2 ~ /^[0-9]+$/ { migrated += $2 }
  $1 == "total" && $2 ~ /^[0-9]+$/ { total = $2; seen++ }
  END { exit !(seen == 1 && migrated + 0 == total + 0) }
' || die "could not verify all entries on K_$NEW_KID; old keys retained"

cat >&2 <<EOF
Selected vault migrated to K_$NEW_KID. Global retirement is pending.
Run alice rekey and alice rekey-status on every other vault using this Bob.
Before retiring a version, confirm zero entries depend on it across all vaults.
Then run bob rotate-master-key --finalize <id> for that version and restart Bob.
An archived envelope containing the old key and its password can still decrypt old ciphertext offline.
EOF
