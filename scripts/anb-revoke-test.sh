#!/usr/bin/env bash
# Exercise the orchestration with isolated Alice and Bob command doubles.
set -euo pipefail
script="$(dirname "$0")/anb-revoke.sh"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
export ANB_BOB_DIR="$tmp/bob" ANB_ALICE_DIR="$tmp/alice"
export BOB_BIN="$tmp/mock-bob" ALICE_BIN="$tmp/mock-alice" ANB_BOB_PASSWORD=test
mkdir "$ANB_BOB_DIR" "$ANB_ALICE_DIR"
echo 1 > "$ANB_BOB_DIR/envelope.json"
echo fixture > "$ANB_ALICE_DIR/vault.json"
cat > "$BOB_BIN" <<'BOB'
#!/usr/bin/env bash
case "$*" in
  list-keys) echo ID; echo "$(cat "$ANB_BOB_DIR/envelope.json") ←" ;;
  rotate-master-key) echo 2 > "$ANB_BOB_DIR/envelope.json" ;;
  serve*)
    ttl=0
    shift
    while [ "$#" -gt 0 ]; do
      case "$1" in
        --ttl) ttl="$2"; shift 2 ;;
        *) exit 1 ;;
      esac
    done
    echo "$ttl" > "$ANB_BOB_DIR/active-ttl" ;;
  *) echo "unexpected Bob command $*" >&2; exit 1 ;;
esac
BOB
cat > "$ALICE_BIN" <<'ALICE'
#!/usr/bin/env bash
case "$1" in
  status) echo "Bob status: unlocked (idle TTL $(cat "$ANB_BOB_DIR/active-ttl")s)" ;;
  rekey) touch "$ANB_ALICE_DIR/rekey-called" ;;
  rekey-status) echo "v${VAULT_VERSION} 1"; echo "total 1" ;;
  *) exit 1 ;;
esac
ALICE
# Model a deployment whose service definition supplies a non-default idle TTL.
manager="$tmp/service manager"
cat > "$manager" <<'MANAGER'
#!/usr/bin/env bash
set -eu
[[ "$#" == 2 && "$1" == restart && "$2" == 'Bob service' ]]
[[ -z "${ANB_BOB_PASSWORD+x}" ]]
exec "$BOB_BIN" serve --ttl "$(cat "$ANB_BOB_DIR/configured-ttl")"
MANAGER
chmod +x "$BOB_BIN" "$ALICE_BIN" "$manager"
echo 300 > "$ANB_BOB_DIR/configured-ttl"
env -u ANB_BOB_PASSWORD "$manager" restart 'Bob service'
if VAULT_VERSION=1 bash "$script" --yes > "$tmp/output" 2>&1; then
  echo "rotated without a restart command" >&2
  exit 1
fi
[[ "$(cat "$ANB_BOB_DIR/envelope.json")" == 1 ]]
# Clear runtime state so a skipped restart also fails this assertion.
rm "$ANB_BOB_DIR/active-ttl"
VAULT_VERSION=2 bash "$script" --yes -- "$manager" restart 'Bob service' > "$tmp/output" 2>&1
[[ "$(cat "$ANB_BOB_DIR/active-ttl")" == 300 ]]
grep -q 'Global retirement is pending' "$tmp/output"
echo 1 > "$ANB_BOB_DIR/envelope.json"
if VAULT_VERSION=1 bash "$script" --yes -- "$manager" restart 'Bob service' > "$tmp/output" 2>&1; then
  echo "accepted an unmigrated vault" >&2
  exit 1
fi
grep -q 'could not verify' "$tmp/output"
echo 1 > "$ANB_BOB_DIR/envelope.json"
rm "$ANB_ALICE_DIR/rekey-called"
if VAULT_VERSION=2 bash "$script" --yes -- false > "$tmp/output" 2>&1; then
  echo "accepted failed restart" >&2
  exit 1
fi
grep -q 'service restart failed after rotation' "$tmp/output"
[[ ! -e "$ANB_ALICE_DIR/rekey-called" ]]
if compgen -G "$ANB_BOB_DIR/*.pre-revoke-*" || compgen -G "$ANB_ALICE_DIR/*.pre-revoke-*"; then
  echo "unexpected pre-revoke backup" >&2
  exit 1
fi
