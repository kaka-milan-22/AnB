#!/usr/bin/env bash
#
# anb-vault.sh — full backup / restore for Alice & Bob state.
#
# Supersedes anb-backup.sh: instead of a hand-maintained file whitelist it
# packs the *entire* state directory (minus volatile runtime files), embeds a
# SHA-256 manifest for content-level integrity, encrypts with age (recipient
# preferred, passphrase fallback), keeps timestamped versions, and restores
# via staged directory moves, preserving the current state first. For `bob` it also
# stops the daemon before swapping state, restarts it after, and verifies the
# round-trip with `alice status`.
#
# SUBCOMMANDS
#   backup  <alice|bob|both> [-o DIR] [-r RECIP | -R FILE | -p] [-k N] [--armor]
#                                   [--upload REMOTE | --no-upload]
#   restore <alice|bob>  <file.age> [-d STATE_DIR] [-i IDENTITY] [--addr H:P]
#                                   [--alice-dir DIR] [--ttl SEC] [--log FILE]
#                                   [--no-restart] [--force]
#   decrypt <file.age> [-i IDENTITY]
#   verify  <file.age> [-i IDENTITY]
#   list    [-o DIR]
#
# ENCRYPTION (backup)
#   -r age1...   encrypt to an age recipient (recommended — no weak passphrase)
#   -R file      recipients file (one per line)
#   -p           passphrase mode (age -p; TTY required)
#   (none)       use $ANB_AGE_RECIPIENT if set; else -p on a TTY; else REFUSE.
#                Never silently falls back to weak protection in a non-TTY.
#   --armor      ASCII-armored output
#
# DECRYPTION (restore/verify)
#   -i file      age identity for recipient-encrypted backups
#                ($ANB_AGE_IDENTITY honored too). Passphrase backups prompt.
#
# ENV
#   ANB_BACKUP_DIR   default output dir (default: ~/anb-backups, mode 700)
#   ANB_BACKUP_REMOTE  rclone destination (default: gdrive:macbookpro)
#   ANB_ALICE_DIR    alice state dir   (default: ~/.anb/alice)
#   ANB_BOB_DIR      bob   state dir   (default: ~/.anb/bob)
#   ANB_BOB_ADDR     addr for bob restart (default: 127.0.0.1:8443)
#   ANB_BOB_PASSWORD passed through to `bob serve` on restart (else TTY prompt)
#   ANB_AGE_RECIPIENT / ANB_AGE_IDENTITY  see above
#
# RESTORE GUARANTEES
#   1. The new backup is verified (decrypt + manifest) BEFORE anything on disk
#      is touched. A bad archive aborts with the live config untouched.
#   2. Preserve current state and encrypt a `prerestore` archive when possible.
#   3. Move the old dir aside and roll it back if installing the new dir fails.
#
# Requires: Bash, age, tar, shasum or sha256sum. Upload requires rclone.
# Restore also requires jq,
# ML-DSA-capable OpenSSL, and both AnB CLIs.
# NOTE: file names with spaces inside the state dir are unsupported (AnB never
#       creates any). Retention sorts by the timestamp embedded in the name.

set +ax
set -eo pipefail
# Only the restart command needs the automation password.
export -n ANB_BOB_PASSWORD
umask 077

TOOL="anb-vault 1.0"

# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------
die()  { printf '\033[31m✗ %s\033[0m\n' "$*" >&2; exit 1; }
warn() { printf '\033[33m⚠ %s\033[0m\n' "$*" >&2; }
info() { printf '%s\n' "$*" >&2; }
ok()   { printf '\033[32m✓ %s\033[0m\n' "$*" >&2; }

# tar_safe <tarball> — succeed only if NO archive member is an absolute path
# or contains a ".." component. Guards extraction against path traversal: a
# crafted archive could otherwise write files outside the extraction dir.
# Archives this script produces use relative "./" paths, so they always pass.
tar_safe() {
  tar -tf "$1" | LC_ALL=C awk '/^\// || /(^|\/)\.\.(\/|$)/ { bad=1 } END { exit bad }' &&
    tar -tvf "$1" | LC_ALL=C awk '!/^[-d]/ { bad=1 } END { exit bad }'
}

need_cmd() {
  command -v "$1" >/dev/null 2>&1 && return 0
  if [ -n "$2" ]; then
    die "$1 not on PATH ($2)"
  fi
  die "$1 not on PATH"
}

# UTC timestamp, deterministic format good for lexical sort.
now_ts() { date -u +%Y%m%dT%H%M%SZ; }

# sha256 of a file, prints the hex digest only (macOS shasum / Linux sha256sum).
sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

# Resolve a side ("alice"/"bob") to its state directory.
state_dir() {
  case "$1" in
    alice) printf '%s' "${ANB_ALICE_DIR:-$HOME/.anb/alice}" ;;
    bob)   printf '%s' "${ANB_BOB_DIR:-$HOME/.anb/bob}" ;;
    *)     die "side must be 'alice' or 'bob' (got '$1')" ;;
  esac
}

backup_root() {
  d="${ANB_BACKUP_DIR:-$HOME/anb-backups}"
  mkdir -p "$d"
  chmod 700 "$d" 2>/dev/null || true
  printf '%s' "$d"
}

# Volatile files that must never enter a backup (pid/log/socket/lock).
TAR_EXCLUDES='--exclude=.anb-state-* --exclude=*.log --exclude=*.pid --exclude=*.sock --exclude=*.lock'

# A staging dir living next to the target so the final mv is same-filesystem
# (atomic) and private keys never transit a world-shared $TMPDIR.
make_stage() {
  base="$1"; tag="$2"
  parent=$(dirname "$base")
  mkdir -p "$parent"
  mktemp -d "$parent/.anb-vault-$tag.XXXXXXXX"
}

alice_key_versions() {
  # Recovery must work before Bob is running. Parse the staged ciphertext
  # metadata offline, without sending a restored client key to any endpoint.
  bob list-keys --vault-dir "$1"
}

bob_key_versions() {
  bob totp policy validate --dir "$1" >/dev/null || return 1
  bob list-keys --dir "$1" | awk '
    $1 ~ /^[1-9][0-9]*$/ { print $1; if ($NF == "←") current++ }
    END { exit (current != 1) }'
}

check_key_versions() {
  missing=$(awk 'NR == FNR { present[$1]=1; next } !($1 in present) { print $1 }' "$2" "$1")
  [ -z "$missing" ] || die "Alice references master-key versions missing from Bob: $(echo "$missing" | paste -sd, -)"
}

# ---------------------------------------------------------------------------
# core: pack one side's state dir into an age archive at $out
# ---------------------------------------------------------------------------
# usage: pack_state <side> <state_dir> <out.age> <label> -- <age args...>
pack_state() (
  side="$1"; dir="$2"; out="$3"; label="$4"; shift 4
  [ "$1" = "--" ] && shift

  [ -d "$dir" ] || die "$dir does not exist"

  stage=$(make_stage "$dir" "pack")
  # shellcheck disable=SC2064
  trap 'rm -rf "$stage"' EXIT
  trap 'exit 1' INT TERM

  # Copy state (minus runtime files) into the stage, preserving perms.
  # shellcheck disable=SC2086
  ( cd "$dir" && tar -cf - $TAR_EXCLUDES . ) | ( cd "$stage" && tar -xpf - )
  [ -z "$(find "$stage" ! -type f ! -type d -print -quit)" ] ||
    die "state contains unsupported file types: $dir"

  if [ -z "$(find "$stage" -type f ! -name MANIFEST.txt -print -quit)" ]; then
    rm -rf "$stage"; trap - EXIT INT TERM
    die "nothing to back up in $dir (only runtime files?)"
  fi
  if [ "$side" = bob ] && [ -f "$stage/envelope.json" ] && [ "$label" != prerestore ]; then
    bob totp policy validate --dir "$stage" >/dev/null || die "invalid TOTP state in snapshot"
  fi
  if [ "${CHECK_PAIR:-0}" = 1 ]; then
    "${side}_key_versions" "$stage" > "${out}.versions" ||
      die "could not determine $side master-key versions"
  fi

  # Build the manifest from what actually landed in the stage.
  mfile="$stage/MANIFEST.txt"
  age_version=$(age --version)
  {
    echo "# $TOOL backup manifest"
    echo "# side:    $side"
    echo "# created: $(now_ts)"
    printf '# age-version: %s\n' "$age_version"
    echo "# host:    $(hostname 2>/dev/null || echo unknown)"
    echo "# source:  $dir"
    echo "# label:   $label"
    echo "# --- sha256  path ---"
  } > "$mfile"
  ( cd "$stage" && find . -type f ! -path './MANIFEST.txt' | sed 's|^\./||' | sort ) \
    | while IFS= read -r f; do
        digest=$(sha256_file "$stage/$f") || exit 1
        printf '%s  %s\n' "$digest" "$f" >> "$mfile"
      done

  # Encrypt: tar the stage (incl. MANIFEST) → age → out (atomic via .tmp).
  tmp=$(mktemp "$(dirname "$out")/.anb-encrypted.XXXXXXXX") || exit 1
  trap 'rm -rf -- "$stage"; rm -f -- "$tmp"' EXIT
  if ( cd "$stage" && tar -cf - . ) | age "$@" > "$tmp"; then
    [ -s "$tmp" ] || { rm -f "$tmp"; die "age produced an empty file (encryption failed)"; }
    mv "$tmp" "$out"
    chmod 600 "$out"
  else
    rm -f "$tmp"
    die "encryption failed for $out"
  fi

  nf=$( find "$stage" -type f ! -name MANIFEST.txt | wc -l | tr -d ' ' )
  rm -rf "$stage"
  trap - EXIT INT TERM

  info "$side: packed $nf files"
)

# Build age encryption args into $@ based on flags/env. Refuses weak fallback.
# usage: enc_args=$(resolve_enc_args "$recipient" "$rfile" "$pass" "$armor")  (prints space-joined, but we use a fn that sets positional)
# We instead emit directly via a helper that the caller `eval`s — keep it simple
# by handling it inline in cmd_backup.

# ---------------------------------------------------------------------------
# subcommand: backup
# ---------------------------------------------------------------------------
cmd_backup() {
  side="${1:-}"; shift || true
  [ -n "$side" ] || die "usage: $0 backup <alice|bob|both> [opts]"

  outdir=""; recipient=""; rfile=""; pass=0; armor=0; keep=10
  remote="${ANB_BACKUP_REMOTE-gdrive:macbookpro}"
  while [ $# -gt 0 ]; do
    case "$1" in
      -o) outdir="$2"; shift 2 ;;
      -r) recipient="$2"; shift 2 ;;
      -R) rfile="$2"; shift 2 ;;
      -p) pass=1; shift ;;
      -k) keep="$2"; shift 2 ;;
      --armor) armor=1; shift ;;
      --upload) remote="$2"; shift 2 ;;
      --no-upload) remote=""; shift ;;
      *) die "backup: unknown option '$1'" ;;
    esac
  done
  [[ "$keep" =~ ^(0|[1-9][0-9]*)$ ]] || die "retention must be a non-negative integer"
  [ -n "$outdir" ] || outdir=$(backup_root)
  mkdir -p "$outdir"; chmod 700 "$outdir" 2>/dev/null || true

  need_cmd age "brew install age"
  need_cmd tar

  # Resolve encryption mode (recipient preferred; fail-closed otherwise).
  set --
  if [ -n "$recipient" ]; then set -- -r "$recipient"
  elif [ -n "$rfile" ]; then [ -f "$rfile" ] || die "recipients file not found: $rfile"; set -- -R "$rfile"
  elif [ "$pass" = 1 ]; then set -- -p
  elif [ -n "${ANB_AGE_RECIPIENT:-}" ]; then set -- -r "$ANB_AGE_RECIPIENT"
  elif [ -t 0 ] || [ -t 1 ]; then
    warn "no recipient given — using passphrase mode (-p). For unattended/strong backups pass -r age1... or set ANB_AGE_RECIPIENT."
    set -- -p
  else
    die "no recipient and not a TTY — refusing to fall back to weak/no encryption. Pass -r/-R, set ANB_AGE_RECIPIENT, or run with -p on a terminal."
  fi
  [ "$armor" = 1 ] && set -- "$@" --armor

  case "$side" in
    alice|bob) sides="$side" ;;
    both)      sides="alice bob" ;;
    *)         die "side must be alice, bob, or both (got '$side')" ;;
  esac

  for s in $sides; do
    dir=$(state_dir "$s")
    [ -d "$dir" ] || die "$s state directory is missing: $dir"
  done
  CHECK_PAIR=0
  if [ "$side" = both ]; then
    need_cmd alice; need_cmd bob
    CHECK_PAIR=1
  fi

  pending=$(mktemp -d "$outdir/.anb-vault-backup.XXXXXXXX")
  committed=0
  trap 'exit 1' INT TERM
  ts=$(now_ts)
  trap '
    if [ "$committed" = 0 ]; then
      for side in $sides; do
        filename="anb-$side-$ts.age"
        if [ "$pending/$filename" -ef "$outdir/$filename" ]; then
          rm -f "$outdir/$filename"
        fi
      done
    fi
    rm -rf "$pending"
  ' EXIT
  for s in $sides; do
    filename="anb-$s-$ts.age"
    pack_state "$s" "$(state_dir "$s")" "$pending/$filename" scheduled -- "$@"
  done
  if [ "$CHECK_PAIR" = 1 ]; then
    check_key_versions "$pending/anb-alice-$ts.age.versions" "$pending/anb-bob-$ts.age.versions"
  fi
  published=()
  for s in $sides; do
    filename="anb-$s-$ts.age"
    # A hard link publishes the finished archive without overwriting a concurrent backup.
    ln "$pending/$filename" "$outdir/$filename" || die "could not publish $outdir/$filename"
    published+=("$outdir/$filename")
  done
  committed=1
  for archive in "${published[@]}"; do
    ok "backup → $archive ($(wc -c <"$archive" | tr -d ' ') bytes)"
  done
  if [ -n "$remote" ]; then
    need_cmd rclone
    remote="${remote%/}"
    for archive in "${published[@]}"; do
      remote_file="$remote/${archive##*/}"
      rclone copyto --checksum --immutable -- "$archive" "$remote_file" ||
        die "upload failed for $remote_file; local archives were saved and retention was skipped"
    done
    ok "uploaded encrypted backup to $remote"
    if [ "$keep" -gt 0 ]; then
      remote_files=$(rclone lsf --files-only --max-depth 1 -- "$remote") ||
        die "upload succeeded, but could not list $remote for retention"
      for s in $sides; do
        prune_remote "$remote" "$s" "$keep" "$remote_files"
      done
    fi
  fi
  for s in $sides; do
    prune_old "$outdir" "$s" "$keep"
  done
}

prune_remote() {
  local remote="$1" side="$2" keep="$3" listing="$4" expired file
  expired=$(printf '%s\n' "$listing" |
    awk -v prefix="anb-$side-" '
      index($0, prefix) == 1 && substr($0, length(prefix) + 1) ~ /^[0-9]{8}T[0-9]{6}Z\.age$/ { print }' |
    LC_ALL=C sort -ru | awk -v count="$keep" 'NR > count')
  [ -n "$expired" ] || return 0
  while IFS= read -r file; do
    rclone deletefile --drive-use-trash=true -- "$remote/$file" ||
      die "could not move expired remote backup to trash: $remote/$file"
    info "  remote retention: removed $file"
  done <<< "$expired"
}

# Keep only the newest $keep regular backups for a side (prerestore archives
# are never pruned — they are the safety net).
prune_old() {
  outdir="$1"; side="$2"; keep="$3"
  [ "$keep" -gt 0 ] 2>/dev/null || return 0
  # Regular backups start with a digit after the side; prerestore ones do not.
  set +e
  files=$(ls -1 "$outdir"/anb-"$side"-[0-9]*.age 2>/dev/null | sort)
  set -e
  [ -n "$files" ] || return 0
  total=$(printf '%s\n' "$files" | wc -l | tr -d ' ')
  excess=$((total - keep))
  [ "$excess" -gt 0 ] || return 0
  printf '%s\n' "$files" | awk -v n="$excess" 'NR <= n' | while IFS= read -r f; do
    rm -f "$f" && info "  retention: removed old backup $(basename "$f")"
  done
}

# ---------------------------------------------------------------------------
# core: decrypt an archive into a fresh stage and verify its manifest.
# Prints the stage path on stdout. Caller owns cleanup.
# usage: stage=$(unpack_verify <file.age> <near_dir> -- <age -d args...>)
# ---------------------------------------------------------------------------
unpack_verify() (
  file="$1"; near="$2"; shift 2
  [ "$1" = "--" ] && shift
  [ -f "$file" ] || die "backup file not found: $file"

  vstage=$(make_stage "$near" "restore") || die "could not create restore staging directory"
  trap 'rm -rf "$vstage"' EXIT
  trap 'exit 1' INT TERM
  # Decrypt to a temp tar first so age's exit code is captured directly
  # (a pipe would mask it behind tar's). AEAD detects any tampering here.
  tball="$vstage/.archive.tar"
  if ! age "$@" "$file" > "$tball" 2>"$vstage/.age.err"; then
    msg=$(cat "$vstage/.age.err" 2>/dev/null)
    rm -rf "$vstage"
    die "decryption failed for $file — ${msg:-wrong passphrase, or missing -i identity for a recipient-encrypted archive, or the archive is corrupt/tampered}"
  fi
  if ! tar_safe "$tball"; then
    rm -rf "$vstage"
    die "refusing to extract $file: archive has absolute or '..' paths (possible path-traversal attack)"
  fi
  if ! tar -xpf "$tball" -C "$vstage"; then
    rm -rf "$vstage"
    die "extract failed for $file (archive truncated?)"
  fi
  rm -f "$tball" "$vstage/.age.err"

  m="$vstage/MANIFEST.txt"
  [ -f "$m" ] || { rm -rf "$vstage"; die "archive has no MANIFEST.txt — not an anb-vault backup?"; }

  bad=0; n=0
  # Body lines are "<64hex>  <path>"; metadata lines start with '#'.
  while IFS= read -r line; do
    case "$line" in
      ''|\#*) continue ;;
    esac
    exp=$(printf '%s' "$line" | awk '{print $1}')
    path=$(printf '%s' "$line" | sed 's/^[0-9a-f]*  //')
    if [[ ! "$exp" =~ ^[0-9a-f]{64}$ || "$path" = /* || "/$path/" = *"/../"* || "/$path/" = *"/./"* ]]; then
      die "invalid checksum or path in backup manifest"
    fi
    n=$((n + 1))
    if [ ! -f "$vstage/$path" ]; then
      warn "manifest lists missing file: $path"; bad=$((bad + 1)); continue
    fi
    got=$(sha256_file "$vstage/$path")
    if [ "$got" != "$exp" ]; then
      warn "checksum mismatch: $path"; bad=$((bad + 1))
    fi
  done < "$m"

  if [ "$bad" -ne 0 ]; then
    rm -rf "$vstage"
    die "manifest verification FAILED ($bad of $n files bad) — archive is corrupt or tampered"
  fi

  # Emit the verified stage path for the caller (status line to stderr).
  [ "$n" -gt 0 ] || die "archive manifest has no file checksums"
  ok "verified $n file(s) against manifest"
  trap - EXIT INT TERM
  printf '%s' "$vstage"
)

check_certificate() {
  local cert="$1" key="$2" details cert_key private_key
  details=$(openssl x509 -in "$cert" -noout -text 2>/dev/null) ||
    die "cannot read certificate: ${cert##*/}"
  if ! printf '%s\n' "$details" | awk -F ': *' '
      /Signature Algorithm:/ && !signature { signature=tolower($2) }
      /Public Key Algorithm:/ { key=tolower($2) }
      END { exit (signature != "ml-dsa-65" || key != "ml-dsa-65") }'; then
    die "${cert##*/} requires an ML-DSA-65 public key and signature for AnB v3.6. Reissue legacy mTLS credentials before restoring to v3.6."
  fi
  if [ -n "$key" ]; then
    cert_key=$(openssl x509 -in "$cert" -noout -pubkey 2>/dev/null) &&
      private_key=$(openssl pkey -in "$key" -passin pass: -pubout 2>/dev/null) &&
      [ "$cert_key" = "$private_key" ] || die "certificate and private key do not match: ${cert##*/}"
  fi
}

validate_restore_state() {
  local side="$1" stage="$2" role leaf purpose file
  role=$(sed -n 's/^# side:[[:space:]]*//p' "$stage/MANIFEST.txt")
  [ "$role" = "$side" ] || die "archive is for '${role:-unknown}', expected '$side'"
  need_cmd openssl; need_cmd jq
  if [ "$side" = alice ]; then
    leaf=client; purpose=sslclient
    file=config.json
  else
    leaf=server; purpose=sslserver
    file=envelope.json
  fi
  for file in "$file" ca.crt "$leaf.crt" "$leaf.key"; do
    [ -s "$stage/$file" ] || die "backup is missing required $side file: $file"
  done
  if [ "$side" = alice ]; then
    need_cmd bob
    jq -e '[.bobAddr, .serverName, .identity] | all(type == "string" and length > 0)' \
      "$stage/config.json" >/dev/null 2>&1 || die "invalid Alice connection config"
    alice_key_versions "$stage" >/dev/null || die "invalid Alice vault"
    check_certificate "$stage/ca.crt" ""
  else
    need_cmd bob
    bob_key_versions "$stage" >/dev/null || die "invalid Bob master-key envelope"
    if [ -f "$stage/authz.json" ]; then
      bob check-authz --dir "$stage" || die "invalid Bob authorization policy"
    elif [ "${ANB_BOB_ALLOW_ALL:-0}" != 1 ]; then
      die "Bob archive lacks authz.json"
    fi
    if [ -e "$stage/ca.key" ]; then
      check_certificate "$stage/ca.crt" "$stage/ca.key"
    else
      check_certificate "$stage/ca.crt" ""
    fi
  fi
  check_certificate "$stage/$leaf.crt" "$stage/$leaf.key"
  openssl verify -trusted "$stage/ca.crt" -check_ss_sig -purpose "$purpose" \
    "$stage/$leaf.crt" >/dev/null 2>&1 || die "invalid or expired $side mTLS certificate chain"
}

# Build age decrypt args into $@ from -i flag / env.
# usage: set -- $(dec_args "$identity")  — but we keep it explicit in callers.

# ---------------------------------------------------------------------------
# subcommand: decrypt without installing state
# ---------------------------------------------------------------------------
cmd_decrypt() (
  file="${1:-}"; shift || true
  [ -n "$file" ] || die "usage: $0 decrypt <file.age> [-i identity]"
  identity="${ANB_AGE_IDENTITY:-}"
  while [ $# -gt 0 ]; do
    case "$1" in
      -i)
        [ $# -ge 2 ] && [ -n "$2" ] || die "decrypt: -i requires an identity file"
        identity="$2"; shift 2 ;;
      *) die "decrypt: unknown option '$1'" ;;
    esac
  done

  case "$file" in
    /*) ;;
    *) file="$PWD/$file" ;;
  esac
  [ -f "$file" ] || die "backup file not found: $file"
  need_cmd age; need_cmd tar

  set -- -d
  if [ -n "$identity" ]; then set -- "$@" -i "$identity"; fi
  archive_dir=$(cd -- "${file%/*}/" && pwd -P)
  dest=$(mktemp -d "$archive_dir/anb-decrypted.XXXXXXXX")
  trap 'rm -rf -- "$dest"' EXIT
  trap 'exit 1' HUP INT TERM

  stage=$(unpack_verify "$file" "$dest/state" -- "$@")
  chmod 700 "$stage"
  mv "$stage" "$dest/state"
  trap - EXIT HUP INT TERM
  printf '%s\n' "$dest/state"
)

# ---------------------------------------------------------------------------
# subcommand: verify
# ---------------------------------------------------------------------------
cmd_verify() {
  file="${1:-}"; shift || true
  [ -n "$file" ] || die "usage: $0 verify <file.age> [-i identity]"
  identity=""
  while [ $# -gt 0 ]; do
    case "$1" in
      -i) identity="$2"; shift 2 ;;
      *) die "verify: unknown option '$1'" ;;
    esac
  done
  [ -n "$identity" ] || identity="${ANB_AGE_IDENTITY:-}"

  need_cmd age "brew install age"; need_cmd tar

  set -- -d
  [ -n "$identity" ] && set -- "$@" -i "$identity"

  stage=$(unpack_verify "$file" "${TMPDIR:-/tmp}/anb-vault" -- "$@")
  info "manifest:"
  sed 's/^/    /' "$stage/MANIFEST.txt" >&2
  rm -rf "$stage"
  ok "$file is intact"
}

# ---------------------------------------------------------------------------
# bob daemon control (restore bob only)
# ---------------------------------------------------------------------------
bob_running_pid() {
  pf="$1/bob.pid"
  [ -f "$pf" ] || return 1
  p=$(cat "$pf" 2>/dev/null || true)
  [ -n "$p" ] || return 1
  kill -0 "$p" 2>/dev/null || return 1
  printf '%s' "$p"
}

bob_stop() {
  dir="$1"
  p=$(bob_running_pid "$dir") || { info "bob not running — nothing to stop"; return 0; }
  info "stopping bob (pid $p, SIGTERM zeroizes the key) ..."
  kill "$p" 2>/dev/null || true
  i=0
  while [ "$i" -lt 50 ]; do
    kill -0 "$p" 2>/dev/null || { ok "bob stopped"; return 0; }
    sleep 0.2; i=$((i + 1))
  done
  die "Bob (pid $p) did not exit after 10s"
}

bob_start() {
  local dir="$1" addr="$2" i
  shift 2
  info "restarting Bob in $dir on $addr"
  if [ -n "${ANB_BOB_PASSWORD:-}" ]; then
    ANB_BOB_PASSWORD="$ANB_BOB_PASSWORD" bob serve -D --dir "$dir" --addr "$addr" "$@" || return 1
    unset ANB_BOB_PASSWORD
  else
    bob serve -D --dir "$dir" --addr "$addr" "$@" || return 1
  fi

  for ((i=0; i<50; i++)); do
    if bob_running_pid "$dir" >/dev/null; then
      return 0
    fi
    sleep 0.2
  done
  warn "Bob did not create bob.pid after 10s"
  return 1
}

alice_status_check() {
  local alice_dir="$1" endpoint="$2" i
  info "waiting for an unlocked Bob at $endpoint"
  for ((i=0; i<25; i++)); do
    if alice status --dir "$alice_dir" --json |
      jq -e --arg endpoint "$endpoint" \
        '.bob_addr == $endpoint and .bob_reachable == true and .bob_unlocked == true' >/dev/null; then
      ok "Alice connected to unlocked Bob at $endpoint"
      return 0
    fi
    sleep 0.4
  done
  return 1
}

# ---------------------------------------------------------------------------
# subcommand: restore
# ---------------------------------------------------------------------------
cmd_restore() {
  side="${1:-}"; file="${2:-}"; shift 2 2>/dev/null || true
  { [ -n "$side" ] && [ -n "$file" ]; } || die "usage: $0 restore <alice|bob> <file.age> [-d dir] [-i identity] [--addr H:P] [--no-restart] [--force]"
  case "$side" in alice|bob) : ;; *) die "side must be alice or bob (got '$side')" ;; esac

  dir=""; identity=""; addr="${ANB_BOB_ADDR:-127.0.0.1:8443}"; restart=1; force=0
  alice_dir=$(state_dir alice)
  serve_args=()
  while [ $# -gt 0 ]; do
    case "$1" in
      -d) dir="$2"; shift 2 ;;
      -i) identity="$2"; shift 2 ;;
      --addr) addr="$2"; shift 2 ;;
      --alice-dir) alice_dir="$2"; shift 2 ;;
      --ttl|--log) serve_args+=("$1" "$2"); shift 2 ;;
      --no-restart) restart=0; shift ;;
      --force) force=1; shift ;;
      *) die "restore: unknown option '$1'" ;;
    esac
  done
  [ -n "$dir" ] || dir=$(state_dir "$side")
  dir="${dir%/}"
  [ -n "$dir" ] && [ ! -L "$dir" ] && { [ ! -e "$dir" ] || [ -d "$dir" ]; } ||
    die "restore target must be a state directory: $dir"
  if [ -d "$dir" ]; then
    target=$(cd -P -- "$dir" && pwd -P)
    user_home=$(cd -P -- "$HOME" && pwd -P)
    case "$user_home/" in "$target/"* ) die "refusing to replace HOME or its ancestor";; esac
    [ "$target" != / ] || die "refusing root as restore destination"
  fi

  [ -n "$identity" ] || identity="${ANB_AGE_IDENTITY:-}"

  need_cmd age "brew install age"; need_cmd tar

  set -- -d
  [ -n "$identity" ] && set -- "$@" -i "$identity"

  # 1. Verify the incoming archive FIRST — nothing on disk is touched yet.
  info "── step 1/6: verifying backup ──"
  newstage=$(unpack_verify "$file" "$dir" -- "$@")
  trap 'rm -rf "$newstage"' EXIT
  trap 'exit 1' INT TERM
  validate_restore_state "$side" "$newstage"
  # A restore into an existing enrolled Bob must not silently undo a
  # reset, disable a factor or change command policy. Recover older sets
  # in a separate directory and reconcile them before switching.
  if [ "$side" = bob ] && [ -f "$dir/envelope.json" ]; then
    jq -es '
      length == 2 and
      ((.[0].totp == null and .[0].version != 4) or
       (.[0].totp.generation != null and
        .[0].totp.generation == .[1].totp.generation and
        .[0].totp.policy == .[1].totp.policy and
        (.[0].totp.records | keys) == (.[1].totp.records | keys)))
    ' "$dir/envelope.json" "$newstage/envelope.json" >/dev/null ||
      die "TOTP configuration differs or is invalid. Restore to a new directory with --no-restart and reconcile enrollment first."
  fi
  rm -f "$newstage/MANIFEST.txt"   # manifest is metadata, not state
  chmod 700 "$newstage"
  find "$newstage" -type f -name '*.key' -exec chmod 600 {} +

  if [ "$side" = bob ] && [ "$restart" = 1 ]; then
    need_cmd alice
    [ -n "${ANB_BOB_PASSWORD:-}" ] || [ -t 0 ] ||
      die "Bob restart requires a terminal or ANB_BOB_PASSWORD; use --no-restart for an offline restore"
    endpoint=$(jq -er '.bobAddr | strings | select(length > 0)' "$alice_dir/config.json" 2>/dev/null) ||
      die "could not determine Bob endpoint from the Alice config; check --alice-dir"
    port="${addr##*:}"
    case "$addr" in
      ":$port"|"0.0.0.0:$port"|"[::]:$port")
        case "$endpoint" in
          "localhost:$port"|"127.0.0.1:$port"|"[::1]:$port") ;;
          *) die "Alice endpoint $endpoint is not a loopback address for the Bob listener $addr" ;;
        esac ;;
      *) [ "$endpoint" = "$addr" ] ||
        die "Alice endpoint $endpoint does not match Bob listener $addr" ;;
    esac
    alice_key_versions "$alice_dir" > "$newstage/.alice-versions" || die "invalid Alice vault"
    bob_key_versions "$newstage" > "$newstage/.bob-versions" || die "invalid Bob master-key envelope"
    check_key_versions "$newstage/.alice-versions" "$newstage/.bob-versions"
    rm -f "$newstage/.alice-versions" "$newstage/.bob-versions"
  fi

  if [ "$force" -ne 1 ] && { [ -t 0 ] && [ -t 1 ]; }; then
    printf 'About to restore %s state into %s (current config will be snapshotted + moved aside). Type "yes" to proceed: ' "$side" "$dir" >&2
    read -r ans
    [ "$ans" = "yes" ] || die "aborted by user"
  fi

  # 2. Snapshot the CURRENT config before changing anything.
  if [ -d "$dir" ] && [ -n "$(ls -A "$dir" 2>/dev/null)" ]; then
    info "── step 2/6: snapshotting current config (prerestore) ──"
    pre="$(backup_root)/anb-$side-prerestore-$(now_ts).age"
    # Encrypt the prerestore snapshot the same way as the source archive:
    # reuse identity as recipient is impossible, so prefer ANB_AGE_RECIPIENT,
    # else passphrase on a TTY, else plain tar.gz fallback is NOT allowed — warn.
    if [ -n "${ANB_AGE_RECIPIENT:-}" ]; then
      pack_state "$side" "$dir" "$pre" "prerestore" -- -r "$ANB_AGE_RECIPIENT"
    elif [ -t 0 ] || [ -t 1 ]; then
      info "(prerestore snapshot uses passphrase mode — set ANB_AGE_RECIPIENT to avoid the prompt)"
      pack_state "$side" "$dir" "$pre" "prerestore" -- -p
    else
      warn "cannot encrypt prerestore snapshot (no ANB_AGE_RECIPIENT, no TTY) — falling back to moving the old dir aside only (step 4)."
    fi
  else
    info "── step 2/6: no existing config to snapshot ──"
  fi

  # 3. Stop bob before swapping its state.
  if [ "$side" = bob ]; then
    info "── step 3/6: stopping bob ──"
    bob_stop "$dir"
  else
    info "── step 3/6: (alice has no daemon) ──"
  fi

  # Restore the previous directory if the second move fails.
  info "── step 4/6: putting verified state in place ──"
  bak=""
  if [ -d "$dir" ] && [ -n "$(ls -A "$dir" 2>/dev/null)" ]; then
    bak="$dir.bak-$(now_ts)"
    [ ! -e "$bak" ] && [ ! -L "$bak" ] || die "rollback directory already exists: $bak"
    mv "$dir" "$bak"
    info "  old config moved to $bak"
  elif [ -d "$dir" ]; then
    rmdir "$dir"
  fi
  if ! mv "$newstage" "$dir"; then
    if [ -n "$bak" ]; then mv "$bak" "$dir" || die "restore failed; previous state remains at $bak"; fi
    die "could not move the verified state into $dir"
  fi
  trap - EXIT INT TERM
  ok "state restored into $dir"

  # 5. Restart bob.
  if [ "$side" = bob ] && [ "$restart" = 1 ]; then
    info "── step 5/6: restarting bob ──"
    bob_start "$dir" "$addr" "${serve_args[@]}" ||
      die "state installed, but Bob failed to start${bak:+; previous state is at $bak}"
  else
    info "── step 5/6: restart skipped ──"
  fi

  # 6. Verify the round-trip.
  if [ "$side" = bob ] && [ "$restart" = 1 ]; then
    info "── step 6/6: verifying alice ↔ bob ──"
    alice_status_check "$alice_dir" "$endpoint" ||
      die "state installed, but Bob health verification failed${bak:+; previous state is at $bak}"
  else
    info "── step 6/6: (no daemon to verify) ──"
  fi

  ok "restore complete"
  if [ -n "$bak" ]; then info "previous state available at $bak"; fi
}

# ---------------------------------------------------------------------------
# subcommand: list
# ---------------------------------------------------------------------------
cmd_list() {
  outdir=""
  while [ $# -gt 0 ]; do
    case "$1" in
      -o) outdir="$2"; shift 2 ;;
      *) die "list: unknown option '$1'" ;;
    esac
  done
  [ -n "$outdir" ] || outdir=$(backup_root)
  [ -d "$outdir" ] || die "$outdir does not exist"

  found=0
  for f in "$outdir"/anb-*.age; do
    [ -f "$f" ] || continue
    found=1
    sz=$(wc -c <"$f" | tr -d ' ')
    printf '%-50s  %8s bytes\n' "$(basename "$f")" "$sz"
  done >&2
  [ "$found" = 1 ] || info "no backups in $outdir"
}

# ---------------------------------------------------------------------------
# dispatch
# ---------------------------------------------------------------------------
usage() {
  cat >&2 <<USAGE
$TOOL — backup / restore for Alice & Bob state

Usage:
  $0 backup  <alice|bob|both> [-o DIR] [-r RECIP | -R FILE | -p] [-k N] [--armor]
                         [--upload REMOTE | --no-upload]
  $0 restore <alice|bob>  <file.age> [-d STATE_DIR] [-i IDENTITY] [--addr H:P]
                         [--alice-dir DIR] [--ttl SEC] [--log FILE] [--no-restart] [--force]
  $0 decrypt <file.age> [-i IDENTITY]
  $0 verify  <file.age> [-i IDENTITY]
  $0 list    [-o DIR]

Encryption prefers an age recipient (-r/-R or \$ANB_AGE_RECIPIENT); passphrase
(-p) is the TTY fallback. Backup uploads to gdrive:macbookpro by default.
Retention keeps 10 versions per side locally and remotely. Use -k 0 to
disable pruning, or --no-upload for local-only backup. Restore verifies
archive integrity, role and AnB v3.6 mTLS credentials before changing state.
Bob restore checks the Alice probe endpoint and master-key versions, restarts
Bob with the restored directory and checks 'alice status --json'.
USAGE
  exit 2
}

sub="${1:-}"; shift 2>/dev/null || true
case "$sub" in
  backup)  cmd_backup "$@" ;;
  restore) cmd_restore "$@" ;;
  decrypt) cmd_decrypt "$@" ;;
  verify)  cmd_verify "$@" ;;
  list)    cmd_list "$@" ;;
  ""|-h|--help|help) usage ;;
  *) die "unknown subcommand '$sub' (try: backup|restore|decrypt|verify|list)" ;;
esac
