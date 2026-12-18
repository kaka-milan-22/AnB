#!/bin/sh
#
# dotfiles-backup.sh — scan / backup / restore / list your dotfiles + Claude
# and Codex skills as a single age-encrypted tarball. Independent dotfiles utility: same age +
# tar model, no chezmoi, no lock-in (restore is plain `age -d | tar -x`).
#
#   dotfiles-backup.sh scan
#   dotfiles-backup.sh backup  [-o DIR] [-r RECIP|-R FILE|-p] [-k N] [--upload REMOTE | --no-upload] [--force]
#   dotfiles-backup.sh restore <file.age> [-i IDENTITY] [-C DIR]
#   dotfiles-backup.sh list    [-o DIR]
#
# Backups auto-mirror to UPLOAD_DEFAULT (an rclone remote) keeping the newest
# -k N both locally and remotely; pass --no-upload for a local-only run.
#
# Encryption prefers an age recipient ($ANB_AGE_RECIPIENT / -r / -R); passphrase
# (-p) is the TTY fallback; refuses to fall back silently in a non-TTY.
# Restore decrypts with -i / $ANB_AGE_IDENTITY (passphrase backups prompt) and
# extracts to a NEW dir (never overwrites $HOME) — you copy into place yourself.
#
# Edit PATHS below to change what gets backed up.
#
set -eu

# ---- what to back up (paths relative to $HOME) -----------------------------
PATHS="
.zshrc
.zprofile
.gitconfig
.tmux.conf
.anb/alice/exec-allowlist.rules
.claude/CLAUDE.md
.claude/settings.json
.claude/commands
.claude/agents
.claude/skills
.codex/AGENTS.md
.codex/config.toml
.codex/rules
.codex/skills
.config/git
"

OUTDIR_DEFAULT="$HOME/dotfiles-backups"
KEEP_DEFAULT=7
# default rclone remote to mirror to (flat layout). Empty = no auto-upload.
# Override per-run with --upload REMOTE, or skip with --no-upload.
UPLOAD_DEFAULT="gdrive:dotfiles-backup"

die()  { printf '\033[31m✗ %s\033[0m\n' "$*" >&2; exit 1; }
warn() { printf '\033[33m⚠ %s\033[0m\n' "$*" >&2; }
ok()   { printf '\033[32m✓ %s\033[0m\n' "$*" >&2; }
info() { printf '%s\n' "$*" >&2; }
now_ts() { date -u +%Y%m%dT%H%M%SZ; }

# tar_safe <tarball> — succeed only if NO archive member is an absolute path
# or contains a ".." component. Without this, a crafted archive could write
# outside -C <dest> via "../" — defeating the "never touches $HOME" promise.
# Archives this script produces use relative paths, so they always pass.
tar_safe() {
  tar -tf "$1" > "$1.names" && tar -tvf "$1" > "$1.types" &&
    LC_ALL=C awk '/^\// || /(^|\/)\.\.(\/|$)/ { bad=1 } END { exit bad }' "$1.names" &&
    LC_ALL=C awk '!/^[-d]/ || / link to / { bad=1 } END { exit bad }' "$1.types"

}

present_paths() {
  for p in $PATHS; do
    if [ -e "$HOME/$p" ]; then printf '%s\n' "$p"; fi
  done
  return 0
}

# find real files under a path, skipping junk (find syntax, NOT tar's)
find_files() {
  find "$HOME/$1" -type f \
    ! -name '*.pyc' ! -name '*.log' ! -name '*.tar.gz' \
    ! -name '.DS_Store' ! -path '*/__pycache__/*' ! -path '*/.git/*' 2>/dev/null
}

# ---- danger scan: sets global SCAN_HARD (count of hard findings) -----------
# Always returns 0 so `set -e` never aborts mid-scan; callers read SCAN_HARD.
SCAN_HARD=0
scan() {
  SCAN_HARD=0
  info "── files that would be packed ──"
  for p in $(present_paths); do
    n=$(find_files "$p" | wc -l | tr -d ' ')
    printf '  %-26s %s file(s)\n' "$p" "$n" >&2
  done

  info ""
  info "── DANGER scan ──"
  # 1. secret-format CONTENT. Report filenames only; never print matched values.
  #    Match exported shell secrets case-insensitively too: e.g.
  #    `export ENCIPHERR_KEY="..."` is a secret even though it does not look
  #    like a PEM, JWT, or a provider-specific token.
  hits=""
  for p in $(present_paths); do
    h=$(find_files "$p" | while IFS= read -r f; do
          grep -IliE -e 'AGE-SECRET-KEY-1[0-9A-Za-z]' \
                    -e '-----BEGIN [A-Z ]*PRIVATE KEY-----' \
                    -e 'eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.' \
                    -e 'gh[pousr]_[A-Za-z0-9]{20,}' \
                    -e 'github_pat_[A-Za-z0-9_]{20,}' \
                    -e 'sk-(ant-|proj-)?[A-Za-z0-9_-]{20,}' \
                    -e '(AKIA|ASIA)[A-Z0-9]{16}' \
                    -e 'xox[baprs]-[A-Za-z0-9-]{20,}' \
                    -e "(api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|password)[[:space:]]*[:=][[:space:]]*['\"]?[A-Za-z0-9_./+=:-]{12,}" \
                    -e "(^|[[:space:];])export[[:space:]]+[A-Za-z_][A-Za-z0-9_]*(key|secret|token|password|private)[A-Za-z0-9_]*[[:space:]]*=[[:space:]]*['\"]?[^[:space:]'\"]{12,}" \
                    "$f" 2>/dev/null || true
        done)
    if [ -n "$h" ]; then hits="$hits$h
"; fi
  done
  hits=$(printf '%s' "$hits" | sed '/^$/d')
  if [ -n "$hits" ]; then
    warn "secret-format content in:"; printf '%s\n' "$hits" | sed 's|^|    |' >&2
    SCAN_HARD=$((SCAN_HARD + $(printf '%s\n' "$hits" | wc -l | tr -d ' ')))
  fi
  # 2. dangerous FILENAMES
  names=""
  for p in $(present_paths); do
    nf=$(find_files "$p" | LC_ALL=C awk -F/ \
      '$NF ~ /\.(key|pem)$/ || $NF == "id_rsa" || $NF == "id_ed25519" || $NF == ".netrc" { print }')
    if [ -n "$nf" ]; then names="$names$nf
"; fi
  done
  names=$(printf '%s' "$names" | sed '/^$/d')
  if [ -n "$names" ]; then
    warn "key/credential files:"; printf '%s\n' "$names" | sed 's|^|    |' >&2
    SCAN_HARD=$((SCAN_HARD + $(printf '%s\n' "$names" | wc -l | tr -d ' ')))
  fi
  # 3. SOFT: large files (>1MB)
  big=""
  for p in $(present_paths); do
    b=$(find_files "$p" | while IFS= read -r f; do
      size=$(wc -c <"$f" 2>/dev/null || printf '0')
      if [ "$size" -gt 1048576 ] 2>/dev/null; then printf '%s\n' "$f"; fi
    done)
    if [ -n "$b" ]; then big="$big$b
"; fi
  done
  big=$(printf '%s' "$big" | sed '/^$/d')
  if [ -n "$big" ]; then warn "large files (>1MB) — review:"; printf '%s\n' "$big" | sed 's|^|    |' >&2; fi

  info ""
  if [ "$SCAN_HARD" -eq 0 ]; then ok "no secret-format content, no key files — safe to back up"
  else warn "$SCAN_HARD hard finding(s) — move these secrets into AnB, don't pack them"; fi
  return 0
}

# keep only the newest $keep backups; older ones are pruned
prune_old() {
  outdir="$1"; keep="$2"
  [ "$keep" -gt 0 ] 2>/dev/null || return 0
  files=$(ls -1 "$outdir"/dotfiles-*.age 2>/dev/null | sort || true)
  [ -n "$files" ] || return 0
  total=$(printf '%s\n' "$files" | wc -l | tr -d ' ')
  excess=$((total - keep))
  [ "$excess" -gt 0 ] || return 0
  printf '%s\n' "$files" | head -n "$excess" | while IFS= read -r f; do
    rm -f "$f" && info "  retention: removed $(basename "$f")"
  done
}

# mirror retention to the rclone remote: keep only the newest $keep backups.
# Uses a flat layout (dotfiles-*.age in one dir) so names sort by timestamp,
# exactly like prune_old does locally.
prune_remote() {
  remote="$1"; keep="$2"
  [ "$keep" -gt 0 ] 2>/dev/null || return 0
  files=$(rclone lsf "$remote/" 2>/dev/null | grep -E '^dotfiles-.*\.age$' | sort || true)
  [ -n "$files" ] || return 0
  total=$(printf '%s\n' "$files" | wc -l | tr -d ' ')
  excess=$((total - keep))
  [ "$excess" -gt 0 ] || return 0
  printf '%s\n' "$files" | head -n "$excess" | while IFS= read -r f; do
    rclone deletefile "$remote/$f" 2>/dev/null && info "  remote retention: removed $f"
  done
}

# ---- backup ----------------------------------------------------------------
cmd_backup() {
  umask 077
  outdir=""; recipient=""; rfile=""; pass=0; upload=""; noupload=0; force=0; keep="$KEEP_DEFAULT"
  while [ $# -gt 0 ]; do case "$1" in
    -o) outdir="$2"; shift 2;;
    -r) recipient="$2"; shift 2;;
    -R) rfile="$2"; shift 2;;
    -p) pass=1; shift;;
    -k) keep="$2"; shift 2;;
    --upload) upload="$2"; shift 2;;
    --no-upload) noupload=1; shift;;
    --force) force=1; shift;;
    *) die "backup: unknown option '$1'";;
  esac; done
  # resolve upload target: --no-upload wins; else explicit --upload; else default.
  if [ "$noupload" = 1 ]; then upload=""
  elif [ -z "$upload" ]; then upload="$UPLOAD_DEFAULT"; fi
  [ -n "$outdir" ] || outdir="$OUTDIR_DEFAULT"
  mkdir -p "$outdir"; chmod 700 "$outdir" 2>/dev/null || true
  outdir=$(cd "$outdir" && pwd -P) || die "cannot resolve output directory: $outdir"
  command -v age >/dev/null 2>&1 || die "age not on PATH (brew install age)"

  for path in $(present_paths); do
    part=$path
    while [ "$part" != "." ]; do
      [ ! -L "$HOME/$part" ] || die "linked backup path: $part"
      part=$(dirname "$part")
    done
  done
  scan
  if [ "${SCAN_HARD:-0}" -ne 0 ]; then
    [ "$force" = 1 ] || die "danger scan found hard issues above — fix them, or re-run with --force"
    warn "proceeding despite findings (--force)"
  fi

  set --
  if   [ -n "$recipient" ]; then set -- -r "$recipient"
  elif [ -n "$rfile" ]; then [ -f "$rfile" ] || die "no such recipients file: $rfile"; set -- -R "$rfile"
  elif [ "$pass" = 1 ]; then set -- -p
  elif [ -n "${ANB_AGE_RECIPIENT:-}" ]; then set -- -r "$ANB_AGE_RECIPIENT"
  elif [ -t 0 ] || [ -t 1 ]; then warn "no recipient — using passphrase mode (-p)"; set -- -p
  else die "no recipient and not a TTY — refusing to fall back to weak encryption"
  fi

  paths=$(present_paths); [ -n "$paths" ] || die "nothing to back up"
  timestamp=$(now_ts)
  out="$outdir/dotfiles-$timestamp.age"
  workdir=$(mktemp -d "$outdir/.dotfiles-backup.XXXXXX") || die "cannot create temporary directory"
  trap 'rm -rf -- "$workdir"' 0
  trap 'exit 129' HUP
  trap 'exit 130' INT
  trap 'exit 143' TERM
  archive_tmp="$workdir/archive.tar"
  age_tmp="$workdir/archive.age"
  age_version=$(age --version) || die "could not determine age version"
  printf 'age-version: %s\ncreated-utc: %s\n' "$age_version" "$timestamp" > "$workdir/MANIFEST.txt"

  # Build and validate the tar first. A pipeline cannot reliably detect tar
  # failure under POSIX sh because it has no pipefail.
  # Enumerate members once so tar cannot recursively add a skipped symlink.
  ( cd "$HOME" &&
    find $paths \( -name '*.log' -o -name '*.pyc' -o -name '__pycache__' \
      -o -name '*.tar.gz' -o -name '.DS_Store' -o -name '.git' \) -prune -o \
      -type l -exec sh -c 'for link do printf "skipping symlink: %s\n" "$link" >&2; done' sh {} + -o \
      -print0 > "$workdir/members" &&
    tar -cf "$archive_tmp" --no-recursion --null -T "$workdir/members" &&
    tar -rf "$archive_tmp" -C "$workdir" MANIFEST.txt ) ||
    die "archive creation failed"
  [ -s "$archive_tmp" ] || die "tar produced an empty archive"
  tar_safe "$archive_tmp" || die "backup contains unsupported links or paths"
  age "$@" "$archive_tmp" > "$age_tmp" || die "encryption failed"
  [ -s "$age_tmp" ] || die "age produced empty output"
  rm -f "$archive_tmp"
  mv "$age_tmp" "$out"
  chmod 600 "$out"
  rm -rf -- "$workdir"
  trap - 0 HUP INT TERM
  ok "backup → $out ($(wc -c <"$out" | tr -d ' ') bytes)"
  prune_old "$outdir" "$keep"

  if [ -n "$upload" ]; then
    command -v rclone >/dev/null 2>&1 || die "rclone not on PATH"
    info "uploading to $upload/ ..."
    if rclone copy "$out" "$upload/"; then
      ok "uploaded → $upload/$(basename "$out")"
      prune_remote "$upload" "$keep"
    else
      warn "upload failed — local backup kept at $out"
      exit 1
    fi
  fi
}

# ---- restore (to a fresh dir, never clobbers $HOME) ------------------------
cmd_restore() {
  umask 077
  file="${1:-}"; shift 2>/dev/null || true
  [ -n "$file" ] || die "usage: restore <file.age> [-i identity] [-C dir]"
  identity=""; dest=""
  while [ $# -gt 0 ]; do case "$1" in
    -i) identity="$2"; shift 2;;
    -C) dest="$2"; shift 2;;
    *) die "restore: unknown option '$1'";;
  esac; done
  [ -n "$identity" ] || identity="${ANB_AGE_IDENTITY:-}"
  [ -n "$dest" ] || dest="./dotfiles-restored-$(now_ts)"
  [ -f "$file" ] || die "not found: $file"
  command -v age >/dev/null 2>&1 || die "age not on PATH"
  if [ -e "$dest" ] || [ -L "$dest" ]; then
    die "destination already exists: $dest (restore requires a new directory)"
  fi
  mkdir -p "$(dirname "$dest")"
  mkdir "$dest" || die "cannot create restore directory: $dest"
  set -- -d; [ -n "$identity" ] && set -- "$@" -i "$identity"
  # Decrypt to a temp tarball first so we can validate member paths BEFORE
  # extracting — a streamed `age | tar -x` would commit the write before we
  # could reject a path-traversal archive.
  workdir=$(mktemp -d "$(dirname "$dest")/.dotfiles-restore.XXXXXXXX") || die "cannot create restore stage"
  tmptar="$workdir/archive.tar"
  trap 'rm -rf -- "$workdir" "$dest"' 0
  trap 'exit 129' HUP
  trap 'exit 130' INT
  trap 'exit 143' TERM
  if ! age "$@" "$file" > "$tmptar" 2>/dev/null; then
    die "decrypt failed (wrong -i identity or passphrase?)"
  fi
  if ! tar_safe "$tmptar"; then
    die "refusing to extract $file: archive has absolute or '..' paths (possible path-traversal attack)"
  fi
  if tar -xpf "$tmptar" -C "$dest"; then
    rm -rf -- "$workdir"
    trap - 0 HUP INT TERM
    ok "restored → $dest"
    info "review it, then copy what you want into place yourself (it did NOT touch \$HOME)"
  else
    die "extract failed (archive truncated?)"
  fi
}

# ---- list ------------------------------------------------------------------
cmd_list() {
  outdir=""
  while [ $# -gt 0 ]; do case "$1" in
    -o) outdir="$2"; shift 2;;
    *) die "list: unknown option '$1'";;
  esac; done
  [ -n "$outdir" ] || outdir="$OUTDIR_DEFAULT"
  [ -d "$outdir" ] || die "$outdir does not exist"
  found=0
  for f in "$outdir"/dotfiles-*.age; do
    [ -f "$f" ] || continue
    found=1
    printf '%-46s %9s bytes\n' "$(basename "$f")" "$(wc -c <"$f" | tr -d ' ')"
  done >&2
  [ "$found" = 1 ] || info "no backups in $outdir"
}

sub="${1:-}"; shift 2>/dev/null || true
case "$sub" in
  scan)    scan; [ "${SCAN_HARD:-0}" -eq 0 ] || exit 1;;
  backup)  cmd_backup "$@";;
  restore) cmd_restore "$@";;
  list)    cmd_list "$@";;
  ""|-h|--help) cat >&2 <<EOF
dotfiles-backup.sh — age-encrypted backup of dotfiles + Claude/Codex skills

  scan                              list packable files + flag dangerous ones
  backup [-o DIR] [-r REC|-R F|-p] [-k N] [--upload REMOTE | --no-upload] [--force]
  restore <file.age> [-i IDENTITY] [-C DIR]
  list [-o DIR]

Backups auto-upload to UPLOAD_DEFAULT (currently: ${UPLOAD_DEFAULT:-<unset>}),
keeping the newest -k N locally and on the remote. Use --no-upload to skip.

Examples:
  dotfiles-backup.sh scan
  ANB_AGE_RECIPIENT=age1... dotfiles-backup.sh backup            # backs up + uploads
  ANB_AGE_RECIPIENT=age1... dotfiles-backup.sh backup --no-upload
  ANB_AGE_IDENTITY=~/key.txt dotfiles-backup.sh restore ~/dotfiles-backups/dotfiles-....age
EOF
    exit 2;;
  *) die "unknown subcommand '$sub' (scan|backup|restore|list)";;
esac
