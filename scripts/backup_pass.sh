#!/usr/bin/env bash

set -euo pipefail
umask 077

backup_name="xc_pass_key.keyx"

usage() {
  printf 'Usage: %s [backup]\n       %s restore <archive.age> [-i identity]\n' "$0" "$0"
}

need_commands() {
  local dependency
  for dependency in "$@"; do
    command -v "$dependency" >/dev/null 2>&1 || {
      printf '%s is required\n' "$dependency" >&2
      exit 1
    }
  done
}

backup() (
  source_file="$HOME/.ssh/xc_pass_key.keyx"
  remote="gdrive:macbookpro"
  keep=10
  : "${ANB_AGE_RECIPIENT:?Set ANB_AGE_RECIPIENT to your age public key}"

  need_commands age rclone tar
  [ ! -L "${source_file%/*}" ] && [ ! -L "$source_file" ] && [ -f "$source_file" ] || {
    printf 'Backup source is not a regular file: %s\n' "$source_file" >&2
    exit 1
  }

  work_dir=$(mktemp -d "${TMPDIR:-/tmp}/backup-pass.XXXXXXXX")
  trap 'rm -rf -- "$work_dir"' EXIT
  trap 'exit 1' INT TERM

  timestamp=$(date -u '+%Y%m%dT%H%M%SZ')
  filename="$backup_name-$timestamp.tar.age"
  archive="$work_dir/$filename"
  age_version=$(age --version)
  printf 'age-version: %s\ncreated-utc: %s\n' "$age_version" "$timestamp" > "$work_dir/MANIFEST.txt"

  COPYFILE_DISABLE=1 tar -cf - -C "${source_file%/*}" "${source_file##*/}" -C "$work_dir" MANIFEST.txt |
    age -r "$ANB_AGE_RECIPIENT" -o "$archive"
  rclone copyto --checksum --immutable -- "$archive" "$remote/$filename"
  printf 'Uploaded %s/%s\n' "$remote" "$filename"

  # The directory is shared with AnB backups. Count only this file's versions.
  listing=$(rclone lsf --files-only --max-depth 1 -- "$remote")
  expired=$(printf '%s\n' "$listing" |
    awk '/^xc_pass_key\.keyx-[0-9]{8}T[0-9]{6}Z(\.tar)?\.age$/' |
    LC_ALL=C sort -ru | awk -v keep="$keep" 'NR > keep')

  if [ -n "$expired" ]; then
    while IFS= read -r filename; do
      rclone deletefile --drive-use-trash=true -- "$remote/$filename"
      printf 'Removed expired backup %s\n' "$filename"
    done <<< "$expired"
  fi
)

restore() (
  if [ "$#" -eq 1 ]; then
    identity="${ANB_AGE_IDENTITY:-}"
  elif [ "$#" -eq 3 ] && [ "$2" = -i ]; then
    identity="$3"
  else
    usage >&2
    exit 2
  fi
  : "${identity:?Set ANB_AGE_IDENTITY or pass -i identity}"

  archive="$1"
  case "$archive" in
    *.age) ;;
    *) printf 'Expected an .age archive: %s\n' "$archive" >&2; exit 2 ;;
  esac
  case "$archive" in
    /*) ;;
    *) archive="$PWD/$archive" ;;
  esac
  [ -f "$archive" ] || {
    printf 'Archive not found: %s\n' "$archive" >&2
    exit 1
  }

  need_commands age
  if [[ "$archive" == *.tar.age ]]; then need_commands tar; fi
  archive_dir=$(cd -- "${archive%/*}/" && pwd -P)
  restore_dir=$(mktemp -d "$archive_dir/xc-pass-restore.XXXXXXXX")
  trap 'rm -rf -- "$restore_dir"' EXIT
  trap 'exit 1' HUP INT TERM

  restored="$restore_dir/$backup_name"
  case "$archive" in
    *.tar.age)
      age -d -i "$identity" "$archive" | tar -xOf - "$backup_name" > "$restored"
      ;;
    *.age)
      age -d -i "$identity" "$archive" > "$restored"
      ;;
  esac

  trap - EXIT HUP INT TERM
  printf '%s\n' "$restored"
)

case "${1:-backup}" in
  backup)
    if [ "$#" -gt 1 ]; then usage >&2; exit 2; fi
    backup
    ;;
  restore) shift; restore "$@" ;;
  -h|--help) usage ;;
  *) usage >&2; exit 2 ;;
esac
