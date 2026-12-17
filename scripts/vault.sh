#!/usr/bin/env bash
# AnB Wire 401 offline and live snapshots. See docs/backup.md.
set -euo pipefail
umask 077
ulimit -c 0
unset ANB_BOB_PASSWORD
usage() {
  cat <<'USAGE'
vault.sh backup-all [--check]  (macOS release only)
vault.sh backup  KIND (--dir DIR | --volume NAME | --container BOB) [-o BACKUP_DIR] [-r PQ_RECIPIENT]
                        [-k N] [--upload REMOTE | --no-upload]
vault.sh verify  KIND FILE.age [-i IDENTITY ...] [--sha256 DIGEST]
vault.sh restore KIND FILE.age --sha256 DIGEST (--dir NEW_DIR | --new-volume) [-i IDENTITY ...]
vault.sh list [-o BACKUP_DIR]

KIND: bob, offline, operator. Docker volumes support bob only.
Use --container for live Bob. Stop writers for --dir and --volume. No automatic stop, start or restore in place.
Uploads encrypted backups to ANB_BACKUP_REMOTE (opt in).
--no-upload or an empty ANB_BACKUP_REMOTE disables upload. Keep 10 per kind
locally and remotely by default. -k 0 disables both retention passes.
Encryption: -r or ANB_AGE_RECIPIENT (age1pq1...). Decryption: -i or ANB_AGE_IDENTITY.
ANB_V4_BACKUP_DIR defaults to ~/anb-backups/v4. ANB_V4_DOCKER selects a local Docker CLI.
USAGE
}
die(){ printf 'anb-vault-v4: %s\n' "$*" >&2; exit 1; }
root=$(cd -P "$(dirname "$0")/.." && pwd)
action=${1:---help}
case "$action" in
  backup-all) shift; exec "$root/scripts/anb-backup-all.sh" "$@" ;;
  -h|--help|help) usage; exit 0 ;;
  backup|verify|restore|list) shift ;;
  *) usage >&2; exit 2 ;;
esac
container= mode=pack
kind= file= dir= volume= digest= new=0 out=${ANB_V4_BACKUP_DIR:-$HOME/anb-backups/v4}
recipient=${ANB_AGE_RECIPIENT:-}
ids=()
keep=10
remote=${ANB_BACKUP_REMOTE:-}
if [[ $action != list ]]; then
  kind=${1:?missing KIND}; shift
  case $kind in bob|offline|operator) ;; *) die "unknown kind";; esac
  if [[ $action != backup ]]; then file=${1:?missing archive}; shift; fi
fi
while (($#)); do
  case "$action:$1" in
    backup:-o|list:-o) out=${2:?missing output directory}; shift 2 ;;
    backup:-k) keep=${2:?missing retention count}; shift 2 ;;
    backup:--upload) remote=${2:?missing upload destination}; shift 2 ;;
    backup:--no-upload) remote=; shift ;;
    backup:-r) recipient=${2:?missing recipient}; shift 2 ;;
    verify:-i|restore:-i) ids+=(-i "${2:?missing identity}"); shift 2 ;;
    verify:--sha256|restore:--sha256) digest=${2:?missing digest}; shift 2 ;;
    backup:--dir|restore:--dir) dir=${2:?missing directory}; shift 2 ;;
    backup:--container) container=${2:?missing container}; shift 2 ;;
    backup:--volume) volume=${2:?missing volume}; shift 2 ;;
    restore:--new-volume) new=1; shift ;;
    *) die "unexpected option $1" ;;
  esac
done
if [[ $action == list ]]; then
  for f in "$out"/anb-401-*.tar.age; do [[ -f $f ]] && printf '%s\n' "$f"; done
  exit 0
fi
for tool in age shasum; do command -v "$tool" >/dev/null || die "missing $tool"; done
tmp=$(mktemp -d "${TMPDIR:-/tmp}/anb-v4.XXXXXXXX")
pending=
cleanup(){
  if [[ -n $pending ]]; then rm -f -- "$pending"; fi
  rm -rf -- "$tmp"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
if [[ $action == backup ]]; then
  [[ $keep =~ ^(0|[1-9][0-9]*)$ ]] || die 'retention must be a non-negative integer'
  [[ $recipient == age1pq1* ]] || die 'set a hybrid PQ recipient with -r or ANB_AGE_RECIPIENT'
else
  [[ -f $file && ! -L $file ]] || die 'expected a regular .age archive'
  if ((${#ids[@]}==0)); then ids=(-i "${ANB_AGE_IDENTITY:?set ANB_AGE_IDENTITY or supply -i}"); fi
  # Pin the exact ciphertext fed to age, even if the original path changes.
  cp -- "$file" "$tmp/input.age"
  h=$(shasum -a 256 < "$tmp/input.age"); h=${h%% *}
  if [[ $action == restore || -n $digest ]]; then
    [[ $digest == "$h" ]] || die 'expected independent archive SHA-256 missing or mismatched'
  fi
fi
# Release archives include a host codec and both container architectures.
# Only a source checkout without a packaged codec directory may use Go.
build(){
  local bin="$root/scripts/codecs/$1-$2"
  if [[ -d $root/scripts/codecs ]]; then
    [[ -x $bin && ! -L $bin ]] || die "missing packaged codec $1-$2"
    cp "$bin" "$3"
    chmod 700 "$3"
    return
  fi
  command -v go >/dev/null && [[ -f $root/go.mod ]] || die 'use a complete release or Go source tree'

  (cd "$root"; CGO_ENABLED=0 GOOS="$1" GOARCH="$2" go build -mod=readonly -buildvcs=false -trimpath -o "$3" ./scripts/backup)
}
if [[ $action != backup || -n $dir ]]; then
  case $(uname -s) in Darwin) os=darwin;; Linux) os=linux;; *) die "unsupported host";; esac
  case $(uname -m) in arm64|aarch64) cpu=arm64;; x86_64) cpu=amd64;; *) die "unsupported CPU";; esac
  build "$os" "$cpu" "$tmp/codec"
fi
if [[ $action == verify ]]; then
  "$tmp/codec" verify "$kind" - "${ids[@]}" < "$tmp/input.age"
  echo "Verified $kind archive SHA-256 $h"
  exit 0
fi
# Query only deployment metadata, never environment variables or logs.
live_info(){
  "$D" container inspect --format '{{.Id}} {{.Image}} {{.State.Status}} {{.State.StartedAt}} {{.State.Pid}} {{.Path}} {{len .Mounts}} {{range .Mounts}}{{.Type}}:{{.Driver}}:{{.RW}}:{{.Destination}}:{{.Name}}{{end}} {{json .Args}}' "$container"
}
check_live(){
  local owners current
  owners=$("$D" ps --no-trunc -q --filter "volume=$volume") || die 'cannot check volume owners'
  [[ $owners == "$cid" ]] || die 'expected only the selected Bob on this volume'
  current=$(live_info) || die 'Bob unavailable'
  [[ $current == "$initial" ]] || die 'Bob restarted or changed during backup'
}
if [[ -n $volume || -n $container || $new == 1 ]]; then
  [[ $kind == bob && -z $dir ]] || die 'only Bob supports Docker, choose exactly one location'
  D=${ANB_V4_DOCKER:-docker}
  command -v "$D" >/dev/null || die 'missing local Docker CLI'
  # Match the observed identity against an independently distributed pin.
  # An explicit operator override narrows trust to exactly one local image.
  pins=()
  if [[ -n ${ANB_V4_BACKUP_IMAGE:-} ]]; then
    pins+=("custom $ANB_V4_BACKUP_IMAGE")
  else
    trust="$root/scripts/trusted-images.txt"
    [[ -f $trust && ! -L $trust ]] || die 'missing trusted image list'
    while IFS= read -r pin; do
      case $pin in ''|'#'*) continue;; esac
      pins+=("$pin")
    done < "$trust"
  fi
  (("${#pins[@]}" > 0)) || die 'empty trusted image list'
  if [[ -n $container ]]; then
    [[ -z $volume && $container =~ ^[a-zA-Z0-9][a-zA-Z0-9_.-]*$ ]] || die 'specify one Bob container only'
    initial=$(live_info)
    read -r cid actual state started pid pathbin mounts mountspec args <<< "$initial"
  fi
  image=
  for entry in "${pins[@]}"; do
    read -r expected pin <<< "$entry"
    case "$expected" in linux/arm64|linux/amd64) ;; custom) [[ -n ${ANB_V4_BACKUP_IMAGE:-} ]] || die 'invalid platform';; *) die 'invalid platform';; esac
    [[ $pin =~ ^sha256:[a-f0-9]{64}$ ]] || die 'expected an immutable sha256 image ID'
    [[ -z $container || $actual == "$pin" ]] || continue
    resolved=$("$D" image inspect --format '{{.Id}}' "$pin" 2>/dev/null) || continue
    [[ $resolved == "$pin" ]] || die 'image identity mismatch'
    platform=$("$D" image inspect --format '{{.Os}}/{{.Architecture}}' "$pin")
    [[ $expected == custom || $platform == "$expected" ]] || continue
    image=$pin
    break
  done
  [[ -n $image ]] || die 'no matching trusted Bob image installed'
  case $platform in linux/arm64|linux/amd64) ;; *) die 'unsupported Docker platform';; esac
  build linux "${platform#*/}" "$tmp/linux"
  chmod 755 "$tmp/linux"
  opts=(--rm --platform "$platform" --pull=never --read-only --network none --log-driver none --cap-drop ALL
    --security-opt no-new-privileges --ulimit core=0 --entrypoint /anb-codec
    --mount "type=bind,src=$tmp/linux,dst=/anb-codec,readonly")
  if [[ $action == backup ]]; then
    if [[ -n $container ]]; then
      [[ $cid =~ ^[a-f0-9]{64}$ && $actual == "$image" && $state == running && $pid =~ ^[1-9][0-9]*$ &&
         $pathbin == /bob && $mounts == 1 && $mountspec == volume:local:true:/state:* ]] ||
        die 'expected a running pinned Bob with one local /state volume'
      case "$args" in
        '["serve","--dir","/state","--addr",":8443"]'|'["serve","--dir","/state","--addr","127.0.0.1:8443"]') ;;
        *) die 'unsupported Bob serve arguments' ;;
      esac
      volume=${mountspec#volume:local:true:/state:}
      mode=pack-live
    fi
    [[ $volume =~ ^[a-zA-Z0-9][a-zA-Z0-9_.-]*$ ]] || die 'invalid volume name'
    if [[ $mode == pack-live ]]; then
      driver=$("$D" volume inspect --format '{{.Driver}}:{{if .Options}}custom{{else}}default{{end}}' "$volume")
      [[ $driver == local:default ]] || die 'live backup needs a plain local volume'
      check_live
    else
      "$D" volume inspect "$volume" >/dev/null
      running=$("$D" ps -q --filter "volume=$volume")
      [[ -z $running ]] || die 'volume in use; use --container for live Bob'
    fi
  fi
else
  [[ -n $dir && ! -L $dir ]] || die 'specify --dir or a Docker location'
fi
capture(){
  if [[ -n $volume ]]; then
    "$D" run "${opts[@]}" --user 65532:65532 --mount "type=volume,src=$volume,dst=/state,readonly,volume-nocopy" "$image" "$mode" bob /state
  else
    "$tmp/codec" pack "$kind" "$dir"
  fi
}
# Only consider the exact v4 filename grammar in the current flat directory.
# Count this upload first so a second run in the same second cannot prune itself.
expired_names(){
  local name found=0 pattern="^anb-401-${kind}-[0-9]{8}T[0-9]{6}Z-[a-f0-9]{12}\\.tar\\.age$"
  local LC_ALL=C
  while IFS= read -r name; do
    [[ $name =~ $pattern ]] || continue
    if [[ $name == "$current" ]]; then
      found=1
    else
      printf '%s\n' "$name"
    fi
  done
  [[ $found == 1 ]]
}

prune(){
  local where=$1 listing=$2 expired name
  expired=$(expired_names < "$listing" | LC_ALL=C sort -ru | awk -v n="$keep" 'NR >= n') ||
    die "could not confirm new archive in $where listing; skipping further retention"
  [[ -n $expired ]] || return 0
  while IFS= read -r name; do
    if [[ $where == remote ]]; then
      rclone deletefile --drive-use-trash=true -- "$remote/$name" ||
        die "failed to trash $name; local retention skipped"
    else
      [[ -f $out/$name && ! -L $out/$name ]] || continue
      rm -- "$out/$name" || die "failed to remove $name"
    fi
    printf '%s retention: removed %s\n' "$where" "$name" >&2
  done <<< "$expired"
}

publish(){
  local current=${archive##*/} f
  if [[ -n $remote ]]; then
    command -v rclone >/dev/null || die 'rclone missing; local backup saved, retention skipped'
    remote=${remote%/}
    [[ -n $remote ]] || die 'empty upload target'
    rclone copyto --checksum --immutable -- "$archive" "$remote/$current" ||
      die 'upload failed; local backup saved, retention skipped'
    printf 'Uploaded %s/%s\n' "$remote" "$current" >&2
    if [[ $keep != 0 ]]; then
      rclone lsf --files-only --max-depth 1 -- "$remote" > "$tmp/remote" ||
        die 'remote listing failed; local backup saved, retention skipped'
      prune remote "$tmp/remote"
    fi
  fi
  if [[ $keep != 0 ]]; then
    for f in "$out"/anb-401-"$kind"-*.tar.age; do
      [[ -f $f && ! -L $f && $f != *$'\n'* ]] || continue
      printf '%s\n' "${f##*/}"
    done > "$tmp/local"
    prune local "$tmp/local"
  fi
}

if [[ $action == backup ]]; then
  mkdir -p -- "$out"
  pending=$(mktemp "$out/.anb-v4.XXXXXXXX")
  capture | age -r "$recipient" > "$pending"
  if [[ $mode == pack-live ]]; then check_live; fi
  [[ -s $pending ]] || die 'empty archive'
  h=$(shasum -a 256 < "$pending"); h=${h%% *}
  archive="$out/anb-401-$kind-$(date -u +%Y%m%dT%H%M%SZ)-${h:0:12}.tar.age"
  ln "$pending" "$archive"
  printf '%s  %s\n' "$h" "$archive"
  publish
elif [[ $new == 1 ]]; then
  # Validate on the host before creating a destination. The second check
  # validates the transferred snapshot inside the isolated container.
  "$tmp/codec" verify bob - "${ids[@]}" < "$tmp/input.age"
  volume=$("$D" volume create --label anb.restore=quarantine)
  [[ $volume =~ ^[0-9a-f]{64}$ ]] || die 'expected a fresh anonymous volume'
  echo "Quarantined volume: $volume" >&2
  "$tmp/codec" send bob - "${ids[@]}" < "$tmp/input.age" |
    "$D" run -i "${opts[@]}" --user 0:0 --cap-add CHOWN --mount "type=volume,src=$volume,dst=/state,volume-nocopy" "$image" volume bob
  echo "Restored $volume (stopped; verify current policy and revocations before use)"
else
  "$tmp/codec" restore "$kind" "$dir" "${ids[@]}" < "$tmp/input.age"
  echo "Restored to $dir (offline)"
fi
