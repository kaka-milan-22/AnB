#!/bin/bash -p
set -euo pipefail
umask 077
here=$(cd -P "$(dirname "$0")" && pwd)
if [[ ! -d $here/codecs && -f $here/local-release.sh ]]; then
  source "$here/local-release.sh"
  dispatch_release anb-backup-all.sh "$@"
fi
ulimit -c 0
export PATH=/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/usr/local/bin
unset ANB_BOB_PASSWORD DOCKER_CONTEXT DOCKER_TLS_VERIFY DOCKER_CERT_PATH DOCKER_API_VERSION DOCKER_TLS
export DOCKER_HOST=unix://$HOME/.orbstack/run/docker.sock
[[ $EUID != 0 && $HOME == /Users/"$(id -un)" ]] || exit 1
B=/Library/AnB
scripts=$(cd -P "$(dirname "$0")" && pwd)
R=$(cd "$scripts/.." && pwd)
T=$R/scripts/vault.sh
M=$R/scripts/codecs/darwin-arm64
pin(){ printf '%s  %s\n' "$1" "$2" | shasum -a 256 -c - --quiet; }
codec=@DARWIN_CODEC@
[[ $codec =~ ^[a-f0-9]{64}$ ]] || { echo 'Use the verified Darwin release package.' >&2; exit 1; }
pin "$codec" "$M"
pin @LINUX_CODEC@ "$R/scripts/codecs/linux-arm64"
pin @HELPER@ "$T"
source "$B/scripts/deployment.sh"
if [[ -e $B/recovery.json || -L $B/recovery.json ]]; then
  secure_file "$B/recovery.json"
  jq -e --arg fp "$FP" --argjson rev "$REV" --arg c "$C" --arg i "$I" '.operator==$fp and .revision==$rev and .container==$c and .image==$i and .revision>=5' "$B/recovery.json" >/dev/null
fi
[[ $REV -ge 4 ]]
secure_file "$B/cli.sha256"
secure_file "$B/alice-signer.sha256"
cli=$(cat "$B/cli.sha256")
[[ $(cat "$B/alice-signer.sha256") == @SIGNER@ ]]
[[ $cli =~ ^[0-9a-f]{64}$ ]]
[[ $I == @IMAGE@ || $I == sha256:aedeb6679474f87e453dc065e90b0bc2a8c70d5f440ccd92efc1f95f565393d0 ||
   $I == sha256:7f59b29ea96d51e2cacfa52971189c72a72a333d854b2d554ed7a7a5c543ce3b ||
   $I == sha256:9e4aa3f10e9738064e2492f4f50a806fcd512b68836d5ea83a19b68f93c834f6 || $I == sha256:344f9afa22903f6d8ca1547f51655ec3e3c664cb07c4e018c2b103f296843b3b ]]
pin "$cli" "$B/bin/alice-$cli"
pin @SIGNER@ "$B/bin/alice-signer"
codesign --verify --strict "$B/bin/alice-signer"
[[ $(docker inspect -f '{{.Id}} {{.Image}} {{.State.Status}}' anb-bob-prod) == "$C $I running" ]]

remote=${ANB_BACKUP_REMOTE:-}
if [[ ${1:-} == --help ]]; then echo 'backup-all [--check] Upload 10 encrypted generations to Google Drive. No local retention.'; exit; fi
[[ $# == 0 || ( $# == 1 && $1 == --check ) ]] || exit 1
command -v uv >/dev/null
[[ $remote =~ ^[A-Za-z0-9_-]+:[^/].* ]] || { echo 'Set ANB_BACKUP_REMOTE to a remote folder.' >&2; exit 1; }
command -v rclone >/dev/null
: "${ANB_AGE_RECIPIENT:?Set ANB_AGE_RECIPIENT}" "${ANB_AGE_IDENTITY:?Set ANB_AGE_IDENTITY}"
pub=$ANB_AGE_RECIPIENT
id=$ANB_AGE_IDENTITY
ca_pub=${ANB_OFFLINE_AGE_RECIPIENT:-$pub}
ca_id=${ANB_OFFLINE_AGE_IDENTITY:-$id}
[[ $pub == age1pq1* && $ca_pub == age1pq1* && -n $id && -n $ca_id ]]
if [[ $ca_pub == "$pub" ]]; then echo 'Offline CA uses the same age recipient. Store separately.'; fi
"$scripts/anb-start.command" --check
"$B/bin/alice" --profile prod policy check | jq -e --argjson r "$REV" '.revision==$r' >/dev/null
if [[ ${1:-} == --check ]]; then
  for tool in age age-keygen shasum tar; do command -v "$tool" >/dev/null; done
  [[ -r $id && -r $ca_id ]] || { echo 'Age identity unavailable.' >&2; exit 1; }
  rclone lsf --max-depth 1 -- "$remote" >/dev/null
  echo 'Deployment, tools, identity paths and remote listing verified. Upload and decryption not tested.'
  exit 0
fi
[[ -t 0 && -t 1 ]] || exit 1
export ANB_V4_BACKUP_IMAGE="$I" ANB_V4_DOCKER=/usr/local/bin/docker
base=/private/tmp/anb-full-$UID
[[ ! -L $base ]] && { [[ -d $base ]] || mkdir -m 700 "$base"; }
[[ ! -L $base && -O $base && $(stat -f %Lp "$base") == 700 ]] || exit 1
out=$(mktemp -d "$base/rev${REV}-$(date -u +%Y%m%dT%H%M%SZ)-XXXXXXXX")
echo "Temporary staging: $out"
trap 'echo "Incomplete backup. See $out (line $LINENO)." >&2' ERR
cd "$out"
mkdir offline
"$T" backup bob --container anb-bob-prod --no-upload -k 0 -o "$out"
set -- anb-401-bob-*.tar.age
[[ $# == 1 && -s $1 ]]
digest=$(shasum -a 256 < "$1" | awk '{print $1}')
"$T" verify bob "$1" --sha256 "$digest"
sudo -v
secure_file "$B/production"
stage=$(sudo mktemp -d "$B/production/backup-codec.XXXXXXXX")
[[ $stage == "$B/production/backup-codec."???????? ]]
cleanup(){ sudo /bin/rm -f "$stage/codec"; sudo /bin/rmdir "$stage"; }
trap cleanup EXIT
sudo install -o root -g wheel -m 700 "$M" "$stage/codec"
[[ $(sudo /usr/bin/shasum -a 256 "$stage/codec" | awk '{print $1}') == "$codec" ]]
for kind in operator offline; do
  if [[ $kind == offline ]]; then
    src=$B/production/offline; file=offline/anb-401-offline.tar.age; recipient=$ca_pub; identity=$ca_id
  else
    src=$B/profiles/prod; file=anb-401-operator.tar.age; recipient=$pub; identity=$id
  fi
  sudo "$stage/codec" pack "$kind" "$src" | age -r "$recipient" > "$file"
  digest=$(shasum -a 256 < "$file" | awk '{print $1}')
  "$T" verify "$kind" "$file" --sha256 "$digest" -i "$identity"
done
cleanup
trap - EXIT
export COPYFILE_DISABLE=1
tar -cf - -C "$B" bin/alice "bin/alice-$cli" bin/alice-signer cli.sha256 alice-signer.sha256 deployment scripts/deployment.sh scripts/install.sh production/ca.crt -C "$scripts" anb-start.command anb-backup-all.sh anb-backup-sets.py anb-restore.command anb_restore.py -C "$R" bob scripts/vault.sh scripts/codecs scripts/trusted-images.txt docs | age -r "$pub" > deployment.tar.age
docker image save "$I" | age -r "$pub" > bob-image.tar.age
for f in deployment.tar.age bob-image.tar.age; do
  age -d -i "$id" "$f" | tar -tf - >/dev/null
done
previous=$(docker ps -a --filter 'status=exited' --format '{{.Names}}' | awk '/^anb-bob-prod-previous-[0-9]+$/ && !seen++ {print}')
for name in anb-bob-prod "$previous"; do
  [[ -n $name ]] || continue
  log=anb-bob-prod.log.age
  if [[ $name != anb-bob-prod ]]; then log=anb-bob-previous.log.age; fi
  docker logs --timestamps "$name" 2>&1 | age -r "$pub" > "$log"
  age -d -i "$id" "$log" >/dev/null
done
[[ $(docker inspect -f '{{.Id}} {{.Image}} {{.State.Status}}' anb-bob-prod) == "$C $I running" ]]
shasum -a 256 ./*.age offline/*.age > SHA256SUMS
shasum -a 256 -c SHA256SUMS
shasum -a 256 SHA256SUMS
echo "Verified encrypted set. Uploading to Google Drive..."
uv run --no-project --python 3.13 python -I -B "$scripts/anb-backup-sets.py" "$out" --remote "$remote"
