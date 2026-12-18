#!/bin/bash -p
# Run from an independently verified, administrator-owned Darwin release.
set -euo pipefail
umask 077
export PATH=/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/usr/local/bin
unset DOCKER_CONTEXT DOCKER_TLS_VERIFY DOCKER_CERT_PATH DOCKER_API_VERSION DOCKER_TLS ANB_BOB_PASSWORD
export DOCKER_HOST="unix://$HOME/.orbstack/run/docker.sock"
fail(){ echo "Upgrade stopped: $*" >&2; exit 1; }
case ${1:---check} in
  --help) echo 'upgrade.sh [--check|--apply|--rollback]  See docs/upgrade.md'; exit ;;
  --check|--apply|--rollback) mode=${1:---check} ;;
  *) fail 'unknown option' ;;
esac
[[ $# -le 1 && $EUID != 0 ]] || fail 'run as the logged-in operator'
B=/Library/AnB
R=$(cd -P "$(dirname "$0")/.." && pwd)
A=$B/bin/alice
image=@IMAGE@
cli=@ALICE@
[[ $R == "$B/AnB-v5.0.5-darwin-arm64" && $cli =~ ^[a-f0-9]{64}$ && $image =~ ^sha256:[a-f0-9]{64}$ ]] || fail 'use installed release'
source "$B/scripts/deployment.sh"
for f in "$R" "$R/scripts" "$R/scripts/upgrade.sh" "$B/scripts" "$B/scripts/install.sh" "$B/cli.sha256"; do secure_file "$f"; done
pin(){ printf '%s  %s\n' "$1" "$2" | shasum -a 256 -c - --quiet; }
pin "$cli" "$R/alice"
secure_file "$B/alice-signer.sha256"
[[ $(cat "$B/alice-signer.sha256") == @SIGNER@ ]] || fail 'signer 1.0.2 requires administrator enrollment first. See docs/upgrade.md'
pin @SIGNER@ "$B/bin/alice-signer"
cmp "$R/alice-signer" "$B/bin/alice-signer"
cmp "$R/scripts/install.sh" "$B/scripts/install.sh"
state=$B/rollback-505
prod=anb-bob-prod
previous=anb-bob-prod-previous-503
stage=anb-bob-stage-505
container_name(){ docker inspect --type container -f '{{.Name}}' "$1"; }
writers(){ docker ps --no-trunc -q --filter "volume=$volume"; }
publish(){
  local tmp
  tmp=$(sudo mktemp "$B/.manifest.XXXXXXXX")
  sudo install -o root -g wheel -m 644 "$1" "$tmp"
  sudo mv -f "$tmp" "$2"
}
record(){
  local path
  path=$(mktemp)
  printf '%s %s %s %s\n' "$1" "$2" "$FP" "$REV" > "$path"
  publish "$path" "$B/deployment"
  unlink "$path"
  if [[ -f $state/recovery.json ]]; then
    path=$(mktemp)
    jq --arg c "$1" --arg i "$2" '.container=$c | .image=$i' "$state/recovery.json" > "$path"
    publish "$path" "$B/recovery.json"
    unlink "$path"
  fi
}
start(){
  if [[ -z $(writers) ]]; then
    echo 'Enter the Bob master password. After SERVING press Ctrl+P then Ctrl+Q.'
    docker start -ai "$1"
  fi
  [[ $(writers) == "$1" ]]
  "$R/scripts/anb-start.command" --check
  "$A" --profile prod doctor
  docker exec "$1" /bob version
}
if [[ $mode == --rollback ]]; then
  [[ -t 0 && -t 1 ]] || fail 'interactive terminal required'
  secure_file "$state"; secure_file "$state/ids"
  read -r old oldImage oldCli new volume fp rev < "$state/ids"
  [[ $fp == "$FP" && $rev == "$REV" && ( $C == "$new" || $C == "$old" ) ]] || fail 'deployment changed'
  [[ $(docker inspect -f '{{.Image}} {{range .Mounts}}{{.Name}}{{end}}' "$old") == "$oldImage $volume" ]]
  [[ $(docker inspect -f '{{.Image}} {{range .Mounts}}{{.Name}}{{end}}' "$new") == "$image $volume" ]]
  # Old Bob cannot open a Vault or Policy containing extended key names.
  [[ $(docker inspect -f '{{.State.Status}}' "$new") == created ]] || fail 'v5.0.5 has already run. Review Vault and Policy compatibility offline before rollback.'
  sudo -v
  [[ -z $(writers) || $(writers) == "$old" ]] || fail 'unexpected writer'
  if [[ $(container_name "$new") == /$prod ]]; then docker rename "$new" "$stage"; fi
  if [[ $(container_name "$old") == /$previous ]]; then docker rename "$old" "$prod"; fi
  [[ $(container_name "$old") == /$prod ]]
  record "$old" "$oldImage"
  sudo "$B/scripts/install.sh" rollback "$oldCli"
  start "$old"
  exit
fi
[[ $I == sha256:7f59b29ea96d51e2cacfa52971189c72a72a333d854b2d554ed7a7a5c543ce3b ]] || fail 'expected official v5.0.3 arm64 image'
[[ ! -e $state && ! -L $state ]] || fail 'previous transition exists, inspect rollback records'
"$R/scripts/anb-start.command" --check
"$R/scripts/vault.sh" backup-all --check
[[ $(docker image inspect -f '{{.Id}} {{.Os}}/{{.Architecture}}' "$image") == "$image linux/arm64" ]]
[[ -z $(docker ps -aq --filter "name=^/$stage$" --filter "name=^/$previous$") ]] || fail 'reserved container name in use'
volume=$(docker inspect -f '{{range .Mounts}}{{.Name}}{{end}}' "$C")
[[ $(writers) == "$C" ]]
oldCli=$(cat "$B/cli.sha256")
pin "$oldCli" "$B/bin/alice-$oldCli"
docker inspect "$C" | jq -e '.[0] | .Config.User=="65532:65532" and .Path=="/bob" and .Args==["serve","--dir","/state","--addr",":8443"] and
(.HostConfig | .NetworkMode=="bridge" and .ReadonlyRootfs and .CapDrop==["ALL"] and .SecurityOpt==["no-new-privileges"] and .RestartPolicy.Name=="no" and (.AutoRemove|not) and .Memory==536870912 and .MemorySwap==1073741824 and .NanoCpus==2000000000 and .PidsLimit==128 and .LogConfig=={"Type":"json-file","Config":{"max-size":"20m","max-file":"5"}})' >/dev/null || fail 'custom deployment requires manual review'
[[ $mode == --apply ]] || { echo 'Upgrade preflight passed.'; exit; }
[[ -t 0 && -t 1 ]] || fail 'interactive terminal required'
"$R/scripts/vault.sh" backup-all
sudo -v
sudo mkdir -m 755 "$state"
if [[ -f $B/recovery.json ]]; then sudo install -m 644 "$B/recovery.json" "$state/recovery.json"; fi
new=$(docker create -it --name "$stage" --restart=no --read-only --cap-drop ALL --security-opt no-new-privileges \
  --memory=512m --memory-swap=1g --cpus=2 --pids-limit=128 --log-driver=json-file --log-opt max-size=20m --log-opt max-file=5 \
  --mount "type=volume,src=$volume,dst=/state,volume-nocopy" -p 127.0.0.1:8443:8443 "$image")
[[ $new =~ ^[a-f0-9]{64}$ ]]
file=$(mktemp)
printf '%s %s %s %s %s %s %s\n' "$C" "$I" "$oldCli" "$new" "$volume" "$FP" "$REV" > "$file"
publish "$file" "$state/ids"
unlink "$file"
trap 'echo "Interrupted. Inspect container status and see docs/upgrade.md before rollback." >&2' EXIT
sudo "$B/scripts/install.sh" cli "$R/alice" "$cli"
"$R/scripts/anb-start.command" --check
[[ $(writers) == "$C" ]]
docker stop -t 60 "$C"
[[ -z $(writers) && $(docker inspect -f '{{.State.ExitCode}}' "$C") == 0 ]]
docker rename "$C" "$previous"
docker rename "$new" "$prod"
record "$new" "$image"
start "$new"
"$R/scripts/vault.sh" backup-all --check
trap - EXIT
echo 'Upgrade verified. Update the local checkout release path as documented.'
