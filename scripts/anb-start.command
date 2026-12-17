#!/bin/bash -p
set -euo pipefail
umask 077
here=$(cd -P "$(dirname "$0")" && pwd)
if [[ ! -d $here/codecs && -f $here/local-release.sh ]]; then
  source "$here/local-release.sh"
  dispatch_release anb-start.command "$@"
fi
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
unset ANB_BOB_PASSWORD DOCKER_CONTEXT DOCKER_TLS_VERIFY DOCKER_CERT_PATH DOCKER_API_VERSION DOCKER_HOST DOCKER_TLS
fail(){ echo "AnB startup check failed: $*" >&2; exit 1; }
[[ $EUID != 0 && $HOME == /Users/"$(id -un)" ]] || fail 'run as the logged-in user without sudo'
case "${1:-}" in ''|--check) ;; *) fail 'expected --check or no arguments';; esac
A=/Library/AnB/bin/alice
source /Library/AnB/scripts/deployment.sh
secure_file "$A"
V=
record=/Library/AnB/recovery.json
if [[ -e $record || -L $record ]]; then
  secure_file "$record"
  jq -e --arg c "$C" --arg i "$I" --arg f "$FP" --argjson r "$REV" '
    .container==$c and .image==$i and .operator==$f and .revision==$r
    and (.volume|test("^[0-9a-f]{64}$")) and (.created|length>0)' "$record" >/dev/null || fail 'recovery manifest mismatch'
  V=$(jq -er .volume "$record")
  created=$(jq -er .created "$record")
fi
command -v "$A" /usr/local/bin/docker /usr/bin/jq >/dev/null || fail 'missing Alice, Docker or jq'
"$A" doctor --installation >/dev/null || fail 'signer or IPC verification failed'
"$A" version | grep '^alice v5\.' >/dev/null || fail 'Alice v5 required'
cfg=$(mktemp -d /tmp/anb-start.XXXXXXXX)
trap 'rm -rf -- "$cfg"' EXIT
export DOCKER_CONFIG="$cfg"
local_docker(){ /usr/local/bin/docker --host "unix://$HOME/.orbstack/run/docker.sock" "$@"; }
ready(){ local_docker version --format '{{.Server.Version}}' >/dev/null 2>&1; }
if ! ready; then
  [[ ${1:-} != --check ]] || fail 'OrbStack is not ready'
  echo 'Starting OrbStack...'
  /usr/bin/open -g -a OrbStack
  until ready; do
    (( SECONDS < 90 )) || fail 'OrbStack startup timed out'
    sleep 2
  done
fi
# Pre-recovery installations pin the immutable container ID in deployment.
if [[ -z $V ]]; then
  V=$(local_docker inspect --type container -f '{{range .Mounts}}{{.Name}}{{end}}' "$C")
  [[ $V =~ ^[a-zA-Z0-9][a-zA-Z0-9_.-]+$ ]] || fail 'expected a named volume'
  created=$(local_docker volume inspect -f '{{.CreatedAt}}' "$V")
fi
meta=$(local_docker inspect --type container -f '{{.Id}} {{.Image}} {{range .Mounts}}{{.Name}}:{{.Destination}}{{end}} {{json .HostConfig.PortBindings}} {{.Config.Tty}} {{.Config.OpenStdin}}' anb-bob-prod) || fail 'production container not found'
[[ $meta == "$C $I $V:/state "'{"8443/tcp":[{"HostIp":"127.0.0.1","HostPort":"8443"}]} true true' ]] || fail 'production container, image, volume, port or TTY mismatch'
[[ $(local_docker volume inspect -f '{{.Driver}}:{{if .Options}}custom{{else}}default{{end}}:{{.CreatedAt}}' "$V") == "local:default:$created" ]] || fail 'volume identity or mount options mismatch'
case $(local_docker inspect -f '{{.State.Status}}' "$C") in
  running) echo 'Bob is running. Checking policy...' ;;
  exited|created)
    [[ ${1:-} != --check ]] || fail 'Bob is stopped'
    [[ -t 0 && -t 1 ]] || fail 'interactive terminal required'
    if lsof -nP -iTCP:8443 -sTCP:LISTEN >/dev/null; then fail 'port 8443 is already in use'; fi
    echo 'Enter the password at the Bob master password prompt. After SERVING, press Ctrl+P then Ctrl+Q to detach.'
    local_docker start -ai "$C" || fail 'startup incomplete, check Bob output'
    ;;
  *) fail 'unexpected container state, no action taken' ;;
esac
"$A" --profile prod policy check | jq -e --arg fp "$FP" --argjson rev "$REV" '
  select(.version == 401 and .status == "ok" and .revision >= $rev
    and .identity == "operator" and .role == "operator"
    and .sha256 == $fp
    and .rate_limit == 60)' >/dev/null || fail 'could not verify Bob unlock state and policy, container not restarted'
echo 'AnB ready: 127.0.0.1:8443, prod policy 401 OK'
