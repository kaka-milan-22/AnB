#!/bin/bash -p
set -euo pipefail
umask 077
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
unset ANB_BOB_PASSWORD DOCKER_CONTEXT DOCKER_TLS_VERIFY DOCKER_CERT_PATH DOCKER_API_VERSION DOCKER_HOST DOCKER_TLS
fail(){ echo "AnB 启动检查失败：$*" >&2; exit 1; }
[[ $EUID != 0 && $HOME == /Users/"$(id -un)" ]] || fail '请使用当前登录 账户，不要 sudo'
case "${1:-}" in ''|--check) ;; *) fail '仅支持 --check 或无参数启动';; esac
A=/Library/AnB/bin/alice
source /Library/AnB/scripts/deployment.sh
secure_file "$A"
V=anb-state
command -v "$A" /usr/local/bin/docker /usr/bin/jq >/dev/null || fail '缺少 Alice、Docker 或 jq'
"$A" doctor --installation >/dev/null || fail 'Signer 或 IPC 校验失败'
"$A" version | grep '^alice v5\.' >/dev/null || fail '需要 Alice v5'
cfg=$(mktemp -d /tmp/anb-start.XXXXXXXX)
trap 'rm -rf -- "$cfg"' EXIT
export DOCKER_CONFIG="$cfg"
local_docker(){ /usr/local/bin/docker --host "unix://$HOME/.orbstack/run/docker.sock" "$@"; }
ready(){ local_docker version --format '{{.Server.Version}}' >/dev/null 2>&1; }
if ! ready; then
  [[ ${1:-} != --check ]] || fail 'OrbStack 尚未就绪'
  echo '正在启动 OrbStack…'
  /usr/bin/open -g -a OrbStack
  until ready; do
    (( SECONDS < 90 )) || fail '等待 OrbStack 超时'
    sleep 2
  done
fi
meta=$(local_docker inspect --type container -f '{{.Id}} {{.Image}} {{range .Mounts}}{{.Name}}:{{.Destination}}{{end}} {{json .HostConfig.PortBindings}} {{.Config.Tty}} {{.Config.OpenStdin}}' anb-bob) || fail '找不到生产容器'
[[ $meta == "$C $I $V:/state "'{"8443/tcp":[{"HostIp":"127.0.0.1","HostPort":"8443"}]} true true' ]] || fail '生产容器、镜像、Volume、端口或 TTY 不匹配'
[[ $(local_docker volume inspect -f '{{.Driver}}:{{if .Options}}custom{{else}}default{{end}}:{{.CreatedAt}}' "$V") == 'local:default:2026-12-17T10:55:22+08:00' ]] || fail 'Volume 身份或挂载参数不匹配'
case $(local_docker inspect -f '{{.State.Status}}' "$C") in
  running) echo '生产 Bob 已运行，正在核验 Policy…' ;;
  exited|created)
    [[ ${1:-} != --check ]] || fail 'Bob 已停止'
    [[ -t 0 && -t 1 ]] || fail '请在 Terminal 中启动'
    if lsof -nP -iTCP:8443 -sTCP:LISTEN >/dev/null; then fail '8443 已被占用'; fi
    echo '请在 Bob master password 提示后输入密码。看到 SERVING 后依次按 Ctrl+P、Ctrl+Q，保持后台运行。'
    local_docker start -ai "$C" || fail '启动未完成，请检查 Bob 输出'
    ;;
  *) fail '容器状态异常，未执行操作' ;;
esac
"$A" --profile prod policy check | jq -e --arg fp "$FP" --argjson rev "$REV" '
  select(.version == 401 and .status == "ok" and .revision >= $rev
    and .identity == "operator" and .role == "operator"
    and .sha256 == $fp
    and .rate_limit == 60)' >/dev/null || fail '无法确认 Bob 已解锁或 Policy 不匹配，未重启容器'
echo 'AnB 生产环境已就绪 · 127.0.0.1:8443 · prod Policy 401 OK'
