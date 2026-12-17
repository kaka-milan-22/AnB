#!/bin/bash -p
set -euo pipefail
umask 077
here=$(cd -P "$(dirname "$0")" && pwd)
if [[ ! -d $here/codecs && -f $here/local-release.sh ]]; then
  source "$here/local-release.sh"
  dispatch_release anb-restore.command "$@"
fi
ulimit -c 0
export PATH=/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/usr/local/bin
unset ANB_BOB_PASSWORD DOCKER_CONTEXT DOCKER_HOST DOCKER_TLS DOCKER_TLS_VERIFY DOCKER_API_VERSION DOCKER_CERT_PATH
command -v uv >/dev/null || { echo 'Install uv first (brew install uv).' >&2; exit 1; }
exec uv run --no-project --python 3.13 python -I -B "$(cd -P "$(dirname "$0")" && pwd)/anb_restore.py" "$@"
