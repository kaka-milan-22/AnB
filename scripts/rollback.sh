#!/bin/bash -p
set -euo pipefail
[[ $# == 0 ]] || exit 2
exec "$(dirname "$0")/upgrade.sh" --rollback
