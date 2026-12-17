#!/bin/bash -p
# Candidate wrapper around the existing 401 packer, after deployment cutover.
set -euo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/usr/local/bin
source /Library/AnB/scripts/deployment.sh
export ANB_V4_BACKUP_IMAGE="$I"
export ANB_V4_DOCKER=/usr/local/bin/docker
exec "$(dirname "$0")/../anb-vault-v4.sh" "$@"
