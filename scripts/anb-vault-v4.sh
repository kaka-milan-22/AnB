#!/bin/bash -p
if [[ $# == 4 && $* == 'backup bob --container anb-bob-prod' ]]; then set -- backup-all; fi
exec "$(dirname "$0")/vault.sh" "$@"
