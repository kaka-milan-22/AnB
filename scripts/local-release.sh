# Only sourced by a development checkout. No shell code is loaded from Git config.
dispatch_release(){
  local root release remote tool=$1
  shift
  root=$(cd -P "$(dirname "$0")/.." && pwd)
  [[ -e $root/.git && ! -d $root/scripts/codecs ]] || return 0
  release=$(git -C "$root" config --local --get anb.release) || return 0
  [[ $release =~ ^/Library/AnB/AnB-v5\.[0-9]+\.[0-9]+-darwin-arm64$ && -d $release/scripts/codecs && ! -L $release ]] || exit 1
  remote=$(git -C "$root" config --local --get anb.remote || true)
  export ANB_BACKUP_REMOTE=${ANB_BACKUP_REMOTE:-$remote}
  exec "$release/scripts/$tool" "$@"
}
