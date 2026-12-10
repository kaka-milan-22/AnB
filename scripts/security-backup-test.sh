#!/usr/bin/env bash
# Offline round trip. All user paths and upload calls belong to this fixture.
set -euo pipefail
umask 077
scripts=$(cd "$(dirname "$0")" && pwd)
fixture=$(mktemp -d)
trap 'rm -rf -- "$fixture"' EXIT
export HOME="$fixture/home" TMPDIR="$fixture/temp" PATH="$fixture/bin:$PATH"
unset ANB_AGE_IDENTITY ANB_AGE_RECIPIENT ANB_BOB_PASSWORD ANB_BOB_DIR ANB_ALICE_DIR
mkdir -p "$HOME" "$TMPDIR" "$fixture/bin"
printf '#!/bin/sh\necho unexpected-upload >> "$HOME/upload-log"\nexit 1\n' > "$fixture/bin/rclone"
chmod +x "$fixture/bin/rclone"
age-keygen -o "$fixture/identity" 2>/dev/null
recipient=$(age-keygen -y "$fixture/identity")
printf 'export API_KEY=synthetic_sample_value_12345\n' > "$HOME/.zshrc"
backup="$scripts/dotfiles-backup.sh"
if sh "$backup" backup -r "$recipient" --no-upload >"$fixture/log" 2>&1; then exit 1; fi
if grep -q synthetic_sample "$fixture/log"; then exit 1; fi
sh "$backup" backup -r "$recipient" --no-upload --force >>"$fixture/log" 2>&1
archives=("$HOME"/dotfiles-backups/*.age)
sh "$backup" restore "${archives[0]}" -i "$fixture/identity" -C "$fixture/restored" >>"$fixture/log" 2>&1
cmp "$HOME/.zshrc" "$fixture/restored/.zshrc"
if sh "$backup" backup --force -r invalid >>"$fixture/log" 2>&1; then exit 1; fi
test ! -e "$HOME/upload-log"
ln -s "$fixture/restored/.zshrc" "$HOME/.zprofile"
if sh "$backup" backup -r "$recipient" --force --no-upload >>"$fixture/log" 2>&1; then exit 1; fi
if bash "$scripts/anb-vault.sh" restore alice "${archives[0]}" -d "$HOME" --force >>"$fixture/log" 2>&1; then exit 1; fi
grep -q 'refusing to replace HOME' "$fixture/log"
mkdir -p "$HOME/.anb/alice"
echo '{}' > "$HOME/.anb/alice/vault.json"
bash "$scripts/anb-backup.sh" alice "$fixture/state.age" -r "$recipient"
age -d -i "$fixture/identity" "$fixture/state.age" | tar -xOf - vault.json | cmp - "$HOME/.anb/alice/vault.json"
if bash "$scripts/anb-backup.sh" alice "$fixture/state.age" -r invalid 2>/dev/null; then exit 1; fi
age -d -i "$fixture/identity" "$fixture/state.age" > /dev/null
mkdir -p "$HOME/.ssh"
echo 'synthetic-key-file' > "$HOME/.ssh/xc_pass_key.keyx"
cat > "$fixture/bin/rclone" <<'STUB'
#!/bin/sh
case "$1" in
  copyto) cp "$5" "$HOME/mock-remote.age" ;;
  lsf) exit 0 ;;
  *) exit 1 ;;
esac
STUB
ANB_AGE_RECIPIENT="$recipient" bash "$scripts/backup_pass.sh" backup
age -d -i "$fixture/identity" "$HOME/mock-remote.age" | tar -xOf - xc_pass_key.keyx | cmp - "$HOME/.ssh/xc_pass_key.keyx"
echo 'Synthetic backup checks passed'
