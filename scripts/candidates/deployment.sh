# Sourced by the installed startup and backup scripts. No shell code in manifest.
secure_file(){
  local mode
  [[ ! -L $1 && $(stat -f %u "$1") == 0 && $(ls -lde "$1" | wc -l) -eq 1 ]] || return 1
  mode=$(stat -f %Lp "$1")
  (( (8#$mode & 0022) == 0 ))
}
for f in / /Library /Library/AnB /Library/AnB/bin /Library/AnB/deployment; do secure_file "$f"; done
read -r C I FP REV EXTRA < /Library/AnB/deployment
[[ $C =~ ^[0-9a-f]{64}$ && $I =~ ^sha256:[0-9a-f]{64}$ && $FP =~ ^[0-9a-f]{64}$ &&
   $REV =~ ^[1-9][0-9]{0,14}$ && $REV -ge 2 && -z $EXTRA ]]
