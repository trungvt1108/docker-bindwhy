# Commands and output are recorded directly through a Linux PTY.
set -eu
stty cols 100 rows 32
PS4='$ '
set -x
docker exec bwdemo touch /data/uploads/check && exit 3
stat -c '%a %n' "$BW_DEMO_PATH"
bindwhy bwdemo /data/uploads --write || result=$?
{ set +x; } 2>/dev/null
test "${result:-0}" -eq 1
