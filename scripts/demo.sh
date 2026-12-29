#!/usr/bin/env bash
# Capture only the real terminal session. Render the transcript as an ordinary user.
set -euo pipefail
[[ $(id -u) == 0 && $# == 1 && $1 == /* && ! -e $1 ]]
for tool in bindwhy docker script stat; do command -v "$tool" >/dev/null; done
python3 -c 'import sys; assert sys.platform == "linux"'
"$(dirname "$(command -v bindwhy)")/python" -I -c 'from bindwhy.inspector import environment; environment()'
work=$(mktemp -d "${BINDWHY_TMP:-/tmp}/bindwhy-demo.XXXXXXXX")
cid=
cleanup() {
  if [[ -n $cid ]]; then docker rm -f "$cid" >/dev/null; fi
  rm -rf -- "$work"
}
trap cleanup EXIT
mkdir -p "$work/data/uploads"
chown 1000:1000 "$work/data"
chmod 0700 "$work/data"
chown 33:33 "$work/data/uploads"
chmod 0777 "$work/data/uploads"
cid=$(docker run -d --name bwdemo --network none --user 33:33 --cap-drop ALL --mount "type=bind,src=$work/data,dst=/data" python:3.12.10-slim-bookworm sleep 300)
export BW_DEMO_PATH="$work/data/uploads" TERM=xterm-256color LC_ALL=C
unset NO_COLOR
script -qec 'bash docs/demo.tape' /dev/null >"$work/tty"
grep -q 'Permission denied' "$work/tty"
grep -q 'PARENT_TRAVERSAL_DENIED  /data' "$work/tty"
grep -q 'UID 33 cannot traverse /data' "$work/tty"
test ! -e "$work/data/uploads/check"
( set -C; cat "$work/tty" > "$1" )
