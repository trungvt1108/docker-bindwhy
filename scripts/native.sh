#!/usr/bin/env bash
set -euo pipefail
[[ $(id -u) == 0 ]] || { echo 'Run on a disposable rootful lab with sudo.' >&2; exit 2; }
[[ $# == 2 && -f $2 && $2 == *.whl ]] || { echo 'Usage: sudo bash scripts/native.sh /absolute/path/to/python /absolute/path/to/verified.whl' >&2; exit 2; }
test -z "${PYTHONOPTIMIZE:-}${PYTEST_ADDOPTS:-}${PYTEST_PLUGINS:-}" || exit 2
export DOCKER_HOST=${DOCKER_HOST:-unix:///var/run/docker.sock}
test -z "${DOCKER_CONTEXT:-}" || { echo 'Use the local default context.'; exit 2; }
case "${DOCKER_HOST:-unix:///var/run/docker.sock}" in
unix:///var/run/docker.sock|unix:///run/docker.sock) ;;
*) echo "Only a local Engine is supported.";exit 2 ;;
esac
for tool in docker setfacl getfacl chattr lsattr setpriv findmnt mount umount sha256sum; do command -v "$tool" >/dev/null || { echo "Missing $tool";exit 2; };done
"$1" -I -c 'import sys, bindwhy,pytest,pytest_cov,coverage;from bindwhy.inspector import environment;environment();print(sys.version.split()[0],bindwhy.__version__)'
image=python:3.12.10-slim-bookworm
docker image inspect --format '{{.Id}}' "$image" || docker pull "$image"
docker info --format '{{.ServerVersion}} {{.Driver}}'
test -S /var/run/docker.sock
export BINDWHY_TMP=${BINDWHY_TMP:-/tmp}
findmnt -no FSTYPE -T "$BINDWHY_TMP" | grep -Ex 'ext4|xfs|btrfs'
private=$(mktemp -d "$BINDWHY_TMP/bindwhy-preflight.XXXXXXXX")
trap 'chattr -i "$private/control" 2>/dev/null || true; rm -f -- "$private/control"; rmdir -- "$private"' EXIT
touch "$private/control"
setfacl -m u:33:r-- -- "$private/control"
getfacl -acEn "$private/control" | grep -qx 'user:33:r--'
chattr +i "$private/control" || { echo 'BLOCKED immutable control'; exit 2; }
chattr -i "$private/control"
exec_path=$(realpath "$1" -s)
"$exec_path" scripts/benchmark.py --wheel "$2"
