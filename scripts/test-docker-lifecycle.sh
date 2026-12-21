#!/usr/bin/env bash
# Run as root only inside a fresh, disposable Linux VM with no network adapter.
# Usage: test-docker-lifecycle.sh TMNODE OLD_NODE NEW_NODE
set -euo pipefail
umask 077
[[ $EUID = 0 && ${TMNODE_DISPOSABLE_VM:-} = yes && $(ls /sys/class/net) = lo ]] ||
  { echo "Requires a disposable VM with only loopback, before starting Docker" >&2; exit 1; }
[[ $# = 3 ]] || exit 2
agent=$(realpath "$1")
old=$(realpath "$2")
new=$(realpath "$3")
work=$(mktemp -d)
cd "$work"
export DOCKER_HOST=unix://$work/docker.sock
unset DOCKER_CONTEXT
export TMNODE_ETC_DIR=$work/etc TMNODE_DATA_DIR=$work/data TMNODE_IMAGE_REPO=tmtest/node
dockerd --host="$DOCKER_HOST" --data-root="$work/docker-data" --exec-root="$work/exec" \
  --pidfile="$work/dockerd.pid" --iptables=false --ip6tables=false >daemon.log 2>&1 &
daemon=$!
trap 'kill "$daemon" 2>/dev/null || true' EXIT
for _ in {1..60}; do
  docker version --format '{{.Server.Version}}' 2>/dev/null && break
  sleep 1
done
docker info >/dev/null 2>&1 || { tail -20 daemon.log; exit 1; }
# Import only the supplied binaries and their runtime libraries. No registry.
mkdir -p root/srv/trust-message/data root/tmp bin
chmod 1777 root/tmp
chmod 755 root root/srv root/srv/trust-message
for binary in "$old" "$new"; do
  while read -r lib; do
    cp -L --parents "$lib" root/
  done < <(ldd "$binary" | awk '/=> \// {print $3} /^[[:space:]]*\// {print $1}')
done
chmod -R a+rX root/lib*
for tag in 0.9.1 0.9.2 0.9.3; do
  src=$new
  [[ $tag != 0.9.1 ]] || src=$old
  install -m755 "$src" root/node
  cmd='["/node"]'
  if [[ $tag = 0.9.3 ]]; then
    # Deliberately use a fresh, temporary identity to exercise automatic rollback.
    install -m755 "$(command -v busybox)" root/busybox
    cmd='["/busybox","env","STORAGE_PATH=/tmp/fresh","/node"]'
  fi
  tar -C root -cf - . | docker import -c 'USER 10001' -c "CMD $cmd" - "$TMNODE_IMAGE_REPO:v$tag" >/dev/null
done
export LOCAL_DOCKER
LOCAL_DOCKER=$(command -v docker)
cat >bin/docker <<'EOF'
#!/bin/sh
if [ "$1" = pull ]; then
  exec "$LOCAL_DOCKER" image inspect "$2" --format '{{.Id}}'
fi
exec "$LOCAL_DOCKER" "$@"
EOF
chmod +x bin/docker
export PATH="$work/bin:$PATH"
check_node() {
  docker inspect message-service | python3 -c '
import json, sys
c = json.load(sys.stdin)[0]
h = c["HostConfig"]
assert c["State"]["Running"] and c["Config"]["Image"] == sys.argv[1]
assert h["Memory"] == h["MemorySwap"] == 1073741824
assert any(u["Name"] == "nofile" and u["Hard"] == u["Soft"] == 16384 for u in h["Ulimits"])
assert h["LogConfig"]["Type"] == "json-file"
assert h["LogConfig"]["Config"]["max-size"] == "10m"
assert h["LogConfig"]["Config"]["max-file"] == "3"
assert h["RestartPolicy"]["Name"] == "unless-stopped"
assert h["NetworkMode"] == "trustme"
assert any(m["Source"] == sys.argv[2] and m["RW"] for m in c["Mounts"])
' "$TMNODE_IMAGE_REPO:v$1" "$TMNODE_DATA_DIR"
  cmp -s original.key "$TMNODE_DATA_DIR/node_identity_key"
  for _ in {1..20}; do
    if "$agent" doctor --config "$TMNODE_ETC_DIR/node.toml" --json >doctor.json; then
      echo "OK $1 limits, logs, restart policy, volume, identity, doctor"
      return
    fi
    sleep 1
  done
  python3 - <<'PYTHON'
import json
with open('doctor.json') as f:
    for check in json.load(f)['checks']:
        if check['status'] != 'ok':
            print(check['id'], check['status'])
PYTHON
  echo "doctor failed" >&2
  return 1
}
"$agent" install --public-host 127.0.0.1 --port 18501 --image "$TMNODE_IMAGE_REPO:v0.9.1" >install.log
cp "$TMNODE_DATA_DIR/node_identity_key" original.key
check_node 0.9.1
"$agent" update --node-version 0.9.2 --json >update.json
grep -q '"state": "succeeded"' update.json
check_node 0.9.2
good_id=$(docker inspect --format '{{.Id}}' message-service)
if "$agent" update --node-version 0.9.3 --json >rollback.json; then
  echo 'Expected rollback' >&2
  exit 1
fi
grep -q '"state": "rolled_back"' rollback.json
[[ $(docker inspect --format '{{.Id}}' message-service) = "$good_id" ]]
if docker inspect --type container message-service.prev >/dev/null 2>&1; then
  echo 'Unexpected previous container after rollback' >&2
  exit 1
fi
check_node 0.9.2
echo 'OK automatic rollback'
