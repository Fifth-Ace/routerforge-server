#!/usr/bin/env bash
# Run from a checkout on the disposable target as root. Both VMs must have
# /run/rfs-disposable containing the same unique test token, and trusted SSH.
# Usage: bash tests/migration_pair.sh SOURCE_HOST PRIVATE_KEY TEST_TOKEN
set -Eeuo pipefail
trap 'echo "RESULT FAIL line $LINENO" >&2' ERR
cd "$(dirname "$0")/.."
echo PRECHECK
[[ $EUID == 0 && $# == 3 && $1 =~ ^[a-zA-Z0-9][a-zA-Z0-9.-]*$ && -f $2 && $3 =~ ^[a-f0-9]{32}$ ]]
peer=(ssh -o BatchMode=yes -o StrictHostKeyChecking=yes -i "$2" "root@$1")
[[ $(cat /run/rfs-disposable) == "$3" && $("${peer[@]}" cat /run/rfs-disposable) == "$3" ]]
before=$(cat /etc/machine-id)
[[ $before != $("${peer[@]}" cat /etc/machine-id) ]]
[[ ! -e /opt/rfs-sample && ! -e /var/lib/routerforge-server/migration/current.json ]]
echo GATES
for host in local remote; do
  check='set -e; . /etc/os-release; case "$ID:$VERSION_ID:$(uname -m)" in ubuntu:24.04:x86_64|ubuntu:26.04:x86_64) ;; *) exit 1 ;; esac'
  if [[ $host == local ]]; then bash -c "$check"; else "${peer[@]}" "$check"; fi
done
echo ACTION
"${peer[@]}" bash -se <<'SOURCE'
test ! -e /opt/rfs-sample
apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -y rsync acl sqlite3 docker.io
mkdir -p /etc/docker
test ! -e /etc/docker/daemon.json
echo '{"features":{"containerd-snapshotter":true}}' >/etc/docker/daemon.json
systemctl restart docker
docker network create rfs-fixture-net
docker create --name rfs-idle alpine:3.21 sleep 7200
docker volume create rfs-fixture-data
docker run -d --name rfs-fixture --network rfs-fixture-net -v rfs-fixture-data:/data alpine:3.21 sh -c 'test -f /data/sample || echo retained >/data/sample; exec sleep 7200'
docker info --format '{{json .DriverStatus}}' | grep -q containerd
mkdir -p /opt/rfs-sample /root/cert /etc/rfs-sample
useradd -r -M rfs-sample
echo RFS_SAMPLE=yes >/etc/rfs-sample/external.env
echo test-cert >/root/cert/sample.pem
sqlite3 /opt/rfs-sample/db 'create table sample(value); insert into sample values(1);'
chown rfs-sample /opt/rfs-sample/db
setfacl -m u:nobody:r /opt/rfs-sample/db
cat >/etc/systemd/system/rfs-sample.service <<'UNIT'
[Unit]
Description=Isolated migration test
[Service]
User=rfs-sample
EnvironmentFile=/etc/rfs-sample/external.env
ExecStart=/usr/bin/sleep infinity
[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --now rfs-sample.service
SOURCE
for pass in install update; do
  RFS_SOURCE_SHA=$(git rev-parse HEAD) RFS_SOURCE_CHANNEL=dev bash install.sh
  cmp migration.py /opt/routerforge-server/migration.py
done
echo LIVE
app=/opt/routerforge-server/migration.py
state=/var/lib/routerforge-server/migration/current.json
# Abort after staging starts, then reconnect using only the persisted operation.
python3 - "$app" "$state" "$1" "$2" <<'PY'
import json,os,signal,subprocess,sys,time
from pathlib import Path
app,state,host,key=sys.argv[1:]
proc=subprocess.Popen(['python3','-B',app,'en'],stdin=subprocess.PIPE,text=True,start_new_session=True)
proc.stdin.write(f'1\n{host}\n22\n{key}\n')
proc.stdin.close()
deadline=time.monotonic()+300
while time.monotonic()<deadline and proc.poll() is None:
    if Path(state).exists() and json.loads(Path(state).read_text())['phase']=='initial':
        os.killpg(proc.pid,signal.SIGKILL)
        assert proc.wait()==-signal.SIGKILL
        break
    time.sleep(.005)
else:
    raise RuntimeError('No initial copy interruption observed')
PY
printf '2\n\n' | python3 -B "$app" en
python3 -c 'import json,sys; assert json.load(open(sys.argv[1]))["phase"]=="ready"' "$state"
"${peer[@]}" "systemctl is-active rfs-sample && sqlite3 /opt/rfs-sample/db 'insert into sample values(2);'"
printf '2\nSTOP\n' | python3 -B "$app" en
echo VERIFY
[[ $(cat /etc/machine-id) == "$before" ]]
systemctl is-active rfs-sample
docker info --format '{{json .DriverStatus}}' | grep -q containerd
docker network inspect rfs-fixture-net >/dev/null
docker volume inspect rfs-fixture-data >/dev/null
[[ $(docker exec rfs-fixture cat /data/sample) == retained ]]
[[ $("${peer[@]}" systemctl show -p ActiveState --value rfs-sample) == active ]]
"${peer[@]}" docker exec rfs-fixture cat /data/sample | grep -q retained
[[ $(docker inspect --format '{{.State.Running}}' rfs-idle) == false ]]
[[ $("${peer[@]}" 'docker inspect --format "{{.State.Running}}" rfs-idle') == false ]]
"${peer[@]}" "sqlite3 /opt/rfs-sample/db 'insert into sample values(4);'"
[[ $(sqlite3 /opt/rfs-sample/db 'select sum(value) from sample;') == 3 ]]
[[ $(stat -c %U /opt/rfs-sample/db) == rfs-sample ]]
getfacl /opt/rfs-sample/db | grep -q '^user:nobody:r--'
grep -q test-cert /root/cert/sample.pem
printf '3\nROLLBACK\n' | python3 -B "$app" en
"${peer[@]}" systemctl is-active rfs-sample
"${peer[@]}" docker exec rfs-fixture cat /data/sample | grep -q retained
if systemctl is-active --quiet rfs-sample; then exit 1; fi
[[ ! -e /opt/rfs-sample && $(cat /etc/machine-id) == "$before" ]]
echo 'RESULT PASS'
