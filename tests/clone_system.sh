#!/bin/bash
# Disposable Ubuntu roots only. Never invoke clone_apply against the runner.
set -euo pipefail
work=$(mktemp -d)
mkdir "$work/stage"
ssh-keygen -q -t ed25519 -N '' -f "$work/key"
for role in source target; do
  docker run -d --name "$role" -v "$PWD:/code:ro" -v "$work:/fixture" \
    -e DEBIAN_FRONTEND=noninteractive -e ROLE="$role" ubuntu:26.04 sleep infinity
  docker exec -i "$role" bash -se <<'SETUP'
set -eu
apt-get update -qq
apt-get install -y --no-install-recommends rsync openssh-server python3-venv acl initramfs-tools
if [ "$ROLE" = source ]; then
  version=0.19
  kernel=$(apt-cache pkgnames | grep -E '^linux-image-[0-9].*-generic$' | sort -V | head -1)
  useradd -m -u 1871 tpws
  useradd -m -u 1872 routerforge-management
  touch /home/tpws/data
  chown tpws:tpws /home/tpws/data
  setfacl -m u:routerforge-management:r /home/tpws/data
  setfacl -m d:g:tpws:r /home/tpws
  python3 -m venv --without-pip /opt/venv
  echo 'value=391' >"$(echo /opt/venv/lib/python*/site-packages)/local_app.py"
else
  version=0.18
  kernel=$(apt-cache pkgnames | grep -E '^linux-image-[0-9].*-generic$' | sort -V | tail -1)
  if [ "$kernel" = "$(cat /fixture/source-kernel)" ]; then
    kernel=$(apt-cache pkgnames | grep -E '^linux-image-[0-9].*-azure$' | sort -V | tail -1)
  fi
  useradd -m -u 1871 routerforge-management
  touch /home/routerforge-management/host
  chown routerforge-management:routerforge-management /home/routerforge-management/host
  mkdir -p /root/.ssh /run/sshd
  cp /fixture/key.pub /root/.ssh/authorized_keys
  chmod 600 /root/.ssh/authorized_keys
  ssh-keygen -A
  /usr/sbin/sshd
fi
test -n "$kernel"
echo "$kernel" >"/fixture/$ROLE-kernel"
apt-get install -y --no-install-recommends "$kernel"
mkdir -p /tmp/pkg/{DEBIAN,usr/lib}
printf 'Package: clone-payload\nVersion: %s\nArchitecture: all\nMaintainer: Test <test@example.org>\nDescription: fixture\n' "$version" >/tmp/pkg/DEBIAN/control
echo "$version" >/tmp/pkg/usr/lib/clone-payload
(cd /tmp/pkg; md5sum usr/lib/clone-payload >DEBIAN/md5sums)
dpkg-deb -b /tmp/pkg /tmp/payload.deb
dpkg -i /tmp/payload.deb
if [ "$ROLE" = source ]; then
  update-alternatives --install /usr/bin/clone-editor clone-editor /usr/bin/true 1
  dpkg-divert --local --add /usr/bin/clone-divert
  dpkg-statoverride --add tpws tpws 644 /home/tpws/data
fi
apt-get clean
SETUP
done
docker exec source tar --numeric-owner --acls --xattrs --one-file-system \
  --exclude=./fixture --exclude=./code --exclude=./dev --exclude=./sys --exclude=./proc --exclude=./run \
  -cpf - -C / . | sudo tar --numeric-owner --acls --xattrs -xpf - -C "$work/stage"
docker exec source getfacl -n /home/tpws/data
docker exec target getfacl -n /fixture/stage/home/tpws/data | tee "$work/staged-acl"
grep '^user:1872:r--' "$work/staged-acl"
connect() {
  docker exec target ssh -i /fixture/key -o StrictHostKeyChecking=accept-new -o BatchMode=yes root@127.0.0.1 id
}
connect
docker exec -i -w /code target python3 -B - <<'PY'
from pathlib import Path
import migration as m
import subprocess
def diagnostics(*args):
    try:return command(*args)
    except subprocess.CalledProcessError as e:
        print(e.stdout,e.stderr)
        raise
command=m.call
m.call=diagnostics
job=Path('/fixture')
stage=job/'stage'
root=Path('/')
assert (root/'.dockerenv').exists()
assert (job/'target-kernel').read_text()!=(job/'source-kernel').read_text()
m.clone_overlay(stage,root)
m.clone_packages(stage,root,job)
m.clone_apply(stage,root,job)
PY
docker exec -i target bash -se <<'VERIFY'
set -eu
test "$(dpkg-query -W -f='${Version}' clone-payload)" = 0.19
test "$(cat /usr/lib/clone-payload)" = 0.19
test -z "$(dpkg -V clone-payload)"
test -z "$(dpkg --audit)"
apt-get -s check
dpkg-query -W "$(cat /fixture/target-kernel)"
! dpkg-query -W "$(cat /fixture/source-kernel)"
test -s "/boot/vmlinuz-$(sed s/linux-image-// /fixture/target-kernel)"
lsinitramfs "/boot/initrd.img-$(sed s/linux-image-// /fixture/target-kernel)" >/dev/null
test "$(stat -c %U:%G /home/tpws/data)" = tpws:tpws
test "$(stat -c %u /home/routerforge-management/host)" = 1871
getfacl /home/tpws/data
getfacl /home/tpws/data | grep '^user:routerforge-management:r--'
getfacl /home/tpws | grep '^default:group:tpws:r--'
dpkg-divert --list | grep clone-divert
dpkg-statoverride --list /home/tpws/data
/usr/bin/clone-editor
/opt/venv/bin/python -c 'import local_app; assert local_app.value==391'
sshd -t
VERIFY
connect
echo "SYSTEM RECONCILE PASS / $(cat "$work/source-kernel") -> $(cat "$work/target-kernel") / SSH 22 / ACL / dpkg / venv"
