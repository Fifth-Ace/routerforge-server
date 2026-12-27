#!/usr/bin/env bash
# Local, idempotent installation. Never modifies SSH/UFW. Existing owned API may reload.
set -Eeuo pipefail
umask 022
[[ "$EUID" -eq 0 ]] || { echo 'FAIL: run as root' >&2; exit 1; }
source_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
for name in manager.sh bootstrap.sh ui.sh locale.sh status.sh monitor-control.sh; do
  [[ -f "$source_dir/$name" && ! -L "$source_dir/$name" ]] || { echo "FAIL: missing $name" >&2; exit 1; }
  bash -n "$source_dir/$name"
done
for name in https_api.py monitor.py proxy.py managed_proxy.py public_proxy.py proxy_rpc.py software_inventory.py migration.py swap_manager.py firewall_ports.py routerforge-monitor.service management.py routerforge-management.socket routerforge-management@.service routerforge-management-stream.socket routerforge-management-stream@.service routerforge-management-native.socket routerforge-management-native@.service; do
  [[ -f "$source_dir/$name" && ! -L "$source_dir/$name" ]] || { echo "FAIL: missing $name" >&2; exit 1; }
done
[[ -f "$source_dir/backup.py" && ! -L "$source_dir/backup.py" ]] || { echo "FAIL: missing backup.py" >&2; exit 1; }
python3 -B -c 'import ast,sys; [ast.parse(open(p,encoding="utf-8").read()) for p in sys.argv[1:]]' "$source_dir/monitor.py" "$source_dir/proxy.py" "$source_dir/managed_proxy.py" "$source_dir/public_proxy.py" "$source_dir/proxy_rpc.py" "$source_dir/software_inventory.py" "$source_dir/backup.py" "$source_dir/migration.py" "$source_dir/swap_manager.py" "$source_dir/management.py" "$source_dir/https_api.py"
app=/opt/routerforge-server
install -d -m 0755 "$app" /usr/local/bin
# Store a complete release beside the active directory. The final rename is
# atomic on the same filesystem, so a failed update cannot leave mixed files.
lock_dir=/var/lock/routerforge-server
install -d -m 0700 "$lock_dir"
exec 9>"$lock_dir/install.lock"
flock -n 9 || { echo 'FAIL: another install/update is running' >&2; exit 1; }
stage=$(mktemp -d "/opt/.routerforge-server.stage.XXXXXXXX")
previous="/opt/.routerforge-server.previous"
release_switched=0
cleanup_install(){
  local rc=$?
  [[ -z "$stage" ]] || rm -rf -- "$stage"
  if (( rc != 0 && release_switched == 1 )) && [[ -d "$app" && -d "$previous" ]]; then
    failed="/opt/.routerforge-server.failed.$$.${RANDOM}"
    mv -- "$app" "$failed" || true
    mv -- "$previous" "$app" || true
    echo 'FAIL: post-install check failed; previous release restored' >&2
  fi
  exit "$rc"
}
trap cleanup_install EXIT
install -m 0755 "$source_dir/manager.sh" "$stage/manager.sh"
install -m 0755 "$source_dir/bootstrap.sh" "$stage/bootstrap.sh"
install -m 0644 "$source_dir/ui.sh" "$stage/ui.sh"
install -m 0644 "$source_dir/locale.sh" "$stage/locale.sh"
install -m 0644 "$source_dir/status.sh" "$stage/status.sh"
install -m 0644 "$source_dir/monitor.py" "$stage/monitor.py"
install -m 0644 "$source_dir/https_api.py" "$stage/https_api.py"
install -m 0644 "$source_dir/proxy.py" "$stage/proxy.py"
install -m 0644 "$source_dir/managed_proxy.py" "$stage/managed_proxy.py"
install -m 0644 "$source_dir/public_proxy.py" "$stage/public_proxy.py"
install -m 0644 "$source_dir/proxy_rpc.py" "$stage/proxy_rpc.py"
install -m 0644 "$source_dir/software_inventory.py" "$stage/software_inventory.py"
install -m 0644 "$source_dir/migration.py" "$stage/migration.py"
install -m 0644 "$source_dir/backup.py" "$stage/backup.py"
install -m 0644 "$source_dir/swap_manager.py" "$stage/swap_manager.py"
install -m 0644 "$source_dir/firewall_ports.py" "$stage/firewall_ports.py"
install -m 0644 "$source_dir/routerforge-monitor.service" "$stage/routerforge-monitor.service"
install -m 0644 "$source_dir/monitor-control.sh" "$stage/monitor-control.sh"
for name in management.py routerforge-management.socket routerforge-management@.service routerforge-management-stream.socket routerforge-management-stream@.service routerforge-management-native.socket routerforge-management-native@.service; do
  install -m 0644 "$source_dir/$name" "$stage/$name"
done
revision=${RFS_SOURCE_SHA:-local}
channel=${RFS_SOURCE_CHANNEL:-local}
case "$revision" in
  local) ;;
  *) [[ "$revision" =~ ^[a-f0-9]{40}$ ]] || { echo 'FAIL: invalid revision' >&2; exit 1; } ;;
esac
case "$channel" in dev|main|local) ;; *) echo 'FAIL: invalid channel' >&2; exit 1 ;; esac
printf '%s\n' "$revision" > "$stage/revision"
printf '%s\n' "$channel" > "$stage/channel"
# Existing scanner binaries and language selection are user state, not release files.
if [[ -d "$app/bin" && ! -L "$app/bin" ]]; then cp -a -- "$app/bin" "$stage/bin"; fi
if [[ -f "$app/language" && ! -L "$app/language" ]]; then cp -p -- "$app/language" "$stage/language"; fi
chmod 0755 "$stage"
rm -rf -- "$previous"
mv -- "$app" "$previous"
if ! mv -- "$stage" "$app"; then
  mv -- "$previous" "$app"
  echo 'FAIL: atomic release switch failed; previous release restored' >&2
  exit 1
fi
stage=''
release_switched=1
if ! "$app/manager.sh" --version >/dev/null 2>&1; then
  failed="/opt/.routerforge-server.failed.$$.${RANDOM}"
  mv -- "$app" "$failed" || true
  mv -- "$previous" "$app"
  echo 'FAIL: new release health check failed; previous release restored' >&2
  exit 1
fi
# Language selection on first install only; read from controlling TTY even with curl | bash.
# Existing installations retain their selected language, including self-updates.
if [[ ! -f "$app/language" ]]; then
  selected=${RFS_LANG:-ru}
  if [[ -z "${RFS_LANG:-}" && -r /dev/tty && -w /dev/tty ]]; then
    printf 'Язык интерфейса / Interface language [1=Русский (default), 2=English]: ' > /dev/tty
    answer=''; IFS= read -r answer < /dev/tty || true
    case "$answer" in 2|en|EN) selected=en ;; *) selected=ru ;; esac
  fi
  [[ "$selected" == ru || "$selected" == en ]] || selected=ru
  printf '%s\n' "$selected" > "$app/language"
  chmod 0644 "$app/language"
fi
ln -sfn "$app/manager.sh" /usr/local/bin/rfs
ln -sfn "$app/manager.sh" /usr/local/bin/vps-manager
[[ -x /usr/local/bin/rfs ]] || { echo 'FAIL: rfs missing' >&2; exit 1; }
/usr/local/bin/rfs --version >/dev/null
# Explicit bootstrap upgrade: retain both legacy credentials and import the
# existing management hash into the unprivileged monitoring service.
if [[ -f /etc/routerforge-server/management/token.sha256 ]] && systemctl is-active --quiet routerforge-monitor.service; then
  /usr/local/bin/rfs management sync-monitor || exit 1
fi
if [[ -f /etc/routerforge-server/https/settings.json ]]; then
  /usr/local/bin/rfs https reconcile || exit 1
fi
printf '=== RESULT ===\nSTATE: PASS\nCOMMAND: rfs\nALIAS: vps-manager\nREVISION: %s\nCHANNEL: %s\nSSH / UFW / OTHER SERVICES: UNTOUCHED\n' "$revision" "$channel"
