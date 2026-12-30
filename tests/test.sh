#!/usr/bin/env bash
set -Eeuo pipefail
cd "$(dirname "$0")/.."
for f in manager.sh install.sh bootstrap.sh ui.sh locale.sh status.sh monitor-control.sh; do bash -n "$f"; done
for cmd in help version; do bash manager.sh "$cmd" >/dev/null; done
D=$(mktemp -d); trap 'rm -rf "$D"' EXIT
cat > "$D/test.csv" <<'CSV'
IP,ORIGIN,CERT_DOMAIN,CERT_ISSUER,GEO_CODE
203.0.113.1,x,example.com,Let's Encrypt,US
203.0.113.2,x,a.example,DigiCert Inc,US
203.0.113.2,x,a.example,DigiCert Inc,US
203.0.113.3,x,b.example,LETS ENCRYPT,US
203.0.113.4,x,c.example,Sectigo,US
CSV
bash manager.sh filter "$D/test.csv" "$D/filtered.csv" > "$D/summary"
[[ $(wc -l < "$D/filtered.csv") == 3 ]]
grep -q 'LETS_ENCRYPT_EXCLUDED: 2' "$D/summary"
grep -q 'RETAINED: 2' "$D/summary"
! grep -qi 'encrypt' "$D/filtered.csv"
# No side-effect for passive actions.
bash manager.sh help >/dev/null
printf 'BASH: PASS\nFILTER: PASS\nDEDUP: PASS\n'

# P5: syntax, menu, version check and SSH safety anchors.
grep -q 'rfs_check_update' manager.sh
grep -q 'SSH: указать порт вручную' ui.sh
grep -q 'lucx-ui)' ui.sh
grep -q 'check-update)' manager.sh
! grep -q 'SSH_TARGET_PORT=2202' manager.sh
! grep -q 'Подготовить SSH 2202' ui.sh
[[ $(printf '4\n0\n0\n' | NO_COLOR=1 bash manager.sh menu | grep -c 'LucX-UI') -ge 1 ]]
printf 'P5_STATIC: PASS\n'

# P6: target IP selection and time validation, all read-only fixtures.
grep -q 'scanner_select_ip' manager.sh
grep -q 'scanner_select_seconds' manager.sh
grep -q 'RFS_TUI_ACTIVE' ui.sh
grep -q 'rfs_banner' ui.sh
! grep -q 'public_ip)' manager.sh
mkdir -p "$D/mockbin"
cat > "$D/mockbin/ip" <<'MOCK'
#!/usr/bin/env bash
printf '2: eth0    inet 8.8.8.8/24 brd 8.8.8.255 scope global eth0\n'
printf '2: eth0    inet 1.1.1.1/24 brd 1.1.1.255 scope global secondary eth0\n'
printf '2: eth0    inet 10.0.0.2/24 brd 10.0.0.255 scope global eth0\n'
MOCK
chmod +x "$D/mockbin/ip"
# Keep subprocess source-only: skip manager.sh entrypoint.
head -n -1 manager.sh > "$D/manager-lib.sh"
result=$(printf '2\n\n' | PATH="$D/mockbin:$PATH" bash -c 'source "$1"; scanner_select_ip; scanner_select_seconds; printf "CHOSEN=%s TIME=%s\n" "$SCAN_SELECTED_IP" "$SCAN_SELECTED_SECONDS"' _ "$D/manager-lib.sh")
grep -q 'CHOSEN=1.1.1.1 TIME=120' <<< "$result"
result=$(printf '9\n1\n0\n300\n' | PATH="$D/mockbin:$PATH" bash -c 'source "$1"; scanner_select_ip; scanner_select_seconds; printf "CHOSEN=%s TIME=%s\n" "$SCAN_SELECTED_IP" "$SCAN_SELECTED_SECONDS"' _ "$D/manager-lib.sh")
grep -q 'CHOSEN=8.8.8.8 TIME=300' <<< "$result"
! grep -q '10.0.0.2' <<< "$result"
printf 'P6_SCANNER_SELECTION: PASS\n'

# P6 v2 block banner: precise text shape without external figlet/toilet dependency.
grep -q 'Compact 7-row pixel font' ui.sh
source_text=$(printf '0\n' | NO_COLOR=1 bash manager.sh menu)
grep -q '█████' <<< "$source_text"
grep -q 'RouterForge Server' <<< "$source_text"
! grep -q '___) |' <<< "$source_text"
printf 'P6_BLOCK_BANNER: PASS\n'

# P7: show the installed vs remote revision accurately, even when semver is equal.
head -n -1 manager.sh > "$D/manager-lib-p7.sh"
result=$(bash -c '
  source "$1"
  APP_DIR="$2"
  mkdir -p "$APP_DIR"
  printf "dev\n" > "$APP_DIR/channel"
  printf "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n" > "$APP_DIR/revision"
  curl(){
    case "$*" in
      *api.github.com*) printf "{\"sha\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"}" ;;
      *raw.githubusercontent.com*) printf "#!/bin/bash\nVERSION=0.1.1-dev\n" ;;
    esac
  }
  rfs_update_probe
  rfs_update_status_text
  printf "\nSTATE=%s\n" "$RFS_UPDATE_STATE"
' _ "$D/manager-lib-p7.sh" "$D/version-state")
installed_version=$(sed -n 's/^VERSION=//p' manager.sh)
grep -Fq "Установлена: $installed_version (aaaaaaaaaaaa)" <<< "$result"
grep -q 'Доступна: 0.1.1-dev (bbbbbbbbbbbb)' <<< "$result"
grep -q 'STATE=available' <<< "$result"
result=$(bash -c '
  source "$1"
  APP_DIR="$2"
  curl(){ printf "{\"sha\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}"; }
  rfs_update_probe
  rfs_update_status_text
  printf "\nSTATE=%s\n" "$RFS_UPDATE_STATE"
' _ "$D/manager-lib-p7.sh" "$D/version-state")
grep -q 'АКТУАЛЬНО' <<< "$result"
grep -q 'STATE=current' <<< "$result"
result=$(bash -c '
  source "$1"
  APP_DIR="$2"
  curl(){ return 6; }
  rfs_update_probe
  rfs_update_status_text
  printf "\nSTATE=%s\n" "$RFS_UPDATE_STATE"
' _ "$D/manager-lib-p7.sh" "$D/version-state")
grep -q 'Проверка обновлений недоступна' <<< "$result"
grep -q 'STATE=unavailable' <<< "$result"
grep -q 'rfs_update_refresh' ui.sh
grep -q 'read -r -s -n 1 -t 1' ui.sh
# Real submenu, no installed server or migration state required.
(
 export RFS_LANG=en NO_COLOR=1 APP_DIR=/nonexistent
 source ./locale.sh
 source ./ui.sh
 python3(){ printf 'ACTION %s\n' "$*"; }
 rfs_migration_menu <<< $'5\n0' >"$D/migration-menu"
 grep -Fq 'ACTION -B /nonexistent/migration.py en --action 5' "$D/migration-menu"
 grep -Fq 'Choice [0 / Enter - back]: ' "$D/migration-menu"
 grep -Fxq ' [0] Back' "$D/migration-menu"
 grep -Fxq ' [5] Start source and keep destination running' "$D/migration-menu"
 ! grep -q $'\033' "$D/migration-menu"
)
python3 -B tests/test_tui_pty.py -v
! grep -q 'read -r -t 30 ' ui.sh
printf 'P7_VERSION_COMPARE: PASS\n'

# P7v2: Enter alone must exit the main menu (non-TTY smoke).
main_output=$(printf '\n' | NO_COLOR=1 bash manager.sh menu)
[[ $(grep -c 'RouterForge Server' <<< "$main_output") -ge 1 ]]
! grep -q 'Неизвестный пункт' <<< "$main_output"
grep -q 'choice=${choice:-0}' ui.sh
printf 'P7_DEFAULT_EXIT: PASS\n'

# MP11.1/11.2: channel selection is explicit and updates switch a complete
# release directory, never a sequence of live files.
grep -q 'channel) shift' manager.sh
grep -q 'mv -- "$app" "$previous"' install.sh
grep -q 'previous release restored' install.sh
grep -q 'chmod 0755 "$stage"' install.sh
grep -q 'uninstall)' manager.sh
printf 'MP11_CHANNEL_ATOMIC_UNINSTALL_STATIC: PASS\n'

# MP11.RFS.H4: the selected channel is a first-class menu action. Self-update
# and check-update must consume the persisted channel without asking again.
grep -Fq '30|$channel_label' ui.sh
grep -q '30) rfs_channel_menu' ui.sh
grep -q 'STABLE — main' manager.sh
grep -q 'DEV — dev' manager.sh
! grep -q 'Канал обновления \[main/dev' manager.sh
mkdir -p "$D/channel-app"
printf 'dev\n' > "$D/channel-app/channel"
cat > "$D/channel-app/bootstrap.sh" <<'MOCK'
#!/usr/bin/env bash
printf '%s\n' "$*" > "${RFS_CHANNEL_ARGS:?}"
exit "${RFS_CHANNEL_RC:-0}"
MOCK
chmod +x "$D/channel-app/bootstrap.sh"
head -n -1 manager.sh > "$D/manager-lib-channel.sh"
channel_result=$(bash -c '
  source ./ui.sh
  source "$1"
  APP_DIR="$2"; root(){ :; }; confirm(){ return 0; }
  export RFS_CHANNEL_ARGS="$APP_DIR/args"
  rfs_channel_menu
  printf "\nCURRENT=%s\n" "$(cat "$APP_DIR/channel")"
' _ "$D/manager-lib-channel.sh" "$D/channel-app" <<'INPUT'
1
0
INPUT
)
grep -Fxq 'CURRENT=main' <<< "$channel_result"
grep -Fq 'Смена канала требует установки другой сборки' <<< "$channel_result"
channel_result=$(bash -c '
  source ./ui.sh
  source "$1"
  APP_DIR="$2"; root(){ :; }; confirm(){ return 0; }
  rfs_channel_menu
  printf "\nCURRENT=%s\n" "$(cat "$APP_DIR/channel")"
' _ "$D/manager-lib-channel.sh" "$D/channel-app" <<'INPUT'
2
0
INPUT
)
grep -Fxq 'CURRENT=dev' <<< "$channel_result"
# Cancel leaves the persisted channel intact, and a fresh shell sees it.
printf 'main\n' > "$D/channel-app/channel"
cancel_result=$(bash -c 'source ./ui.sh; source "$1"; APP_DIR="$2"; root(){ :; }; rfs_channel_menu; printf "\nCURRENT=%s\n" "$(cat "$APP_DIR/channel")"' _ "$D/manager-lib-channel.sh" "$D/channel-app" <<'INPUT'
0
INPUT
)
grep -Fxq 'CURRENT=main' <<< "$cancel_result"
# No channel prompt is allowed during ordinary self-update; the persisted
# channel is passed directly to bootstrap, including when that update fails.
update_result=$(bash -c '
  source "$1"
  APP_DIR="$2"; root(){ :; }; confirm(){ return 0; }
  export RFS_CHANNEL_ARGS="$APP_DIR/args" RFS_CHANNEL_RC=0
  self_update
  printf "ARGS=%s\n" "$(cat "$APP_DIR/args")"
' _ "$D/manager-lib-channel.sh" "$D/channel-app" 2>&1)
! grep -q 'Канал обновления \[main/dev' <<< "$update_result"
grep -Fxq 'ARGS=--update --channel=main' <<< "$update_result"
# check-update resolves the same persisted channel, and an update failure does
# not overwrite the selected channel or trigger another channel prompt.
check_result=$(bash -c '
  source "$1"
  APP_DIR="$2"
  printf "main\n" > "$APP_DIR/channel"
  curl(){ printf "%s\n" "$*" >> "$APP_DIR/curl.log"; case "$*" in *api.github.com*) printf "{\"sha\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"}";; *raw.githubusercontent.com*) printf "VERSION=1.2.0\n";; esac; }
  rfs_update_probe
  cat "$APP_DIR/curl.log"
' _ "$D/manager-lib-channel.sh" "$D/channel-app")
grep -Fq '/commits/main' <<< "$check_result"
failure_result=$(bash -c '
  source "$1"
  APP_DIR="$2"; root(){ :; }; confirm(){ return 0; }
  export RFS_CHANNEL_ARGS="$APP_DIR/args" RFS_CHANNEL_RC=1
  if self_update; then printf "RC=0\n"; else printf "RC=%s\n" "$?"; fi
  printf "CHANNEL=%s\n" "$(cat "$APP_DIR/channel")"
' _ "$D/manager-lib-channel.sh" "$D/channel-app" 2>&1)
grep -Fxq 'RC=1' <<< "$failure_result"
grep -Fxq 'CHANNEL=main' <<< "$failure_result"
en_channel=$(bash -c 'source "$1"; RFS_LANG=en; source ./locale.sh; source ./ui.sh; APP_DIR="$2"; root(){ :; }; rfs_channel_menu' _ "$D/manager-lib-channel.sh" "$D/channel-app" <<'INPUT'
0
INPUT
)
grep -Fq 'Update channel' <<< "$en_channel"
printf 'MP11_RFS_CHANNEL_UX: PASS\n'

# P8: progress countdown and log tail invariants (read-only mock).
grep -q 'rfs_scan_render' manager.sh
grep -q 'Успешных TLS-подключений' manager.sh
grep -q 'Успешных TLS-подключений' manager.sh
grep -q 'trap - INT TERM EXIT' manager.sh
grep -q 'scanner.log' manager.sh
printf 'P8_LIVE_PROGRESS_STATIC: PASS\n'

# P8 v2: successful self-update must hand off to a fresh process.
grep -q 'request_reexec=1' ui.sh
grep -q 'exec "$APP_DIR/manager.sh" menu' ui.sh
# Isolated menu simulation, no root, no network, no installed service changes.
mkdir -p "$D/app"
printf '%040d\n' 1 > "$D/app/revision"
cat > "$D/restart-fixture.sh" <<'MOCK'
#!/usr/bin/env bash
set -Eeuo pipefail
head -n -1 "$1" > "$2/manager-lib.sh"
source "$2/manager-lib.sh"
APP_DIR="$2/app"
source ./ui.sh
rfs_terminal_on(){ RFS_TUI_ACTIVE=0; }
rfs_update_refresh(){ :; }
rfs_draw_menu(){ :; }
rfs_redraw(){ :; }
rfs_banner(){ :; }
rfs_line(){ :; }
rfs_pause(){ :; }
self_update(){ printf '%040d\n' 2 > "$APP_DIR/revision"; }
result=0
rfs_menu || result=$?
[[ $result == 75 ]] || { echo "RESTART_EXPECTED_75_GOT_$result"; exit 1; }
MOCK
# Avoid starting any app: test only the subshell restart signal.
printf '7\n3\n' | bash "$D/restart-fixture.sh" "$PWD/manager.sh" "$D" >/dev/null
printf 'P8_SELF_UPDATE_REEXEC: PASS\n'

# P9 regression checks: head must resolve to the system utility; report viewing is read-only.
! grep -q '^head(){' manager.sh
grep -q '^rfs_heading(){' manager.sh
grep -q 'scanner_geoip_install' manager.sh
grep -q 'Country.mmdb' manager.sh
grep -q 'Установить / обновить базу GeoIP' ui.sh
mkdir -p "$D/report-fixture/reports/20261121T155654Z-81-29-155-200"
printf 'selected_ip=81.29.155.200\n' > "$D/report-fixture/reports/20261121T155654Z-81-29-155-200/scope.txt"
printf 'RETAINED: 14 / LETS_ENCRYPT_EXCLUDED: 20\n' > "$D/report-fixture/reports/20261121T155654Z-81-29-155-200/summary.txt"
result=$(printf '1\n' | bash -c 'source "$1"; source ./ui.sh; STATE_DIR="$2"; reports' _ "$D/manager-lib.sh" "$D/report-fixture")
grep -q 'RETAINED: 14' <<< "$result"
grep -q '81.29.155.200' <<< "$result"
result=$(printf '0\n' | bash -c 'source "$1"; source ./ui.sh; STATE_DIR="$2"; reports' _ "$D/manager-lib.sh" "$D/report-fixture")
! grep -q 'RETAINED: 14' <<< "$result"
log="$D/mockscanner.log"
printf '%s\n' 'time=2026-11-21T15:57:55.452Z level=INFO msg="Connected to target" feasible=true ip=81.29.155.174 cert-domain=example.org cert-issuer="Lets Encrypt"' > "$log"
result=$(NO_COLOR=1 bash -c 'source "$1"; rfs_scan_render "$(($(date +%s)-2))" 120 "$2" 81.29.155.0/24 81.29.155.200 0 1' _ "$D/manager-lib.sh" "$log")
grep -q 'Успешных TLS-подключений: 1' <<< "$result"
grep -q 'ЗАВЕРШЕНО' <<< "$result"
! grep -q '66% лимита времени' <<< "$result"
printf 'P9_REPORTS_AND_PROGRESS: PASS\n'

# P10: RU/EN, GeoIP schema, controlled output and install source safety.
bash -n locale.sh
RFS_LANG=en bash manager.sh help >/dev/null
[[ $(printf '\n' | RFS_LANG=en NO_COLOR=1 bash manager.sh menu | grep -c 'System and diagnostics') -ge 1 ]]
[[ $(printf '\n' | RFS_LANG=ru NO_COLOR=1 bash manager.sh menu | grep -c 'Система и диагностика') -ge 1 ]]
grep -q 'maxlen=limit' manager.sh
grep -q 'max(3,min(30' manager.sh
grep -q 'RFS_SCAN_PREV_LINES' manager.sh
! grep -q 'rfs_scan_render(){.*2J' manager.sh
for f in install.sh bootstrap.sh; do grep -q 'locale.sh' "$f"; done
grep -q 'GEO_CODE' manager.sh
printf 'P10_LOCALE_AND_GEO: PASS\n'

# P10 terminal idle and GitHub README branding.
grep -Fq "trap 'RFS_MENU_DIRTY=1' WINCH" ui.sh
grep -q "rfs_update_refresh 1 || true" ui.sh
grep -q 'routerforge-banner.jpg' README.md
grep -q 'rf-server-terminal.png' README.md
grep -q 'rf-server-terminal.png' README.en.md
[[ -s docs/assets/rf-server-terminal.png ]]
printf 'P10_README_BRAND_IDLE: PASS\n'


# P11: read-only host dashboard; load is displayed before system details.
grep -q 'rfs_server_status' manager.sh
grep -q 'status.sh' install.sh
grep -q 'status.sh' bootstrap.sh
status_output=$(RFS_LANG=ru bash status.sh)
grep -q 'НАГРУЗКА СЕРВЕРА' <<< "$status_output"
grep -q 'ИНФОРМАЦИЯ О СЕРВЕРЕ' <<< "$status_output"
grep -q 'Сеть RX/TX:' <<< "$status_output"
grep -q 'SECURITY: UNTOUCHED' <<< "$status_output"
status_en=$(RFS_LANG=en bash status.sh)
grep -q 'SERVER LOAD' <<< "$status_en"
grep -q 'SERVER INFORMATION' <<< "$status_en"
printf 'P11_STATUS_DASHBOARD: PASS\n'

# W4.4A: JSON CLI + HTTP contract. No systemd or host configuration changes.
bash -n monitor-control.sh
python3 -B tests/test_monitor.py
bash manager.sh status --json > "$D/status.json"
python3 -B -c 'import json,sys; d=json.load(open(sys.argv[1])); assert d["schemaVersion"]==1 and "metrics.system" in d["capabilities"]' "$D/status.json"
if command -v systemd-analyze >/dev/null; then
  systemd-analyze verify "$PWD/routerforge-monitor.service"
fi
printf 'W44_RFS_MONITOR: PASS\n'

# W4.6A: CLI, installation contract and read-only reverse proxy preview.
python3 -B tests/test_proxy.py
RFS_LANG=en bash manager.sh help | grep -q 'proxy inventory/preview/validate-preview/wizard'
RFS_LANG=en bash manager.sh proxy preview --name fixture --domain fixture.example --upstream-host 127.0.0.1 --upstream-port 2233 --json > "$D/proxy-preview.json"
python3 -B -c 'import json,sys; d=json.load(open(sys.argv[1])); assert d["mode"]=="preview_only" and not d["applied"] and "proxy_pass http://127.0.0.1:2233;" in d["config"]' "$D/proxy-preview.json"
grep -Fq '"$source_dir/proxy.py" "$stage/proxy.py"' install.sh
# Require the complete bootstrap validation group, without freezing its order.
python3 -B - <<'PY_BOOTSTRAP'
import re
from pathlib import Path
source = Path('bootstrap.sh').read_text(encoding='utf-8')
required = set('https_api.py monitor.py proxy.py managed_proxy.py public_proxy.py proxy_rpc.py software_inventory.py routerforge-monitor.service'.split())
groups = re.findall(r'^for name in ([^\n;]+); do\n(.*?)^done$', source, re.M | re.S)
assert any(required <= set(names.split()) and
           '[[ -f "$tmp/source/$name" && ! -L "$tmp/source/$name" ]]' in body and
           'exit 1' in body for names, body in groups), 'BOOTSTRAP_RUNTIME_FILE_VALIDATION_MISSING'
PY_BOOTSTRAP
grep -Fq '"$source_dir/https_api.py" "$stage/https_api.py"' install.sh
grep -q '19) proxy_menu' ui.sh
printf 'W46A_PROXY_PREVIEW: PASS\n'

# W4.6B: real aliases, installed-file contract and managed transaction tests.
python3 -B tests/test_managed_proxy.py
# Emulate the install.sh modes without installing anything on the host.
# Git stores manager.sh as 100644; the installer makes its private copy 0755.
mkdir -p "$D/alias-bin" "$D/installed-rfs"
install -m 0755 manager.sh "$D/installed-rfs/manager.sh"
for f in proxy.py managed_proxy.py public_proxy.py proxy_rpc.py software_inventory.py locale.sh ui.sh; do
  install -m 0644 "$f" "$D/installed-rfs/$f"
done
[[ -x "$D/installed-rfs/manager.sh" ]]
cmp -s manager.sh "$D/installed-rfs/manager.sh"
ln -s "$D/installed-rfs/manager.sh" "$D/alias-bin/rfs"
ln -s "$D/installed-rfs/manager.sh" "$D/alias-bin/vps-manager"
for alias in rfs vps-manager; do
  "$D/alias-bin/$alias" proxy preview --name fixture --domain fixture.example --upstream-host 127.0.0.1 --upstream-port 2233 --json > "$D/$alias-preview.json"
  python3 -B -c 'import json,sys; d=json.load(open(sys.argv[1])); assert d["mode"]=="preview_only" and not d["applied"]' "$D/$alias-preview.json"
  "$D/alias-bin/$alias" proxy managed --help | grep -q 'recover'
done
grep -Fq '"$source_dir/managed_proxy.py" "$stage/managed_proxy.py"' install.sh
printf 'W46B_MANAGED_PROXY_AND_INSTALLED_ALIASES: PASS\n'

# W4.6CD: structured management RPC, multi-host and route model.
python3 -B tests/test_public_proxy.py
for alias in rfs vps-manager; do
  printf '%s\n' '{"op":"inventory"}' | "$D/alias-bin/$alias" proxy rpc > "$D/$alias-rpc.json"
  python3 -B -c 'import json,sys; d=json.load(open(sys.argv[1])); assert d["schemaVersion"]==1 and d["ok"] and d["data"]["inventory"]["mode"]=="read_only_disk_inventory"' "$D/$alias-rpc.json"
  printf '%s\n' '{"op":"exec","command":"id"}' | "$D/alias-bin/$alias" proxy rpc > "$D/$alias-denied.json"
  python3 -B -c 'import json,sys; assert not json.load(open(sys.argv[1]))["ok"]' "$D/$alias-denied.json"
done
printf 'W46CD_PROXY_RPC: PASS\n'
python3 -B tests/test_software_inventory.py
python3 -B tests/test_apt_catalog.py
python3 -B tests/test_nas.py -v
# RFF installer tests use no network and no system package changes.
(
 source ./locale.sh
 source ./ui.sh
 source <(sed -n '/^info(){/p; /^rff_missing(){/,/^}/p; /^rff_apt(){/,/^}/p; /^backup_install(){/,/^}/p; /^backup_menu(){/,/^}/p' manager.sh)
 root(){ :; }
 ubuntu(){ :; }
 confirm(){ exit 88; }
 LOG_DIR="$D/rff"
 missing_file="$D/missing"
 rff_missing(){ cat "$missing_file"; }
 apt-get(){
   [[ "$DEBIAN_FRONTEND" == noninteractive ]] || return 1
   printf '%s\n' "$*" >>"$D/apt"
   if [[ "$*" == *' install '* ]]; then
     case "$scenario" in success) : >"$missing_file";; fail) return 7;; esac
   fi
   return 0
 }
 scenario=success
 printf 'rsync\nnfs-common\n' >"$missing_file"
 RFS_LANG=ru
 backup_menu <<< $'1\n0' >"$D/ru"
 grep -q 'Установить систему резервного копирования RFF' "$D/ru"
 grep -q 'Система резервного копирования RFF установлена' "$D/ru"
 grep -q 'Резервное копирование и восстановление готовы' "$D/ru"
 ! grep -Eq 'Restic|SMB / NFS' "$D/ru" || exit 1
 grep -q -- '-y --no-remove .* install rsync nfs-common$' "$D/apt"
 RFS_LANG=en
 backup_install >"$D/ready"
 grep -q 'Backup and recovery are ready' "$D/ready"
 [[ $(wc -l <"$D/apt") == 2 ]]
 printf 'restic\n' >"$missing_file"
 for scenario in fail incomplete; do
   if backup_install >"$D/failure"; then exit 1; fi
   grep -q 'Could not install' "$D/failure"
 done
 printf 'RFF INSTALLER: PASS\n'
)
