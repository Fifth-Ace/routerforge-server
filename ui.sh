#!/usr/bin/env bash
# RouterForge Server P6: colorful sectional TUI and opt-in third-party installers.
# This file is sourced by manager.sh, not executed directly.
if [[ -t 1 && -z ${NO_COLOR:-} ]]; then
  RFS_RESET=$'\033[0m'; RFS_BOLD=$'\033[1m'; RFS_BLUE=$'\033[36m'
  RFS_GREEN=$'\033[32m'; RFS_YELLOW=$'\033[33m'; RFS_DIM=$'\033[2m'
else
  RFS_RESET=; RFS_BOLD=; RFS_BLUE=; RFS_GREEN=; RFS_YELLOW=; RFS_DIM=
fi
rfs_line(){ printf '%s\n' '──────────────────────────────────────────────────'; }
rfs_title(){ printf '\n%s%s%s\n' "$RFS_BLUE" "$(rfs_t "$1")" "$RFS_RESET"; }
rfs_option(){ printf ' %s[%s]%s %s\n' "$RFS_GREEN" "$1" "$RFS_RESET" "$(rfs_t "$2")"; }
rfs_pause(){ if [[ -t 0 ]]; then read -r -p "$(rfs_t 'Enter — в меню...')" _ || true; fi; }
rfs_terminal_on(){
 if [[ -t 0 && -t 1 && "${TERM:-dumb}" != dumb ]]; then
   RFS_TUI_ACTIVE=1
   printf '\033[?1049h\033[?25h'
 else RFS_TUI_ACTIVE=0; fi
}
rfs_terminal_off(){
 if [[ "${RFS_TUI_ACTIVE:-0}" == 1 ]]; then
   printf '\033[0m\033[?25h\033[?1049l'
 fi
}
rfs_redraw(){
 if [[ "${RFS_TUI_ACTIVE:-0}" == 1 ]]; then printf '\033[H\033[2J'; fi
 return 0
}
rfs_banner(){
 # Compact 7-row pixel font with cyan highlights and a dark lower edge.
 # Plain Unicode fallback works when NO_COLOR=1; no external font dependency.
 local c_top c_mid c_low c_shadow
 if [[ -t 1 && -z ${NO_COLOR:-} ]]; then
  c_top=$'\033[1;96m'; c_mid=$'\033[96m'; c_low=$'\033[36m'; c_shadow=$'\033[90m'
 else
  c_top=; c_mid=; c_low=; c_shadow=
 fi
 printf '%s%s%s\n' "$c_top" '  ████  █████     ████ █████ ████  █   █ █████ ████' "$RFS_RESET"
 printf '%s%s%s\n' "$c_top" '  █   █ █        █     █     █   █ █   █ █     █   █' "$RFS_RESET"
 printf '%s%s%s\n' "$c_mid" '  █   █ █        █     █     █   █ █   █ █     █   █' "$RFS_RESET"
 printf '%s%s%s\n' "$c_mid" '  ████  ████      ███  ████  ████  █   █ ████  ████' "$RFS_RESET"
 printf '%s%s%s\n' "$c_mid" '  █ █   █            █ █     █ █    █ █  █     █ █' "$RFS_RESET"
 printf '%s%s%s\n' "$c_low" '  █  █  █            █ █     █  █   █ █  █     █  █' "$RFS_RESET"
 printf '%s%s%s\n' "$c_low" '  █   █ █        ████  █████ █   █   █   █████ █   █' "$RFS_RESET"
 printf '%s%s%s\n' "$c_shadow" '   ▀   ▀ ▀        ▀▀▀▀  ▀▀▀▀▀ ▀   ▀   ▀   ▀▀▀▀▀ ▀   ▀' "$RFS_RESET"
 printf '  %sRouterForge Server%s  %s%s%s\n' "$RFS_BOLD" "$RFS_RESET" "$RFS_DIM" "$VERSION" "$RFS_RESET"
 local revision=local channel=dev
 [[ ! -r "$APP_DIR/revision" ]] || read -r revision < "$APP_DIR/revision"
 [[ ! -r "$APP_DIR/channel" ]] || read -r channel < "$APP_DIR/channel"
 printf '  %s%s: %s  |  %s: %s%s\n' "$RFS_DIM" "$(rfs_t 'Сборка')" "${revision:0:12}" "$(rfs_t 'Канал')" "$channel" "$RFS_RESET"
}
# W4.11: terminal geometry is read from the attached PTY, not cached COLUMNS.
rfs_geometry(){
 local size
 size=$(stty size <&0 2>/dev/null) || size='0 0'
 if [[ "$size" =~ ^([0-9]+)[[:space:]]+([0-9]+)$ ]] && (( BASH_REMATCH[1]>0 && BASH_REMATCH[2]>0 )); then
   RFS_ROWS=${BASH_REMATCH[1]}; RFS_COLS=${BASH_REMATCH[2]}
 else
   RFS_ROWS=24; RFS_COLS=80
 fi
}
rfs_menu_entries(){
 # Existing numbers are stable, even in the grouped/narrow view.
 # Rows consist of type/key/text. A title has an empty key.
 case "$1" in
 s) printf '%s\n' '|СИСТЕМА И ДИАГНОСТИКА' '1|Состояние VPS' '2|Обновить Ubuntu' '21|Обновить кэш APT' '18|API мониторинга';;
 b) printf '%s\n' '|УПРАВЛЕНИЕ СЕРВЕРОМ' '20|Резервное копирование' '19|Reverse Proxy Manager';;
 h) printf '%s\n' '|SSH И ЗАЩИТА' '3|Подготовить SSH: указать порт вручную (без рестарта)' '4|Статус UFW' '5|Разрешить действующие SSH-порты в UFW' '6|ICMP DROP (опасно — отдельно подтверждается)';;
 a) printf '%s\n' '|УСТАНОВКА СЕРВИСОВ' '11|Классический 3x-ui (MHSanaei)' '12|LucX-UI (AlexeyLCP)' '13|RKN Guard (Flecksis)' '14|MTProxyL (Liafanx)';;
 t) printf '%s\n' '|СКАНИРОВАНИЕ И ОТЧЁТЫ' '7|Установить RealiTLScanner' '8|Сканировать соседнюю сеть /24 (IP + время)' '9|Посмотреть отчёты' '16|Установить / обновить базу GeoIP Country.mmdb';;
 u) printf '%s\n' '|ROUTERFORGE SERVER' '15|Проверить обновления RFS' '10|Обновить RFS' '|НАСТРОЙКИ' '17|Язык / Language';;
 esac
}
rfs_menu_cell(){
 local row=$1 limit=$2 key label prefix plain shade
 key=${row%%|*}; label=${row#*|}; label=$(rfs_t "$label")
 if [[ -z "$key" ]]; then prefix=''; shade=$RFS_BLUE; else prefix=" [$key] "; shade=$RFS_GREEN; [[ "$key" != 6 ]] || shade=$RFS_YELLOW; fi
 plain="$prefix$label"
 if (( ${#plain}>limit )); then plain="${plain:0:limit-1}…"; fi
 # Pad by visible characters, not ANSI bytes. Titles use the same cell width.
 local pad=$((limit-${#plain}))
 if [[ -z "$key" || "$key" == 6 ]]; then
   printf '%s%s%s%*s' "$shade" "$plain" "$RFS_RESET" "$pad" ''
 else
   printf '%s%s%s%s%*s' "$shade" "${plain:0:${#prefix}}" "$RFS_RESET" "${plain:${#prefix}}" "$pad" ''
 fi
}
rfs_draw_menu(){
 local page=${RFS_MENU_PAGE:-} cols=${RFS_COLS:-80} rows=${RFS_ROWS:-40} key key2 label line i left right width channel=unknown
 if [[ "${RFS_TUI_ACTIVE:-0}" != 1 ]]; then
   rfs_banner; rfs_line; rfs_update_display
   for key in s b h a t u; do while IFS='|' read -r key2 label; do
     if [[ -z "$key2" ]]; then rfs_title "$label"; else rfs_option "$key2" "$label"; fi
   done < <(rfs_menu_entries "$key"); done
   rfs_option 0 'Выход'; rfs_line; return
 fi
 # Very small windows retain a usable prompt; resize restores full menu.
 if (( cols<20 || rows<12 )); then
   printf 'RFS %s\n' "$VERSION"
   if (( cols>=20 && rows>=4 )); then printf 'S B H A T U / 0\n'; fi
   return
 fi
 # Use a compact header if the pixel logo would consume valuable lines.
 if (( cols>=72 && rows>=33 )) && [[ -z "$page" ]]; then rfs_banner
 else printf '%s%s%s  %s\n' "$RFS_BOLD" 'RF SERVER' "$RFS_RESET" "$VERSION"; fi
 [[ ! -r "$APP_DIR/channel" ]] || read -r channel < "$APP_DIR/channel"
 if (( cols>=110 )); then rfs_update_display
 else printf '%s%s%s\n' "$RFS_DIM" "$(rfs_t 'Канал'): $channel" "$RFS_RESET"; fi
 if [[ -n "$page" ]]; then
   while IFS= read -r line; do rfs_menu_cell "$line" "$((cols-1))"; printf '\n'; done < <(rfs_menu_entries "$page")
   rfs_menu_cell '0|Назад' "$((cols-1))"; printf '\n'
 elif (( cols>=108 && rows>=30 )); then
   local -a l=() r=()
   mapfile -t l < <(for key in s h t; do rfs_menu_entries "$key"; printf '|\n'; done)
   mapfile -t r < <(for key in b a u; do rfs_menu_entries "$key"; printf '|\n'; done)
   width=$(((cols-4)/2))
   for ((i=0;i<${#l[@]} || i<${#r[@]};i++)); do
     left=${l[i]:-|}; right=${r[i]:-|}; rfs_menu_cell "$left" "$width"; printf '  '; rfs_menu_cell "$right" "$width"; printf '\n'
   done
   rfs_option 0 'Выход'
 else
   # Grouped view fits a short terminal. Legacy numeric shortcuts still work.
   for line in 'S|СИСТЕМА И ДИАГНОСТИКА' 'B|УПРАВЛЕНИЕ СЕРВЕРОМ' 'H|SSH И ЗАЩИТА' 'A|УСТАНОВКА СЕРВИСОВ' 'T|СКАНИРОВАНИЕ И ОТЧЁТЫ' 'U|ROUTERFORGE SERVER' '0|Выход'; do
     rfs_menu_cell "$line" "$((cols-1))"; printf '\n'
   done
 fi
}
rfs_menu_frame(){
 # Erase only while the menu owns the terminal; never clear a running command.
 printf '\033[H'; rfs_draw_menu; printf '\033[J'
 if (( RFS_COLS>=50 && RFS_ROWS>=12 )); then
   printf '%s%s' "$(rfs_t 'Выбор [0 — выход, R — экран]: ')" "$1"
 else printf 'RFS> %s' "$1"; fi
}
rfs_read_menu(){
 local buffer='' ch rc size oldsize='' last=$SECONDS escape=0
 RFS_MENU_DIRTY=1
 trap 'RFS_MENU_DIRTY=1' WINCH
 while :; do
   rfs_geometry; size="$RFS_ROWS:$RFS_COLS"
   if [[ "$size" != "$oldsize" ]] || (( RFS_MENU_DIRTY || SECONDS-last>=5 )); then
     rfs_menu_frame "$buffer"; oldsize=$size; last=$SECONDS; RFS_MENU_DIRTY=0
   fi
   # Preserve partially entered selections across timer ticks and WINCH.
   if IFS= read -r -s -n 1 -t 1 ch; then rc=0; else rc=$?; fi
   if (( rc!=0 )); then
     if (( rc==1 )) && [[ ! -t 0 ]]; then trap - WINCH; return 1; fi
     escape=0
     if [[ -z "$buffer" && "${RFS_UPDATE_LAST_CHECK:-0}" != 0 ]]; then
       local now; now=$(date +%s)
       if ((now-RFS_UPDATE_LAST_CHECK>=300)); then rfs_update_refresh || true; RFS_MENU_DIRTY=1; fi
     fi
     continue
   fi
   if (( escape )); then
     # Ignore CSI/SS3 sequences (arrows, focus events); focus-in redraws.
     if [[ "$ch" == '[' || "$ch" == O ]]; then escape=2; continue; fi
     if ((escape==2)) && [[ "$ch" == [0-9] || "$ch" == ";" || "$ch" == "?" ]]; then continue; fi
     escape=0; RFS_MENU_DIRTY=1; continue
   fi
   case "$ch" in
     $'\e') escape=1;;
     ''|$'\r') RFS_MENU_CHOICE=$buffer; trap - WINCH; printf '\n'; return 0;;
     $'\177'|$'\b') buffer=${buffer%?}; RFS_MENU_DIRTY=1;;
     r|R) buffer=''; RFS_MENU_DIRTY=1;;
     [0-9]) if [[ "$buffer" =~ ^[0-9]{0,1}$ ]]; then buffer+="$ch"; printf '%s' "$ch"; fi;;
     [sSbBhHaAtTuU]) if [[ -z "$buffer" ]]; then buffer=${ch,,}; printf '%s' "$ch"; fi;;
   esac
 done
}

rfs_update_refresh(){
 # Cache the last check for five minutes, unless manually forced.
 local force=${1:-0} now
 now=$(date +%s)
 if [[ "$force" == 1 || -z "${RFS_UPDATE_LAST_CHECK:-}" ]] ||
    (( now - RFS_UPDATE_LAST_CHECK >= 300 )); then
   rfs_update_probe
   RFS_UPDATE_LAST_CHECK=$now
 fi
}
rfs_update_display(){
 local line state_color=
 line=$(rfs_update_status_text)
 case "${RFS_UPDATE_STATE:-unavailable}" in
  available) state_color="$RFS_YELLOW" ;;
  current) state_color="$RFS_GREEN" ;;
  *) state_color="$RFS_DIM" ;;
 esac
 printf ' %s%s%s\n' "$state_color" "$line" "$RFS_RESET"
}
rfs_menu(){
 # Read-only check on entry and every five minutes while waiting for input.
 # No background worker, no automatic installation or service changes.
 (
  trap 'rfs_terminal_off' EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  rfs_terminal_on
  local choice rc before_revision after_revision request_reexec=0 RFS_MENU_PAGE=''
  rfs_update_refresh 1 || true
  while :; do
   rfs_update_refresh || true
   if [[ "${RFS_TUI_ACTIVE:-0}" == 1 ]]; then
     if rfs_read_menu; then choice=$RFS_MENU_CHOICE; rc=0; else rc=$?; fi
   else
     rfs_draw_menu
     if read -r -p "$(rfs_t 'Выбор [0 — выход]: ')" choice; then rc=0; else rc=$?; fi
   fi
   [[ "$rc" == 0 ]] || break
   # Empty Enter exits the main menu; timeout/EOF above never implies selection.
   choice=${choice:-0}
   if [[ "${RFS_TUI_ACTIVE:-0}" == 1 ]]; then
     case "$choice" in s|b|h|a|t|u) RFS_MENU_PAGE=$choice; continue;; esac
     if [[ "$choice" == 0 && -n "${RFS_MENU_PAGE:-}" ]]; then RFS_MENU_PAGE=''; continue; fi
   fi
   [[ "$choice" == 0 ]] && break
   rfs_redraw
   rfs_banner
   rfs_line
   case "$choice" in
    1) status || true;; 2) updates || true;; 3) ssh_prepare || true;;
    4) ufw_status || true;; 5) ufw_ssh || true;; 6) ufw_icmp || true;;
    7) scanner_install || true;; 8) scanner_run || true;; 9) reports || true;;
    16) scanner_geoip_install || true;;
    10)
      before_revision=$(cat "$APP_DIR/revision" 2>/dev/null || printf 'unknown')
      if self_update; then
        after_revision=$(cat "$APP_DIR/revision" 2>/dev/null || printf 'unknown')
        if [[ "$after_revision" =~ ^[a-f0-9]{40}$ && "$after_revision" != "$before_revision" ]]; then
          info "RFS_RESTART: $before_revision -> $after_revision"
          request_reexec=1
          break
        fi
      else
        info 'RFS_UPDATE: FAILED / current menu remains active'
      fi
      ;;
    15) rfs_update_refresh 1; rfs_update_display;;
    17) rfs_language_menu || true;;
    18) monitor_menu || true;;
    19) proxy_menu || true;;
    20) backup_menu || true;;
    21) apt_refresh || true;;
    11) rfs_install_third_party 3x-ui || true;;
    12) rfs_install_third_party lucx-ui || true;;
    13) rfs_install_third_party rkn-guard || true;;
    14) rfs_install_third_party mtproxyl || true;;
    *) info 'Неизвестный пункт';;
   esac
   rfs_pause
  done
  # Return a distinct status after alternate-screen EXIT cleanup.
  # Parent shell execs fresh code instead of reusing previously sourced functions.
  if [[ "$request_reexec" == 1 ]]; then return 75; fi
 )
}

rfs_install_third_party(){
 root || return 1
 local name=${1:-} url ref extra=() tmp sum
 case "$name" in
  3x-ui)
   ref='MHSanaei/3x-ui / master'; url='https://raw.githubusercontent.com/MHSanaei/3x-ui/master/install.sh'
   # Both projects use x-ui: never run upstream installer over an existing panel.
   if [[ -e /usr/local/x-ui || -e /etc/x-ui || -e /etc/systemd/system/x-ui.service ]] || command -v x-ui >/dev/null 2>&1; then
    die 'Обнаружен существующий x-ui/LucX. Установка заблокирована во избежание перезаписи.'; return 1
   fi
   ;;
  lucx-ui)
   ref='AlexeyLCP/lucx-ui / main'; url='https://raw.githubusercontent.com/AlexeyLCP/lucx-ui/main/install.sh'
   # Both LucX and classic 3x-ui use x-ui files/service. Block accidental replacement.
   if [[ -e /usr/local/x-ui || -e /etc/x-ui || -e /etc/systemd/system/x-ui.service ]] || command -v x-ui >/dev/null 2>&1; then
    die 'Найдена установленная панель x-ui/LucX. Перед миграцией нужна отдельная резервная копия; автоматическая установка заблокирована.'; return 1
   fi
   ;;
  rkn-guard)
   ref='Flecksis/rkn-guard / master'; url='https://raw.githubusercontent.com/Flecksis/rkn-guard/master/install.sh'
   extra=(install)
   ;;
  mtproxyl)
   ref='Liafanx/MTProxyL / main'; url='https://raw.githubusercontent.com/Liafanx/MTProxyL/main/install.sh'
   ;;
  *) die 'Unknown installer'; return 1;;
 esac
 command -v curl >/dev/null || { die 'curl не установлен'; return 1; }
 rfs_heading "THIRD-PARTY / $name"
 info "SOURCE: $ref"
 info "URL: $url"
 info 'Внешний установщик может изменить firewall, Docker, сервисы и порты.'
 info 'RouterForge Server не контролирует изменения, выполняемые внешним проектом.'
 confirm "$(rfs_t 'Скачать и запустить установщик') $name (root)?" || { info CANCELLED; return 0; }
 tmp=$(mktemp /tmp/rfs-external.XXXXXXXX.sh) || return 1
 if ! curl --proto '=https' --tlsv1.2 -fsSL --retry 2 --connect-timeout 10 --max-time 90 "$url" -o "$tmp"; then
  rm -f "$tmp"; die 'Download failed'; return 1
 fi
 if ! bash -n "$tmp"; then rm -f "$tmp"; die 'Upstream Bash syntax invalid'; return 1; fi
 sum=$(sha256sum "$tmp" | awk '{print $1}')
 info "DOWNLOADED_SHA256: $sum"
 info 'Этот SHA256 — идентификатор загрузки, не независимая проверка издателя.'
 if ! confirm "$(rfs_t 'Подтвердить выполнение установщика') $name (SHA256 выше)?"; then
  rm -f "$tmp"; info CANCELLED; return 0
 fi
 bash "$tmp" "${extra[@]}"
 local rc=$?
 rm -f "$tmp"
 return "$rc"
}
# Preserve the existing CLI name for compatibility, replace only interactive menu.
menu(){
 local result=0
 rfs_menu || result=$?
 if (( result == 75 )); then
   if [[ -x "$APP_DIR/manager.sh" ]]; then
     exec "$APP_DIR/manager.sh" menu
   fi
   die 'Installed RFS entrypoint missing after update'
   return 1
 fi
 return "$result"
}
