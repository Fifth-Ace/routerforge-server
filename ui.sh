#!/usr/bin/env bash
# RouterForge Server P6: colorful sectional TUI and opt-in third-party installers.
# This file is sourced by manager.sh, not executed directly.
if [[ -t 1 && -z ${NO_COLOR:-} ]]; then
  RFS_RESET=$'\033[0m'; RFS_BOLD=$'\033[1m'; RFS_BLUE=$'\033[36m'
  RFS_GREEN=$'\033[32m'; RFS_YELLOW=$'\033[33m'; RFS_DIM=$'\033[2m'; RFS_GRAY=$'\033[90m'
else
  RFS_RESET=; RFS_BOLD=; RFS_BLUE=; RFS_GREEN=; RFS_YELLOW=; RFS_DIM=; RFS_GRAY=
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
 # Buffered frames have no stdout TTY; reuse the original terminal color mode.
 if [[ -n "$RFS_RESET" && -z ${NO_COLOR:-} ]]; then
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
rfs_current_channel(){
 local channel=dev
 [[ ! -r "$APP_DIR/channel" ]] || read -r channel < "$APP_DIR/channel"
 [[ "$channel" == main || "$channel" == dev ]] || channel=dev
 printf '%s' "$channel"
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
# One canonical catalog. Visible numbering restarts at 1 on every page.
# Action IDs are internal only; selecting a number resolves against this catalog.
rfs_menu_entries(){
 case "$1" in
 '') printf '%s\n' '1|Система и диагностика|VPS, Ubuntu, APT, SWAP' '2|Сеть и Firewall' '3|Доступ и безопасность' '4|Приложения и службы' '22|Миграция сервера' '20|Резервное копирование' '7|RouterForge Server';;
 1) printf '%s\n' '1|Состояние VPS|ресурсы и сеть' '2|Обновить Ubuntu|системные пакеты' '21|Обновить кэш APT|списки пакетов' '23|Управление SWAP' '29|Перезагрузка сервера';;
 2) printf '%s\n' '28|Интерфейсы и маршруты' '24|Управление портами' '4|Статус UFW|правила файрвола' '5|Разрешить действующие SSH-порты|правила UFW' '6|ICMP DROP (опасно — отдельно подтверждается)|фильтрация ICMP' '7|Установить RealiTLScanner|TLS-сканер' '8|Сканировать соседнюю сеть /24 (IP + время)|проверка TLS' '9|Посмотреть отчёты|результаты сканирования' '16|Установить / обновить базу GeoIP Country.mmdb|база стран';;
 3) printf '%s\n' '18|API RouterForge|мониторинг и управление' '3|Подготовить SSH: указать порт вручную (без рестарта)|настройка порта'
     if [[ ${RFS_MENU_FULL_STATE:-off} == on ]]; then printf '%s\n' '25|Отключить полный доступ'
     else printf '%s\n' '25|Включить полный доступ'; fi;;
 4) printf '%s\n' '26|Службы systemd' '27|Контейнеры Docker' '19|Reverse Proxy Manager|конфигурация Nginx' '11|Классический 3x-ui (MHSanaei)|установка панели' '12|LucX-UI (AlexeyLCP)|установка панели' '13|RKN Guard (Flecksis)|установка сервиса' '14|MTProxyL (Liafanx)|установка сервиса';;
 7)
   local channel channel_label
   channel=$(rfs_current_channel)
   if [[ "$channel" == main ]]; then channel_label='Канал обновлений: STABLE — main'; else channel_label='Канал обновлений: DEV — dev'; fi
   printf '%s\n' '17|Язык / Language|русский или английский' '15|Проверить обновления RFS|запрос версии из GitHub' '10|Обновить RFS|используется текущий канал' "30|$channel_label";;
 esac
}
rfs_page_title(){
 local key label hint
 while IFS='|' read -r key label hint; do
   if [[ "$key" == "$1" ]]; then printf '%s' "$label"; return 0; fi
 done < <(rfs_menu_entries '')
}
# Do not wrap: the primary label has priority; hints are optional in a narrow PTY.
rfs_menu_cell(){
 local row=$1 limit=$2 state=${3:-} key label hint prefix plain shade gray='' remaining suffix
 IFS='|' read -r key label hint <<< "$row"
 label=$(rfs_t "$label")
 if [[ -z "$key" ]]; then prefix=''; shade=$RFS_BLUE; else prefix=" [$key] "; shade=$RFS_GREEN; [[ "$label" != *ICMP* ]] || shade=$RFS_YELLOW; fi
 plain="$prefix$label"
 if (( limit>0 && ${#plain}>limit )); then plain="${plain:0:limit-1}…"; fi
 case "$state" in
   on) shade=$RFS_GREEN;; off) shade=${RFS_GRAY:-$RFS_DIM};; warning) shade=$RFS_YELLOW;;
 esac
 if [[ -n "$state" || -z "$key" || "$label" == *ICMP* ]]; then
   printf '%s%s%s' "$shade" "$plain" "$RFS_RESET"
 else
   printf '%s%s%s%s' "$shade" "${plain:0:${#prefix}}" "$RFS_RESET" "${plain:${#prefix}}"
 fi
 if [[ -n "$hint" ]]; then
   hint=$(rfs_t "$hint"); suffix=" ($hint)"
   if (( limit>0 )); then
     remaining=$((limit-${#plain}))
     if (( remaining<7 )); then return 0; fi
     if (( ${#suffix}>remaining )); then suffix=" (${hint:0:remaining-4}…)"; fi
   fi
   if [[ -t 1 && -z ${NO_COLOR:-} ]] || [[ -n "$RFS_RESET" ]]; then gray=$'\033[90m'; fi
   printf '%s%s%s' "$gray" "$suffix" "$RFS_RESET"
 fi
}
# The legacy operational submenus use the same numbered, one-column rows.
rfs_submenu_option(){
 local limit=0
 if [[ -t 0 && -t 1 ]]; then rfs_geometry; limit=$((RFS_COLS>1?RFS_COLS-1:1)); fi
 rfs_menu_cell "$1" "$limit" "${2:-}"; printf '\n'
}
# Common operational submenu: redraw only between actions, never while a
# wizard, live job or one-time credential is being displayed.
rfs_submenu_start(){
 local title=$1
 rfs_geometry
 rfs_redraw
 if [[ "${RFS_TUI_ACTIVE:-0}" == 1 ]]; then
   # Reserve space for the actual options and input on shorter terminals.
   local RFS_ROWS=$RFS_ROWS
   if (( RFS_ROWS >= 26 && RFS_ROWS < 36 )); then RFS_ROWS=25; fi
   rfs_menu_header
 fi
 rfs_title "$title"
}
rfs_submenu_read(){
 printf '%s' "$(rfs_t 'Выбор [0 / Enter — назад]: ')"
 IFS= read -r RFS_SUBMENU_CHOICE
}
rfs_submenu_continue(){
 if [[ -t 0 ]]; then
   printf '\n%s' "$(rfs_t 'Enter — продолжить в этом меню...')"
   IFS= read -r _ || true
 fi
}
rfs_action(){
 local rc=0
 "$@" || rc=$?
 if (( rc != 0 )); then info "STATE: FAIL / RC=$rc"; fi
}
rfs_submenu_action(){
 printf '\n'
 rfs_action "$@"
 rfs_submenu_continue
}
rfs_toggle_option(){
 local n=$1 label=$2 state=$3 hint
 case "$state" in
   on) hint='нажмите для выключения'; label="$(rfs_t "$label") — $(rfs_t 'Включено')";;
   off) hint='нажмите для включения'; label="$(rfs_t "$label") — $(rfs_t 'Выключено')";;
   *) hint='нажмите для повторной активации'; label="$(rfs_t "$label") — $(rfs_t 'Требует внимания')"; state=warning;;
 esac
 rfs_submenu_option "$n|$label|$hint" "$state"
}
# Header geometry is independent of page. Update status is never omitted merely
# because of width; a shorter status precedes the menu in a narrow terminal.
rfs_menu_header(){
 local cols=${RFS_COLS:-80} rows=${RFS_ROWS:-40} revision=local channel=dev limit
 limit=$((cols>1?cols-1:1))
 if [[ "${RFS_TUI_ACTIVE:-0}" != 1 ]]; then
   rfs_banner; rfs_line; rfs_update_display; return
 fi
 if (( cols>=72 && rows>=26 )); then
   rfs_banner; rfs_update_display "$limit"; rfs_line
 elif (( rows>=13 && cols>=24 )); then
   [[ ! -r "$APP_DIR/revision" ]] || read -r revision < "$APP_DIR/revision"
   [[ ! -r "$APP_DIR/channel" ]] || read -r channel < "$APP_DIR/channel"
   rfs_menu_cell "|RouterForge Server  $VERSION" "$limit"; printf '\n'
   rfs_menu_cell "|$(rfs_t 'Сборка'): ${revision:0:12}  |  $(rfs_t 'Канал'): $channel" "$limit"; printf '\n'
   rfs_update_display "$limit"
 else
   # On short terminals reserve rows for selections and the input prompt.
   rfs_update_display "$limit"
 fi
}
rfs_draw_menu(){
 local page=${RFS_MENU_PAGE:-} cols=${RFS_COLS:-80} rows=${RFS_ROWS:-40} line i limit back='Выход' title='Главное меню'
 local -a entries=() visible=()
 mapfile -t entries < <(rfs_menu_entries "$page")
 for ((i=0;i<${#entries[@]};i++)); do visible+=("$((i+1))|${entries[i]#*|}"); done
 if [[ -n "$page" ]]; then back='Назад'; title=$(rfs_page_title "$page"); fi
 rfs_menu_header
 if [[ "${RFS_TUI_ACTIVE:-0}" != 1 ]]; then
   rfs_title "$title"
   for line in "${visible[@]}"; do rfs_menu_cell "$line" 0; printf '\n'; done
   rfs_option 0 "$back"; rfs_line; return
 fi
 limit=$((cols>1?cols-1:1))
 if (( rows>=11 )); then rfs_menu_cell "|$title" "$limit"; printf '\n'; fi
 for line in "${visible[@]}"; do rfs_menu_cell "$line" "$limit"; printf '\n'; done
 rfs_menu_cell "0|$back" "$limit"; printf '\n'
}
rfs_menu_frame(){
 # Render first, then replace the complete screen in a single printf. Clearing
 # from the bottom after printing leaves old glyphs on overwritten short rows.
 local frame prompt
 if [[ -n "${RFS_MENU_PAGE:-}" ]]; then prompt='Выбор [0 / Enter — назад]: '
 else prompt='Выбор [0 / Enter — выход]: '; fi
 if (( RFS_COLS<50 || RFS_ROWS<12 )); then prompt='RFS> '; fi
 frame=$(rfs_draw_menu; printf '%s%s' "$(rfs_t "$prompt")" "$1")
 printf '\033[0m\033[H\033[2J\033[H%s' "$frame"
}

rfs_read_menu(){
 local buffer='' ch rc size oldsize='' last=$SECONDS escape=0 invalid=0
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
     ''|$'\r')
       if (( invalid )); then buffer=''; invalid=0; RFS_MENU_DIRTY=1; continue; fi
       RFS_MENU_CHOICE=$buffer; trap - WINCH; printf '\n'; return 0;;
     $'\177'|$'\b') buffer=${buffer%?}; invalid=0; RFS_MENU_DIRTY=1;;
     [0-9]) if [[ "$buffer" =~ ^[0-9]{0,1}$ ]]; then buffer+="$ch"; printf '%s' "$ch"; else invalid=1; fi;;
     *) invalid=1;;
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
 local line state_color= limit=${1:-0} state=${RFS_UPDATE_STATE:-unavailable} revision=${RFS_UPDATE_REMOTE_SHA:-unknown} version=${RFS_UPDATE_REMOTE_VERSION:-unknown}
 line=$(rfs_update_status_text)
 case "$state" in
   available) state_color="$RFS_YELLOW";;
   current) state_color="$RFS_GREEN";;
   *) state_color="$RFS_DIM";;
 esac
 if (( limit>0 && ${#line}+1>limit )); then
   case "$state" in
     available)
       line="$(rfs_t 'Доступно обновление')"
       if [[ "$revision" =~ ^[a-f0-9]{40}$ ]]; then line+=": ${revision:0:12}"; fi
       if [[ "$version" != unknown ]] && (( ${#line}+${#version}+4<=limit )); then line+=" ($version)"; fi
       ;;
     current) line="$(rfs_t 'Версия актуальна')";;
     *) line="$(rfs_t 'Проверка обновлений недоступна')";;
   esac
   if (( ${#line}+1>limit )); then
     case "$state" in
       available) line="$(rfs_t 'Обновление')"; if [[ "$revision" =~ ^[a-f0-9]{40}$ ]]; then line+=" ${revision:0:12}"; fi;;
       current) line="$(rfs_t 'Актуально')";;
       *) line="$(rfs_t 'Проверка недоступна')";;
     esac
   fi
   if (( ${#line}+1>limit )); then
     if (( limit>1 )); then line="${line:0:limit-2}…"; else line=''; fi
   fi
 fi
 printf ' %s%s%s\n' "$state_color" "$line" "$RFS_RESET"
}
rfs_swap_menu(){
 local value
 while :; do
  rfs_submenu_start 'Управление SWAP'
  rfs_submenu_option '1|Состояние SWAP'
  rfs_submenu_option '2|Выбрать размер SWAP'
  rfs_submenu_option '3|Включить управляемый SWAP'
  rfs_submenu_option '4|Отключить управляемый SWAP'
  rfs_submenu_option '5|Удалить управляемый SWAP'
  rfs_submenu_option '6|Настроить swappiness'
  rfs_submenu_option '7|Политика SWAP при восстановлении'
  rfs_submenu_option '0|Назад'
  rfs_submenu_read || return 0
  case "$RFS_SUBMENU_CHOICE" in
   1) rfs_submenu_action swap status --human "$RFS_LANG";;
   2) read -r -p "$(rfs_t 'Размер в ГиБ [auto / 1 / 2 / 4 / 8 / 16]: ')" value || return 0
      rfs_submenu_action swap size "${value:-auto}";;
   3) read -r -p "$(rfs_t 'Размер в ГиБ [auto / 1 / 2 / 4 / 8 / 16]: ')" value || return 0
      rfs_submenu_action swap enable --size "${value:-auto}";;
   4) rfs_submenu_action swap disable;;
   5) confirm "$(rfs_t 'Удалить управляемый SWAP?')" && rfs_submenu_action swap remove;;
   6) read -r -p 'swappiness [0–200]: ' value || return 0
      rfs_submenu_action swap swappiness "$value";;
   7) read -r -p "$(rfs_t 'Политика [preserve / auto / manual]: ')" value || return 0
      if [[ "$value" == manual ]]; then
       read -r -p "$(rfs_t 'Размер в ГиБ [auto / 1 / 2 / 4 / 8 / 16]: ')" value || return 0
       rfs_submenu_action swap policy manual "$value"
      else
       rfs_submenu_action swap policy "${value:-preserve}"
      fi;;
   0|'') return 0;;
   *) rfs_submenu_action info 'Неизвестный пункт';;
  esac
 done
}
rfs_ports_menu(){
 local port proto source action
 while :; do
  rfs_submenu_start 'Управление портами'
  rfs_submenu_option '1|Прослушиваемые порты и процессы'
  rfs_submenu_option '2|Состояние и правила UFW'
  rfs_submenu_option '3|Открыть TCP/2233 для RouterForge'
  rfs_submenu_option '4|Закрыть правило RFS для TCP/2233'
  rfs_submenu_option '5|Открыть порт или диапазон'
  rfs_submenu_option '6|Закрыть правило RFS для порта или диапазона'
  rfs_submenu_option '0|Назад'
  rfs_submenu_read || return 0
  case "$RFS_SUBMENU_CHOICE" in
   1) rfs_submenu_action ports listen;;
   2) rfs_submenu_action ports status;;
   3) confirm 'Открыть TCP/2233 для всех адресов?' && rfs_submenu_action ports open 2233;;
   4) rfs_submenu_action ports close 2233;;
   5|6) action=open; [[ "$RFS_SUBMENU_CHOICE" == 5 ]] || action=close
        read -r -p "$(rfs_t 'Порт или диапазон: ')" port || return 0
        read -r -p "$(rfs_t 'Протокол [tcp / udp / both]: ')" proto || return 0
        read -r -p "$(rfs_t 'Источник [any / IP / подсеть]: ')" source || return 0
        rfs_submenu_action ports "$action" "$port" --proto "${proto:-tcp}" --from "${source:-any}";;
   0|'') return 0;;
   *) rfs_submenu_action info 'Неизвестный пункт';;
  esac
 done
}

rfs_migration_menu(){
 local choice
 while :; do
  rfs_submenu_start 'Миграция сервера'
  rfs_submenu_option '1|Начать миграцию'
  rfs_submenu_option '2|Продолжить или повторить миграцию'
  rfs_submenu_option '3|Отменить миграцию с очисткой'
  rfs_submenu_option '4|Вернуть работу на исходный сервер|остановить назначение'
  rfs_submenu_option '5|Запустить источник без остановки назначения'
  rfs_submenu_option '0|Назад'
  rfs_submenu_read || return 0; choice=$RFS_SUBMENU_CHOICE
  case "$choice" in
   [1-5]) rfs_submenu_action rfs_migration_dialog "$choice";;
   0|'') return 0;;
   *) rfs_submenu_action info 'Неизвестный пункт';;
  esac
 done
}
rfs_migration_dialog(){
 rfs_line
 RFS_BLUE="$RFS_BLUE" RFS_YELLOW="$RFS_YELLOW" RFS_RESET="$RFS_RESET" \
  python3 -B "$APP_DIR/migration.py" "$RFS_LANG" --action "$1"
}

rfs_reboot_dialog(){
 local answer
 root || return 1
 read -r -p "$(rfs_t 'Для перезагрузки этого сервера введи REBOOT: ')" answer || return 0
 if [[ "$answer" == REBOOT ]]; then systemctl reboot; fi
}
rfs_network_overview(){
 ip -br address
 ip route show table all
 ip -6 route show table all
}
rfs_menu(){
 # Read-only check on entry and every five minutes while waiting for input.
 # No background worker, no automatic installation or service changes.
 (
  trap 'rfs_terminal_off' EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  rfs_terminal_on
  local choice rc before_revision after_revision request_reexec=0 RFS_MENU_PAGE='' RFS_MENU_FULL_STATE=''
  rfs_update_refresh 1 || true
  while :; do
   rfs_update_refresh || true
   if [[ "$RFS_MENU_PAGE" == 3 ]]; then
     if management status 2>/dev/null | grep -Fxq 'FULL ACCESS: enabled'; then RFS_MENU_FULL_STATE=on
     else RFS_MENU_FULL_STATE=off; fi
   fi
   if [[ "${RFS_TUI_ACTIVE:-0}" == 1 ]]; then
     if rfs_read_menu; then choice=$RFS_MENU_CHOICE; rc=0; else rc=$?; fi
   else
     rfs_draw_menu
     if read -r -p "$(rfs_t 'Выбор [0 — выход]: ')" choice; then rc=0; else rc=$?; fi
   fi
   [[ "$rc" == 0 ]] || break
   # Empty Enter and 0 both mean Back (or Exit at the root).
   choice=${choice:-0}
   if [[ "$choice" == 0 ]]; then
     if [[ -n "$RFS_MENU_PAGE" ]]; then RFS_MENU_PAGE=''; continue; fi
     break
   fi
   local -a choices=()
   mapfile -t choices < <(rfs_menu_entries "$RFS_MENU_PAGE")
   if ! [[ "$choice" =~ ^[1-9][0-9]?$ ]] || (( choice > ${#choices[@]} )); then
     info 'Неизвестный пункт'; continue
   fi
   choice=${choices[choice-1]%%|*}
   if [[ -z "$RFS_MENU_PAGE" ]]; then
     if [[ "$choice" == 22 || "$choice" == 20 ]]; then :
     else RFS_MENU_PAGE=$choice; continue; fi
   fi
   if [[ "${RFS_TUI_ACTIVE:-0}" == 1 ]]; then rfs_geometry; fi
   rfs_redraw
   rfs_menu_header
   case "$choice" in
    1) rfs_action status;; 2) rfs_action updates;; 3) rfs_action ssh_prepare;;
    4) rfs_action ufw_status;; 5) rfs_action ufw_ssh;; 6) rfs_action ufw_icmp;;
    7) rfs_action scanner_install;; 8) rfs_action scanner_run;; 9) reports || info "STATE: FAIL / RC=$?";;
    16) rfs_action scanner_geoip_install;;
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
    17) rfs_language_menu || info "STATE: FAIL / RC=$?";;
    18) monitor_menu || info "STATE: FAIL / RC=$?";;
    19) proxy_menu || info "STATE: FAIL / RC=$?";;
    20) backup_menu || info "STATE: FAIL / RC=$?";;
    22) rfs_migration_menu || info "STATE: FAIL / RC=$?";;
    23) rfs_swap_menu || info "STATE: FAIL / RC=$?";;
    24) rfs_ports_menu || info "STATE: FAIL / RC=$?";;
    25) rfs_action rfs_full_access;;
    26) rfs_action systemctl list-units --type=service --all --no-pager;;
    27) rfs_action docker ps -a;;
    28) rfs_action rfs_network_overview;;
    29) rfs_action rfs_reboot_dialog;;
    30) rfs_channel_menu || info "STATE: FAIL / RC=$?";;
    21) rfs_action apt_refresh;;
    11) rfs_action rfs_install_third_party 3x-ui;;
    12) rfs_action rfs_install_third_party lucx-ui;;
    13) rfs_action rfs_install_third_party rkn-guard;;
    14) rfs_action rfs_install_third_party mtproxyl;;
    *) info 'Неизвестный пункт';;
   esac
   case "$choice" in 9|17|18|19|20|22|23|24|30) ;; *) rfs_pause;; esac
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
