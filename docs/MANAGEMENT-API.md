# RFS Native Management API v1 / W4.12A–B

## Русский

Управление резервным копированием через тот же HTTPS origin, который уже используется для RFS API. Мониторинг остаётся непривилегированным и использует свой прежний токен. Управление выключено при установке и требует отдельного явного включения владельцем сервера.

В меню RFS → Система и диагностика → API RouterForge включите управление. CLI: `rfs management enable` (мониторинг должен быть уже включён). Сохраните выданный токен в защищённом месте. `rfs management status`, `rfs management rotate`, `rfs management disable` не меняют токен мониторинга. При первом включении перезапускается только RFS monitor, чтобы применить локальную группу доступа к сокету. Обновление RFS не включает управление автоматически.

Маршрут `POST /api/v1/manage/backup`, `Authorization: Bearer <management-token>`, `Content-Type: application/json`. Тело — существующий backup RPC, например `{"action":"capabilities"}` или `{"action":"profiles"}`. Возвращается прежний контракт `{"ok":true,"result":...}` / `{"ok":false,"error":"..."}`. Доступны профили, задания, запуск, опрос состояния, остановка, каталог RFF и существующие операции RPC. Задания выполняются существующими системными worker; наблюдение за ними не зависит от HTTP-соединения.

Используйте доверенный HTTPS reverse proxy: проксирование маршрута `/api/v1/manage/backup` на существующий loopback `127.0.0.1:18765`, с передачей Authorization и таймаутом чтения до 100 секунд. Если текущий прокси передаёт все пути `/api/v1/`, менять маршруты обычно не нужно. Никаких новых внешних портов, изменений UFW или SSH. HTTP с внешней сети для токена не допускается.

Отдельный токен управления хранится на сервере только в виде SHA-256. HTTP gateway не запускает процессы с root: локальный systemd socket-activated broker с ограниченным доступом группы проверяет токен и вызывает только существующий `backup.py rpc`. Токен управления имеет существенные полномочия доступа к резервируемым данным и операциям, храните его как административный секрет. Произвольные shell-команды не поддерживаются. `503 MANAGEMENT_UNAVAILABLE` — брокер недоступен до отправки; `504 MANAGEMENT_OUTCOME_UNKNOWN` — операция могла выполниться, сначала проверьте список заданий/операций, не повторяйте её вслепую. Ошибки авторизации возвращают 401.

W4.12B: RouterForge использует сохранённое HTTPS-подключение RFS и отдельный управляющий токен. Настройте токен управления в карточке сервера, либо через «Перейти на API» в Backup Center. Существующий токен мониторинга не меняется. SSH не нужен для Backup Center; старый SSH-транспорт доступен по явному выбору. При неопределённом результате не повторяйте операцию через другой транспорт до проверки состояния.

Потоковые маршруты `POST /api/v1/manage/backup/download` (JSON `{"id":"<archive-id>","storage":"server"}`) и `POST /api/v1/manage/backup/import` (application/octet-stream, Content-Length, `X-RFS-RFF-Storage`, опциональный `X-RFS-RFF-Key`) используют тот же управляющий токен и существующий RFF-движок. Архивы передаются блоками, с проверкой SHA-256; проверка и публикация импорта остаются на сервере. Новый локальный socket-activated stream broker не имеет 100-секундного общего лимита JSON RPC; есть таймаут бездействия 300 секунд. На прокси пропускайте оба маршрута, Authorization и заголовки RFF, отключите буферизацию запросов и ответов для них (`proxy_request_buffering off`, `proxy_buffering off` для Nginx), настройте допустимый размер тела и таймауты передачи под размеры архивов. Повторно выполните `rfs management enable` после обновления W4.12A, чтобы установить новый сокет; имеющийся токен сохраняется. Новых внешних портов нет.

Нативный терминал, файлы, пакеты и прокси — следующие этапы. Старые SSH/SFTP-инструменты продолжают работать. Для обновления текущего RFS с изменением install manifest используйте штатное CLI self-update, а не двухфайловое обновление Software Manager.

## English

W4.12A adds a native backup JSON RPC route on the existing RFS HTTPS origin. Monitoring remains unprivileged, with its unchanged token. Management is disabled by default; enable explicitly via the RFS API menu or `rfs management enable` after enabling monitoring. The operation restarts only the monitor to grant access to the local group-restricted socket. `rfs management status`, `rfs management rotate`, and `rfs management disable` manage the separate credential and do not rotate the monitoring token.

Send `POST /api/v1/manage/backup` with `Authorization: Bearer <management-token>`, `Content-Type: application/json`, and the existing backup RPC JSON (e.g. `{"action":"capabilities"}`). The existing `{ "ok": true, "result": ... }` / `{ "ok": false, "error": "..." }` contract is retained. Profiles, tasks, start/run/cancel and the RFF catalogue use the existing engine and detached systemd workers. A local privileged socket-activated broker verifies the separate token hash and invokes only `backup.py rpc`; there is no arbitrary command execution. Treat the management token as an administrative secret. `503 MANAGEMENT_UNAVAILABLE` means the broker was unavailable before sending; `504 MANAGEMENT_OUTCOME_UNKNOWN` means inspect existing jobs before retrying. Authentication failures return 401.

Use a trusted HTTPS reverse proxy forwarding this path and Authorization to the existing `127.0.0.1:18765` gateway with a read timeout of at least 100 seconds. No external ports, firewall, or SSH settings are changed. Installation never enables management automatically. W4.12B adds native RF Backup Center transport and binary archive transfer on the same origin. Save the separate management token in the existing RFS connection; monitoring credentials remain unchanged. No SSH profile is required for Backup Center. An explicit SSH fallback remains available; do not retry an uncertain mutation through another channel before reconciling its state.

`POST /api/v1/manage/backup/download` accepts archive id/storage JSON and returns an HTTP attachment. `POST /api/v1/manage/backup/import` accepts application/octet-stream with Content-Length, X-RFS-RFF-Storage and optional X-RFS-RFF-Key. Both use the management token. A separate local socket broker streams bounded chunks without the JSON broker's 100-second total timeout; an idle timeout of 300 seconds remains. Forward both routes and RFF headers, disable proxy request/response buffering for them and configure upload size and timeouts for your archives. Run `rfs management enable` again after updating from W4.12A to install the new socket; the existing token is preserved. No new external port. Native terminal, files and other management domains remain future stages. Use the regular CLI self-update for this changed installation manifest.


## Native tools (W4.12C–E)

After updating, run `rfs management enable` once to install the new native socket
and reload the unprivileged gateway. The existing management token is preserved.
The monitoring token never authorizes these routes. The default management scope
includes typed proxy/software RPC, but not a shell or the general file manager.

To grant the existing **management token full root access**, explicitly use
`rfs management full-enable` (or the corresponding local RFS menu action).
This elevates every holder of that token; keep it private and rotate if needed.
`rfs management full-disable` revokes the terminal/file scope and closes active
sessions. `rfs management rotate` revokes the previous credential. Monitoring and
backup RPC do not require full access. No SSH or firewall change is made.

The native routes are authenticated HTTP/1.1 WebSocket upgrades at
`/api/v1/manage/native/{terminal,files,proxy}?cols=80&rows=24`. The HTTPS proxy
must forward Upgrade/Connection headers and allow long-lived WebSocket sessions.
No external port or browser-visible token is added. A separate local socket
activates each worker and keeps archive streaming separate. Terminal uses a
real login Bash PTY with resize, control characters, UTF-8 and standard terminal
output. Files tunnel the existing SFTP wire protocol to the local
`/usr/lib/openssh/sftp-server` executable (package `openssh-sftp-server`), **not**
an SSH connection or a running sshd. The existing file manager operations and
limits remain unchanged. Proxy and software operations use the existing typed
RPC and its transaction/worker contracts; no arbitrary command parameter.
Terminal and file sessions inherit the current 30-minute session limit. Existing
SSH transport remains selectable. No automatic replay of uncertain mutations.

For this transition from W4.12B, use the existing local `rfs self-update` on an
installed DEV server: the installation manifest has new unit files and the old
GUI software updater does not know those paths. Check the installed channel
before updating. Do not switch production channels for this migration.


## Unified access / Единый доступ (DEV)

The management token is now the universal token. The monitor-only token remains
valid for GET capabilities/status and is never accepted by the privileged brokers.
The monitoring service loads both hashes using systemd credentials; no bearer
secret is copied into the unit. An explicit management rotation reloads the
monitor and invalidates the previous universal token. Existing token hashes are
retained during a local bootstrap upgrade. Management and Full Access switches
still enforce permissions independently; disabling management does not disable
monitoring with the universal token. Native terminal/files require Full Access.

В меню RFS → API RouterForge включите мониторинг, управление (если требуется),
полный доступ (если нужен) и внешний HTTPS API. Используйте один универсальный
токен; токен только для мониторинга — дополнительный. В RouterForge вставьте
токен в основное поле: его область определяется по аутентифицированному HTTPS
GET /api/v1/capabilities (`tokenScope: universal|monitor`). Существующие раздельные
токены поддерживаются через дополнительный режим совместимости.

### Managed external HTTPS

`rfs https enable|disable|settings|status` and the corresponding menu items
manage `/etc/nginx/conf.d/routerforge-api.conf` and private RFS settings. A domain
or public IPv4 plus port (default 2233) is required. Automatic certificate mode uses a pinned acme.sh release (3.1.6) with Nginx
webroot and needs inbound TCP 80. Public IPv4 uses the Let’s Encrypt shortlived
profile with a three-day fallback renewal interval. A dedicated systemd timer
checks renewal every six hours and reloads Nginx after certificate installation.
Existing Certbot certificates are retained on update; explicit HTTPS activation
or reconfiguration migrates automatic issuance to acme.sh. Other applications’
ACME clients and certificates are not modified.
A pre-existing trusted fullchain/private key can be selected instead. No TLS
verification bypass, no arbitrary website rewrite, and no UFW rules are changed.
If a host/port is already occupied by an unrelated virtual host, the owned
configuration is rolled back; the operator can choose a different endpoint or
an existing trusted certificate. Older hand-written proxy configs are not
adopted or rewritten automatically.

The public virtual host exposes only the existing monitoring, backup RPC, archive
streaming and native WebSocket routes. Uploads stream without a fixed nginx body
limit on the import endpoint only. Disabling HTTPS retains settings and the
ACME challenge path for renewal (if automatic); API routes are removed. A local
bootstrap update reconciles owned routes and refreshes the monitoring credential.
Remote in-place update from a version that lacks this runtime file requires the
normal `rfs self-update` bootstrap. A reload can close existing monitor/native
connections; background backup jobs are not stopped.

A successful local TLS probe is not proof of Internet reachability; the
RouterForge connection check verifies the external path.

### Common SFTP / RFF profiles and backup dependencies

DEV: RouterForge can explicitly import an existing managed SFTP/RFF profile from an authenticated full-access RFS connection, keep its credentials in its encrypted local vault, and attach it to another RFS over verified HTTPS. The source export operation is reserved for full-access tokens; the RouterForge web API returns only metadata. New managed SFTP/RFF profiles created through native RouterForge management are saved to the common vault when possible. Source jobs, retention, archives and encryption keys are never copied. Other storage formats remain server-local. The vault is not included in ordinary portable configuration exports.

Backup RPC exposes `dependency-install` with fixed names `restic`, `rff`, `smb`, `nfs`, `sftp`. It starts the existing persistent backup worker and installs only the selected APT dependencies (no OS upgrade or package removals). Status is available through runs/run and capabilities. The package transaction cannot be cancelled mid-dpkg.

Общие SFTP/RFF профили сохраняются на роутере отдельно от локальных профилей VPS. Первичный импорт существующих учётных данных требует полного доступа к исходному RFS. Установка зависимостей выполняется фоновой задачей, без SSH и обновления всей ОС.

Recovery stream failures retain the original TAR/RFF exception (including the affected member where available), with bounded Zstd diagnostics in the operation log. The authenticated envelope, full inspection and isolated extraction are unchanged.

### Prepared-stage portable application deployment (DEV)

`recovery-deploy-plan` accepts a completed recovery run ID (`stage`), verifies its private staging directory and recovery metadata, and returns a bounded plan of portable data directories and Docker Compose projects. `recovery-deploy-start` accepts the same stage, plan digest, and selected item IDs. The full-access management token is required. The existing background worker persists operation and per-item results. No NAS access or repeated RFF extraction occurs. Data is copied to absent destinations with rsync and atomic no-replace publication; home accounts use matching UID/GID and no source passwords or SSH keys. Consistent SQLite copies in selected paths are restored; PostgreSQL/MySQL dumps require separate application-specific recovery. Compose restores named local volumes and verifies started services with the target Docker engine; external volumes/networks, host-access configuration, local builds, unknown bind paths, standalone containers and arbitrary native systemd services are not migrated automatically. The source copy stays intact. A failure can leave completed data/accounts/volumes on the target; the report records the actual partial result, and no existing target directory is overwritten. This is portable application migration, **not** whole-OS/bare-metal recovery. Source database consistency is limited by the original backup.

### W4.15 — Server Environment Recovery

Full RFF capture and staged extraction are unchanged. Existing recovery-deploy-plan/start now list missing non-system manual APT packages, supported native app directories, available logical PostgreSQL/MySQL dumps and simple custom systemd units with portable executables. `recovery_environment: 1` advertises the expanded selection. The target package database is never restored; package installation uses target repositories, rejects simulated removals/upgrades and preserves installed configuration. Existing databases and directories are never overwritten. PostgreSQL imports with no original owner or ACLs; MySQL-family import uses a restricted new-schema account that is locked afterward. Database logins/role mappings require separate recovery. Only eligible custom units are installed, and source-enabled units are started and verified. Existing RFS and control-plane service files are not copied. The report lists omitted/unsupported objects and actual per-item results. This is not a complete migration of every possible application: arbitrary units, existing conflicting app configs, vendor repositories, native DB roles, standalone Docker, certificates/cron and Bare Metal still require explicit support. The existing staged backup remains reusable.

### W4.16A — additive web data and portable standalone containers

Existing root-owned, non-writable-by-other web directories can be selected in missing-only merge mode. A private staging copy is published with dirfd-relative no-replace operations; existing objects are preserved and counted in the report. Source symlinks in a merge require separate review. This is not a replacement of an existing site or configuration. Standalone Docker containers are recognized from the already prepared filesystem and captured inventory. The adapter reconstructs portable bridge-network containers with the exact source image ID, local named volumes and binds inside restored data. Creation uses the local Engine API (secrets never in argv or plan); the original running/stopped state and health are checked. Host networking, privileged/device options, custom networks, shared standalone volumes, nonempty or unknown writable layers, and unavailable exact images require separate review. Existing containers/volumes are never overwritten. Grouped selection in the UI is by object type, not a claim that arbitrary application dependency graphs are resolved. Full systemd, Nginx config, certificates, cron, vendor repositories and Bare Metal remain outside W4.16A.

### W4.16B+C — recovered image layers and application configuration

For a staged overlay2 standalone container with a nonempty writable layer, rebuild a portable Docker image from the archived image config and verified layerdb chain, converting OverlayFS whiteouts and opaque directories into OCI tar changesets. Numeric IDs, file types, hardlinks, modes and PAX xattrs are serialized; unsupported redirect/metacopy metadata is reported, not ignored. The rebuilt image has a new ID and is verified by Docker load, not by comparing it to the old image ID. Do not copy Docker daemon storage or registry tags. Default bridge networking remains supported; NET_ADMIN/NET_RAW and the local /dev/net/tun device require explicit selection. Host networking, arbitrary devices, privileged containers, unsupported custom networks and shared volumes remain blocked.

Application settings: Let’s Encrypt tree with internal relative links and verified live certificate/key pairs; Nginx site/snippet configuration with only absent or verified pristine target dpkg conffiles replaced, managed RFS configuration preserved, nginx -t and managed HTTPS health checks, and rollback on failure. Global nginx.conf and module configuration remain target-owned. Complex systemd definitions/drop-ins and recognized referenced files may be installed without activation; source-enabled compatible services have a separate explicit activation item. Firewall/host-control units are not activated automatically. Cron files and absent user crontabs are explicitly selected, not auto-run by the recovery worker; job execution and certificate renewal are not verified. Vendor APT repositories, Python environment rebuild, standalone custom network metadata and Bare Metal still require further work. Existing prepared RFF is reused.

### W4.16D network recovery
Standalone containers support host/none networking and local IPv4 bridge networks. Future captures include network definitions. Older endpoint-only archives may reconstruct a simple bridge using the observed subnet, gateway, IPv4 address and aliases, with explicit selection and a visible approximation warning. Other drivers, IPv6, host network with extra capabilities/devices, host routes overlapping the requested subnet, and unrelated same-name target networks are rejected. Only newly created recovery-owned networks may be reused by later containers. Network verification follows container creation; cleanup removes only networks created during a failed item. Identical existing complex unit definitions and their assets are recognized without overwriting them; activation includes data dependencies. Conflicting definitions, network-changing service activation and repository restrictions remain unchanged.
