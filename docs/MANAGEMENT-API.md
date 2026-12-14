# RFS Native Management API v1 / W4.12A

## Русский

Управление резервным копированием через тот же HTTPS origin, который уже используется для RFS API. Мониторинг остаётся непривилегированным и использует свой прежний токен. Управление выключено при установке и требует отдельного явного включения владельцем сервера.

В меню RFS → Система и диагностика → API RouterForge включите управление. CLI: `rfs management enable` (мониторинг должен быть уже включён). Сохраните выданный токен в защищённом месте. `rfs management status`, `rfs management rotate`, `rfs management disable` не меняют токен мониторинга. При первом включении перезапускается только RFS monitor, чтобы применить локальную группу доступа к сокету. Обновление RFS не включает управление автоматически.

Маршрут `POST /api/v1/manage/backup`, `Authorization: Bearer <management-token>`, `Content-Type: application/json`. Тело — существующий backup RPC, например `{"action":"capabilities"}` или `{"action":"profiles"}`. Возвращается прежний контракт `{"ok":true,"result":...}` / `{"ok":false,"error":"..."}`. Доступны профили, задания, запуск, опрос состояния, остановка, каталог RFF и существующие операции RPC. Задания выполняются существующими системными worker; наблюдение за ними не зависит от HTTP-соединения.

Используйте доверенный HTTPS reverse proxy: проксирование маршрута `/api/v1/manage/backup` на существующий loopback `127.0.0.1:18765`, с передачей Authorization и таймаутом чтения до 100 секунд. Если текущий прокси передаёт все пути `/api/v1/`, менять маршруты обычно не нужно. Никаких новых внешних портов, изменений UFW или SSH. HTTP с внешней сети для токена не допускается.

Отдельный токен управления хранится на сервере только в виде SHA-256. HTTP gateway не запускает процессы с root: локальный systemd socket-activated broker с ограниченным доступом группы проверяет токен и вызывает только существующий `backup.py rpc`. Токен управления имеет существенные полномочия доступа к резервируемым данным и операциям, храните его как административный секрет. Произвольные shell-команды не поддерживаются. `503 MANAGEMENT_UNAVAILABLE` — брокер недоступен до отправки; `504 MANAGEMENT_OUTCOME_UNKNOWN` — операция могла выполниться, сначала проверьте список заданий/операций, не повторяйте её вслепую. Ошибки авторизации возвращают 401.

В этой версии новый HTTP transport покрывает JSON RPC. Потоковые загрузки/импорт RFF, RF UI и единое управление терминалом, файлами, пакетами и прокси — последующие этапы; старые SSH/SFTP-инструменты продолжают работать. Для обновления текущего RFS с изменением install manifest используйте штатное CLI self-update, а не двухфайловое обновление Software Manager.

## English

W4.12A adds a native backup JSON RPC route on the existing RFS HTTPS origin. Monitoring remains unprivileged, with its unchanged token. Management is disabled by default; enable explicitly via the RFS API menu or `rfs management enable` after enabling monitoring. The operation restarts only the monitor to grant access to the local group-restricted socket. `rfs management status`, `rfs management rotate`, and `rfs management disable` manage the separate credential and do not rotate the monitoring token.

Send `POST /api/v1/manage/backup` with `Authorization: Bearer <management-token>`, `Content-Type: application/json`, and the existing backup RPC JSON (e.g. `{"action":"capabilities"}`). The existing `{ "ok": true, "result": ... }` / `{ "ok": false, "error": "..." }` contract is retained. Profiles, tasks, start/run/cancel and the RFF catalogue use the existing engine and detached systemd workers. A local privileged socket-activated broker verifies the separate token hash and invokes only `backup.py rpc`; there is no arbitrary command execution. Treat the management token as an administrative secret. `503 MANAGEMENT_UNAVAILABLE` means the broker was unavailable before sending; `504 MANAGEMENT_OUTCOME_UNKNOWN` means inspect existing jobs before retrying. Authentication failures return 401.

Use a trusted HTTPS reverse proxy forwarding this path and Authorization to the existing `127.0.0.1:18765` gateway with a read timeout of at least 100 seconds. No external ports, firewall, or SSH settings are changed. Installation never enables management automatically. Native binary archive transfer, the RF GUI transport, terminal, files and other management domains are not implemented by this stage; existing SSH remains supported. Use the regular CLI self-update for this changed installation manifest.
