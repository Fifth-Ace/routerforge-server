<div align="center">

<a href="https://github.com/Fifth-Ace/routerforge"><img src="https://raw.githubusercontent.com/Fifth-Ace/routerforge/main/docs/assets/routerforge-banner.jpg" alt="RouterForge — фирменный баннер" width="100%"></a>

# RF Server / RouterForge Server

**Консольный менеджер Linux-серверов · мониторинг · TLS-диагностика · безопасность**

[🇷🇺 Русский](README.md) · [🇬🇧 English](README.en.md)

[![Stable](https://img.shields.io/badge/release-v1.2.0-38bdf8?style=flat-square)](https://github.com/Fifth-Ace/routerforge-server/releases/tag/v1.2.0)
[![CI](https://img.shields.io/github/actions/workflow/status/Fifth-Ace/routerforge-server/verify.yml?branch=main&style=flat-square&label=Verify)](https://github.com/Fifth-Ace/routerforge-server/actions/workflows/verify.yml)

</div>

## Интерфейс

![RF Server — терминальное меню](docs/assets/rf-server-terminal.png)

**Русский — основной язык проекта.** [English documentation](README.en.md)

RouterForge Server — консольный менеджер Linux-серверов с цветным терминальным меню. Стабильные версии публикуются в `main`, разработка продолжается в `dev`. Проверено на Ubuntu 24.04 LTS (amd64); другие дистрибутивы пока не проверены, отдельные функции используют APT и UFW.

## Возможности

- Статус Ubuntu/VPS без изменений системы.
- Обновление Ubuntu по подтверждению.
- Подготовка собственного SSH-порта **без рестарта SSH** и без автоматического включения UFW.
- Статус UFW, разрешение SSH-портов, отдельное опасное действие ICMP DROP.
- RealiTLScanner: выбор IP из назначенных публичных IPv4, выбор длительности (по умолчанию 120 секунд), живой TLS-журнал и таймер.
- Компактный вывод до **30 последних TLS-подключений** (в узком терминале количество видимых строк ограничено высотой окна).
- GeoIP `Country.mmdb`: необязательная установка/обновление, при отсутствии показывается `N/A`. В новых CSV добавлен `GEO_CODE`. Исторические отчёты остаются нетронутыми.
- Отчёты: выбор по номеру, просмотр параметров и результатов.
- Меню установщиков: классический 3x-ui, LucX-UI, RKN Guard, MTProxyL. Внешние установщики запускаются только после подтверждения; перезапись существующего x-ui заблокирована.
- Самообновление и автоматическая проверка новых коммитов. **Автоматического обновления без разрешения нет.**

## Установка стабильной версии 1.2.0

Проверьте исходник перед запуском с привилегиями root. Пример команды для ознакомления и установки:

```bash
curl -fsSLo /tmp/rfs-bootstrap.sh https://raw.githubusercontent.com/Fifth-Ace/routerforge-server/v1.2.0/bootstrap.sh
sudo bash /tmp/rfs-bootstrap.sh --channel=main --install
rfs
```

На **первой интерактивной установке** предлагается язык `1 — Русский` (по умолчанию) / `2 — English`.

Принудительный выбор без запроса:

```bash
sudo bash /tmp/rfs-bootstrap.sh --channel=main --lang=en --install
```

## Выбор языка

`rfs` → пункт **17 «Язык / Language»**, либо команды `sudo rfs lang ru` и `sudo rfs lang en`.

Настройка сохраняется между обновлениями в `/opt/routerforge-server/language`. Формат CSV остаётся машиночитаемым с латинскими названиями колонок; итоговая таблица и пользовательские подписи локализуются. Технические сообщения внешних приложений не изменяются.

## Команды

```bash
rfs                    # Главное меню
rfs status             # Статус сервера
rfs scan               # TLS-сканирование
rfs reports            # Просмотр отчётов
rfs check-update       # Проверка обновлений
rfs self-update        # Обновление по подтверждению
rfs language           # Переключение языка
```

## Где лежат данные

- Программа: `/opt/routerforge-server/`.
- Логи и отчёты: `/var/lib/routerforge-server/reports/`.
- Каждый новый отчёт: `scope.txt`, `raw.csv`, `filtered.csv`, `summary.txt`, `scanner.log`.

## Безопасность

- SSH/ssh.socket не перезапускаются автоматически; подготовка порта не означает его активацию.
- UFW не включается автоматически. ICMP DROP может нарушить Path MTU Discovery.
- Сканирование адресов соседней `/24` допускается **только с разрешения владельца сети/провайдера**. Выбор VPS-IP задаёт целевую `/24`, не исходящий адрес TCP-соединений.
- GeoIP определяет предполагаемую страну адреса по локальной базе, но не гарантирует географическое положение сервера или принадлежность домена.
- GitHub HTTPS + выбранная ветка являются текущим источником доверия; SHA коммита не заменяет криптографическую подпись релиза.

## Версии и каналы

`dev` — разработка, `main` — стабильная линия. Отдельных feature-веток нет. Версию программы показывает `VERSION` в `manager.sh`, версию Ubuntu — только диагностика ОС.

[English README](README.en.md)

## Мониторинг и RouterForge

`rfs status --json` возвращает системные показатели; обычная команда `rfs status` сохраняется. Для подключения к Server Manager в RouterForge 1.1.0 Beta 1 можно отдельно включить API мониторинга:

- `rfs monitor status` — состояние службы без изменений.
- `sudo rfs monitor enable` — явная активация службы и её автозапуска, с выдачей токена при первом включении.
- `sudo rfs monitor disable` — остановка и отключение автозапуска.
- `sudo rfs monitor token rotate` — отзыв прежнего токена и выдача нового.

API по умолчанию выключен, слушает только `127.0.0.1:18765`, требует Python 3 и systemd. Для удалённого опроса нужен отдельно настроенный доверенный HTTPS reverse proxy. Запрос `/api/v1/health` возвращает минимальный статус; `/api/v1/capabilities` и `/api/v1/status` требуют Bearer-токен. Не передавайте токен в URL или журнал. Доступны CPU, load, RAM/Swap, дисковое пространство, сетевые счётчики и скорости, uptime и информация о системе. Неизвестные значения не подменяются нулями. Установка не активирует мониторинг и не открывает порты.

## Reverse Proxy и управление ПО

`rfs proxy --help` — справка; `rfs proxy inventory --json`, `rfs proxy managed list` — просмотр. Поддерживаются управляемые профили Nginx с предварительной проверкой, явным применением и восстановлением при ошибках. Используются выделенные локальные адреса и порты, локальные upstream, существующие сертификаты. Чужие конфигурации не импортируются и не перезаписываются автоматически. Перезагрузка Nginx касается всего процесса; проверяйте конфигурацию перед подтверждением. Caddy и HAProxy доступны для обнаружения и просмотра, автоматический выпуск сертификатов не поддерживается.

Через Server Manager доступны инвентарь ПО, состояние поддерживаемых служб, журналы, предварительные проверки пакетных операций и история совместимых обновлений RFS. Установка системных пакетов через новый интерфейс выключена; сторонние приложения и Docker доступны только для наблюдения. Данные о пакетах берутся из локального APT-кэша.

## Обновление

Для обычной установки Stable используйте `main`; `dev` остаётся каналом разработки. `sudo rfs self-update` обновляет установленный канал после подтверждения. Установщик получает исходники по точному SHA, разрешённому из выбранной ветки; загрузка самого bootstrap из тега не закрепляет будущую версию ветки. Для перехода с Dev на Stable явно загрузите проверенный bootstrap и запустите `sudo bash /tmp/rfs-bootstrap.sh --channel=main --update` после резервного копирования и проверки отсутствия незавершённых операций.

Удалённое обновление через Server Manager поддерживает совместимые изменения исходников в текущем канале (`main` или `dev`), проверяет успешный CI для точной ревизии и этого канала, сохраняет резервные копии и результаты. Изменения установщика, состава поставки, CLI или работающих служб требуют обычного контролируемого обновления через терминал. Переключение канала удалённым обновлением запрещено. Установка и обновление не перезапускают SSH, UFW или мониторинг автоматически. Если в журнале есть незавершённая операция, сначала завершите восстановление; не запускайте повторное обновление вслепую.

[Полный список изменений 1.2.0](docs/RELEASE_NOTES_1.2.0_RU.md) · [English release notes](docs/RELEASE_NOTES_1.2.0_EN.md)

## Backup Engine / W4.9A (historical baseline)

Русский / English: first backup engine slice; CLI only. Install Restic explicitly (`sudo apt install restic`). RFS installation does not install dependencies, create repositories, mount storage, activate timers or restart services.

```bash
sudo rfs backup --help
sudo rfs backup status
# Use a dedicated, existing, empty directory. Password is entered twice on TTY.
sudo rfs backup init local /srv/rfs-repository
# For an already mounted NAS, require its mountpoint at every operation:
# sudo rfs backup init nas /mnt/nas/rfs-repository --mount /mnt/nas
sudo rfs backup plan local files /etc /opt
sudo rfs backup create local files /etc /opt
sudo rfs backup snapshots local
sudo rfs backup check local
# Supply the full 64-character snapshot ID returned by snapshots:
sudo rfs backup restore local SNAPSHOT_ID
sudo rfs backup history
```

`attach` connects an existing repository, including from another host. `--password-file` accepts an existing root-owned private file instead of the interactive prompt. Save the repository password independently of the server; it is required to recover after server loss. Local profiles and passwords are root-only under `/var/lib/routerforge-server/backup-engine`, excluded from backups. The repository must be dedicated to backups. Use a separate device or mounted NAS for disaster recovery.

`config` copies `/etc`; `system` copies the live root filesystem with `--one-file-system`, excluding pseudo-filesystems, temporary files, external mounts, backup engine state and configured repositories. Separate filesystems such as `/home` or `/var/lib` require explicit separate `files` backups. This is **not** an atomic disk snapshot, application-consistent database dump or bootable image. Live databases may need application-specific consistency hooks. `restore` extracts and verifies data in a newly created private directory, never into `/`; failed extraction is retained for diagnosis. No automatic pruning, live service replacement, schedule, S3/SFTP backend or remote API in this stage. CLI operations are serialized; a partial Restic backup is marked failed even if Restic has created a partial snapshot.

## Backup Engine / W4.9B (DEV)

W4.9B extends the same Restic repositories and root-only profiles from W4.9A. Installation still does not install Restic, initialize repositories, enable timers, open ports, or restart services. Install dependencies explicitly. `rfs backup --help` lists the commands.

### Repositories

Existing local/mounted NAS profiles continue to work. SFTP uses an administrator-configured SSH host alias in root's SSH configuration, key authentication, an already trusted host key, BatchMode and strict host-key checking. For example, `sudo rfs backup attach nas sftp:backup-host:/srv/restic/server --backend sftp`. S3 requires HTTPS and a private root-owned JSON credentials file (0600) with `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, and optionally `AWS_SESSION_TOKEN`, `AWS_REGION` or `AWS_DEFAULT_REGION`. Example: `sudo rfs backup attach objects s3:https://s3.example.org/bucket/server --backend s3 --credentials-file /root/rfs-s3.json`. `init` creates a new repository instead of attaching. Remote profiles require explicit initialization or attachment; nothing is provisioned automatically. Secrets are not included in profile listings, RPC or job descriptors. Preserve repository password and remote access credentials independently for disaster recovery.

### Tasks, progress and scheduling

Create a task definition (replace example paths with actual canonical existing paths):

```json
{
  "id": "hermes",
  "profile": "nas",
  "mode": "applications",
  "paths": ["/home/hermes/.hermes"],
  "sqlite": ["/home/hermes/.hermes/kanban.db"],
  "postgresql": [],
  "mysql": [],
  "schedule": "hourly",
  "retention": {"last": 3, "hourly": 24, "daily": 7, "weekly": 4, "monthly": 3}
}
```

```bash
sudo rfs backup inventory
sudo rfs backup task-save /root/hermes-backup.json
sudo rfs backup tasks
sudo rfs backup task-run hermes --watch
sudo rfs backup runs
# Use an exact run ID printed above:
sudo rfs backup run RUN_ID
sudo rfs backup watch RUN_ID
sudo rfs backup cancel RUN_ID
sudo rfs backup scheduler enable
# Disable future scheduled launches without stopping an active job:
sudo rfs backup scheduler disable
# Preview before explicitly applying snapshot retention:
sudo rfs backup retention hermes
sudo rfs backup retention hermes --apply
sudo rfs backup start-check nas --watch
# Exact 64-character snapshot ID only:
sudo rfs backup start-restore nas SNAPSHOT_ID --watch
```

Modes: `files`, `config`, `system`, `applications`. `schedule` is `manual`, `hourly`, `daily`, or `weekly` (interval since last scheduled launch, no fixed wall-clock time in this version). Scheduler activation is explicit; a persistent systemd timer checks due tasks each minute. Missed intervals coalesce into one launch. Jobs run as transient root systemd services independently of SSH. `--watch` follows the exact job; Ctrl+C stops watching, not the job. Cancellation is explicit. Logs and job metadata are private. After power loss or a killed worker, an interrupted job is not considered successful; a leftover private capture is replaced on the next run of the same task. Retention uses only successful task-tagged snapshots for this host and source-selection namespace. `--apply` removes snapshot references; no automatic deletion or prune/repack. A failed/partial snapshot receives no retention tag. Changing sources or destination creates a new retention namespace. Snapshot IDs may change during successful tagging: use `result_snapshot` or the final `SNAPSHOT:` line, not an earlier Restic progress summary.

### Application consistency and recovery

SQLite uses the SQLite backup API, checks the staged copy and excludes the explicitly selected live database and its WAL/SHM/journal from file copies. PostgreSQL uses local `postgres` peer authentication with `pg_dump`; MySQL/MariaDB uses the local root client configuration and a single-transaction logical dump. Install the relevant client and configure local noninteractive access explicitly. MySQL consistency requires transactional tables and no concurrent DDL. Each database is captured independently; these are not coordinated cross-database transactions. Dumps and an explanatory manifest are captured in a private staging directory and included in the Restic snapshot. Docker discovery reports local containers, Compose labels and volume mountpoints. Select actual paths explicitly; running containers and arbitrary application files remain live copies, not application-consistent snapshots. Restore logical dumps rather than raw live database storage. No automatic application restart, import or overwrite is performed.

A `system` task includes the live root filesystem, OS/package/service/disk/mount inventory, Docker inventory, and nonsecret backup configuration metadata. Optional `paths` must be existing mountpoints not excluded by the backup plan (for example separate `/home` or `/var/lib`). `/mnt` and `/media` remain excluded; NAS is a destination, not a system source. It is not a bootable disk image or an atomic snapshot. Restore always extracts to a new private directory. Offline OS/disk recovery is W4.9D, not this implementation.

### SSH RPC for Server Manager

`rfs backup rpc` reads one bounded JSON request from stdin and returns JSON. It uses the existing authenticated administrative SSH transport, with no listener or new token. Actions: `capabilities`, `profiles`, `tasks`, `inventory`, `history`, `snapshots` (profile), `runs`, `run` (id), `start` (task), `check` (profile), `restore` (profile, snapshot), `cancel` (id). Profiles/tasks are provisioned via CLI in this stage. No arbitrary shell command or direct file restore into a live system. The router UI integration follows in W4.9C.
