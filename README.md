<div align="center">

<a href="https://github.com/Fifth-Ace/routerforge"><img src="https://raw.githubusercontent.com/Fifth-Ace/routerforge/main/docs/assets/routerforge-banner.jpg" alt="RouterForge — фирменный баннер" width="100%"></a>

# RF Server / RouterForge Server

**Консольный менеджер Linux-серверов · мониторинг · TLS-диагностика · безопасность**

[🇷🇺 Русский](README.md) · [🇬🇧 English](README.en.md)

[![Stable](https://img.shields.io/badge/release-v1.1.0-38bdf8?style=flat-square)](https://github.com/Fifth-Ace/routerforge-server/releases/tag/v1.1.0)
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

## Установка стабильной версии 1.1.0

Проверьте исходник перед запуском с привилегиями root. Пример команды для ознакомления и установки:

```bash
curl -fsSLo /tmp/rfs-bootstrap.sh https://raw.githubusercontent.com/Fifth-Ace/routerforge-server/v1.1.0/bootstrap.sh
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

[Полный список изменений 1.1.0](docs/RELEASE_NOTES_1.1.0_RU.md) · [English release notes](docs/RELEASE_NOTES_1.1.0_EN.md)

## Backup Engine / W4.9A (DEV)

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
