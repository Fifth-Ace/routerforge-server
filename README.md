<div align="center">

<a href="https://github.com/Fifth-Ace/routerforge"><img src="https://raw.githubusercontent.com/Fifth-Ace/routerforge/main/docs/assets/routerforge-banner.jpg" alt="RouterForge — фирменный баннер" width="100%"></a>

# RF Server / RouterForge Server

**Консольный менеджер Linux-серверов · мониторинг · TLS-диагностика · безопасность**

[🇷🇺 Русский](README.md) · [🇬🇧 English](README.en.md)

[![Stable](https://img.shields.io/badge/release-v1.0.0-38bdf8?style=flat-square)](https://github.com/Fifth-Ace/routerforge-server/releases/tag/v1.0.0)
[![CI](https://img.shields.io/github/actions/workflow/status/Fifth-Ace/routerforge-server/verify.yml?branch=dev&style=flat-square&label=Verify)](https://github.com/Fifth-Ace/routerforge-server/actions/workflows/verify.yml)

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

## Установка стабильной версии 1.0.0

Проверьте исходник перед запуском с привилегиями root. Пример команды для ознакомления и установки:

```bash
curl -fsSLo /tmp/rfs-bootstrap.sh https://raw.githubusercontent.com/Fifth-Ace/routerforge-server/v1.0.0/bootstrap.sh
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

## API мониторинга (dev)

`rfs status --json` — локальный снимок числовых метрик RouterForge v1. Обычный `rfs status` остаётся прежним.

- `rfs monitor status` — состояние службы без изменений.
- `sudo rfs monitor enable` — явное включение службы и её автозапуска; при первом включении выводится случайный токен (один раз).
- `sudo rfs monitor disable` — остановка и отключение автозапуска.
- `sudo rfs monitor token rotate` — отзыв прежнего токена и выдача нового; остановленная служба не запускается.

Установка и самообновление не включают/перезапускают API. Python 3 (стандартная библиотека) и systemd; отдельная служба с DynamicUser. Только `127.0.0.1:18765`; наружу доступ не открывается, UFW/SSH/чужие сервисы не меняются. Для удалённого доступа требуется отдельно настроенный доверенный HTTPS reverse proxy. Не передавайте токен в URL, чаты или логи. Хранится только SHA256 случайного токена, файл root:0600, доступ службы через systemd LoadCredential. Если активация/ротация завершилась ошибкой после записи хеша, проверьте состояние и явно повторите ротацию после устранения причины.

`GET /api/v1/health` — минимальный ответ без авторизации; `GET /api/v1/capabilities` и `GET /api/v1/status` требуют `Authorization: Bearer <token>`. Снимок: CPU, load, RAM/swap, корневая файловая система, сетевые счётчики и скорости в байтах/с, uptime, OS/kernel/arch/hostname. Неизвестные значения — null, SSH/UFW и конфиги не раскрываются. Источник метрик: собственный хост, без внешнего опроса. Привязку deviceId/connectionId/observerId выполняет потребитель. Контракт metrics v1: RouterForge `a40f15c83068def49a715a42d7b4be06366d7d9b`, `internal/platform/contract/schema.json` (blob `0386920b92f64803f708007d2053444fd1000f9f`).

## Reverse Proxy Manager (dev, W4.6A)

Меню 19: инвентаризация Nginx, TCP-портов и сертификатов, мастер предпросмотра. `rfs proxy inventory --json`, `rfs proxy wizard`, `rfs proxy preview --help`, `rfs proxy validate-preview --help`. Применение, reload и выпуск сертификатов отсутствуют в этой поставке. Caddy/HAProxy — только обнаружение. [Контракт и ограничения](docs/W46A-reverse-proxy.md).

### W4.6B — Управляемые профили Nginx (dev)

`rfs proxy managed --help`, `rfs proxy managed list`: собственные профили, план и diff, явный apply, полная проверка Nginx, проверка HTTP и rollback. Начальный контур — выделенный loopback-порт, локальный upstream; действующие виртуальные хосты не импортируются. Reload использует всю текущую конфигурацию на диске. [Контракт, примеры и ограничения](docs/W46B-managed-proxy.md).

W4.6C+D — HTTPS, SNI, маршруты и управление через доверенный SSH: [контракт и ограничения](docs/W46CD-public-proxy.md).
