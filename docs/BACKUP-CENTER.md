# W4.9C — Backup Center integration

The existing `rfs backup rpc` remains a bounded JSON request/response over a trusted SSH session (no new HTTP service). The `capabilities` result includes `configuration: 1` for the extended management contract. W4.9B clients remain compatible.

New actions:
- `profile-add` with a `spec` containing `id`, `repository`, `mount` (null if unused), `backend`, `password`, `initialize` and `credentials` (null except for S3). Local/NAS directories must already exist; NAS must be mounted. SFTP can use a managed connection (server, port, user, password or an unencrypted private key, verified host fingerprint) or an existing administrator-configured SSH alias. Secrets are written only into the private RFS profile, never returned. Retain the Restic password independently of the server.
- `task-save` with the same `spec` accepted by the existing task-save CLI. The task is validated by the engine before storage. Scheduled execution is enabled separately.
- `scheduler-status` and `scheduler-set` with boolean `enabled`. A timer is activated only after an explicit request.
- `retention-preview` with `task`. Returns the output of the dry run and `applied: false`. Destructive retention is still CLI-only (`rfs backup retention ID --apply`); no automatic deletion.

Storage operations, job execution, snapshot checking and restoration use existing engine validation and locks. Isolated restoration does not overwrite the running system. A system backup remains a file-level copy, not a bootable or atomic disk image. Recovery of a fresh VPS is a separate milestone. This update changes runtime code; use the standard controlled bootstrap update on a DEV VPS. Stable and existing live services are not changed by publishing DEV.

## Shared recovery checks / Общие проверки восстановления

Backup Center validates SQLite snapshots with the same integrity check as Live
Migrator. A full backup snapshots open SQLite databases through SQLite's backup
API. Live Migrator checks the cold rsync copy and replays WAL or rollback journals
in private scratch space for validation. A missing or damaged database seen open
before cutover blocks application activation. Damaged inactive copies are retained
and reported as warnings. Resuming a deferred full migration after an active
database error refreshes the existing staging tree from the source.

Swap is target-owned. Backup Center excludes conventional, configured and active
swap files. Full Live Migrator skips source swap files and preserves the target's
swap files, partitions and `fstab`. It checks that target swap active before
publication is still active afterwards. Configure swap on the target according to
its storage and memory requirements. The RFF V2 archive format is unchanged.
Recovery accepts an inactive systemd oneshot after systemd records a successful
execution. APT recovery accepts additional runtime libraries selected by the
resolver and retains its guards for existing packages and system services.

Backup Center и Live Migrator используют общую проверку целостности SQLite.
Полная копия снимает открытые базы через SQLite Backup API. Migrator проверяет
холодную копию rsync и воспроизводит WAL или rollback-журнал только во временной
закрытой папке. Отсутствие или повреждение базы, открытой перед переключением,
блокирует запуск. Неактивные повреждённые копии сохраняются с предупреждением.
Продолжение отложенной полной миграции после ошибки активной базы обновляет
существующую копию с источника.

Swap принадлежит назначению. Backup Center исключает стандартные, настроенные
и активные swap-файлы. Полная миграция пропускает swap источника, сохраняет
swap-файлы, разделы и `fstab` назначения и проверяет, что ранее активный swap
остался активным. Размер и размещение swap определяет конфигурация назначения.
Формат архивов RFF V2 сохранён.
Успешно выполнившаяся задача systemd `oneshot` может числиться неактивной.
APT разрешает установку дополнительных библиотек, выбранных решателем, и
сохраняет ограничения на изменение установленных пакетов и системных служб.

Applying a prepared RFF and changing the same destination through Live Migrator
are mutually exclusive. A queued operation retains that exclusivity through the
worker handoff. Applying an RFF reports busy while an unfinished migration
still has source workloads fenced. After an interrupted worker, prepare a fresh
plan from the same stage. Persisted successful items are reused. Started services,
containers and enabled timers still require their recorded health checks.

Применение подготовленного RFF и изменение той же цели через Live Migrator
взаимоисключающие операции. Блокировка учитывает задание в очереди до запуска
worker. Применение RFF возвращает статус занятости, пока незавершённая миграция
держит службы источника остановленными. После прерывания worker обновите план для того же staging.
Сохранённые успешные шаги переиспользуются. Для запущенных служб и контейнеров,
а также включённых таймеров учитывается подтверждённая проверка состояния.


## Portable Server RFF V2 / Переносимый серверный архив

### Destination SWAP policy

Use **SWAP Manager** from the main menu or `rfs swap status`.
`rfs swap enable --size 4G` creates or resizes the managed swapfile, activates
it and persists it in fstab. Use `rfs swap disable` to deactivate the managed
file and remove its boot entry. User swap devices are kept.
`rfs swap size auto` chooses a recommended size from RAM. An integer sets the
size in GiB. `enable`, `disable`, and `remove` apply to the dedicated managed
file. The status includes foreign devices and persistent entries. `rfs swap
swappiness 60` saves the kernel setting in the RouterForge sysctl file.

`rfs swap policy preserve` uses the destination configuration by default.
`rfs swap policy auto` or `rfs swap policy manual 4` provisions swap when none
is active. Both RFF application and Live Migrator check the destination swap.
Preparation excludes source SWAP and its managed configuration. Application
also excludes SWAP paths listed in older staged archives.

The existing full-access backup RPC supports `swap-status`, `swap-size`,
`swap-enable`, `swap-disable`, `swap-remove`, `swap-swappiness`, and
`swap-policy`. Read `swap-size` progress with the existing `run` action.

### SWAP назначения

Пункт «Управление SWAP» доступен в главном меню.
`rfs swap enable --size 4G` создаёт или меняет размер управляемого swapfile,
активирует его и сохраняет запись в fstab. `rfs swap disable` отключает
файл и убирает его запись из автозагрузки. Пользовательский SWAP сохраняется.
Размер можно выбрать автоматически или задать в ГиБ. Включение, отключение
и удаление действуют на файл RouterForge. Состояние показывает и сторонние
разделы. По умолчанию восстановление сохраняет SWAP назначения. Политики
`auto` и `manual` создают подкачку, если на назначении она не активна.
Ошибка нехватки памяти при отключении сохраняет работающий SWAP.

A portable archive is a verified Restic snapshot in a server-specific RFF V2
container, not an Entware backup or a bootable disk image. The original Restic
repository is not required for importing it. Export stages the restored
snapshot in the private RFS catalog; allow space for the restored data and
the final archive. Install the dependencies with the existing Restic menu.

Переносимый архив — проверенный снимок Restic в серверном RFF V2, а не
загрузочный образ и не архив Entware. Для импорта исходный репозиторий не нужен.
Экспорт использует временное восстановление в закрытый каталог RFS: требуется
место для восстановленных данных и архива. Зависимости устанавливаются через
существующий пункт Restic.

```sh
rfs backup portable-export PROFILE FULL_SNAPSHOT_ID --compression balanced
rfs backup portable-export PROFILE FULL_SNAPSHOT_ID --compression maximum --unencrypted
rfs backup portable-list
rfs backup portable-download ARCHIVE_ID > server.rff
rfs backup portable-import server.rff --key-file /root/rff-key
```

Encryption is on by default for export; the key is 64 hexadecimal characters,
kept separately. For unencrypted imports omit `--key-file`. The key file must
be private and owned by root. The CLI writes raw archive bytes on download.
In RouterForge, open a snapshot, select Create RFF and choose server or a
registered NAS profile. Exports use the existing background worker. The RFF
catalog is stored beside the selected NAS Restic repository, not inside it.
Import streams a local file; standard HTTPS attachment downloads work without
File System Access API. Archive transfers have no fixed interactive SSH
session lifetime, retaining existing SSH trust and inactivity handling.
Import verifies and registers the archive; it does not overwrite the system.
Clean-VPS application recovery is a separate acceptance scenario.

В RouterForge: Снимки → Создать RFF → выбрать сервер или подключённый NAS.
Экспорт выполняется существующим фоновым заданием. Каталог RFF находится
рядом с репозиторием Restic на NAS. Загрузка потоковая, скачивание через
штатный HTTPS attachment без File System Access API и фиксированного
30-минутного лимита интерактивной SSH-сессии. Импорт проверяет и регистрирует
архив, не перезаписывает ОС. Восстановление чистого VPS — отдельный этап.

## Managed SFTP / Подключение SFTP из интерфейса

Choose SFTP, enter the host and TCP port, username and authentication. Get
the host fingerprint and compare it with the NAS before selecting it. Test
the connection and browse the existing directory; for initialization all missing directories in the final path may be created. Existing
nonempty directories cannot be initialized. The Restic password is separate.
Managed SSH credentials and the pinned host key are stored in the private
root-owned profile on the VPS (not in global SSH config); password mode uses
OpenSSH askpass and does not send the password in arguments or API results.
Use a dedicated NAS user and HTTPS or a trusted LAN for the management UI.
Existing aliases continue to work. SFTP is a Restic backend, not a mounted
NAS target for portable RFF archives.

В интерфейсе указываются сервер, порт, пользователь, пароль либо приватный
ключ, подтверждается отпечаток NAS и выбирается каталог. Подготовка SSH
alias не требуется. Пароль Restic отдельный. Для нового репозитория
выбирайте пустой каталог или укажите новый вложенный путь. Секреты сохраняются только
в закрытом профиле root на VPS, не в глобальной конфигурации SSH.

## Direct RFF V2 tasks (W4.11)

The Backup Center defaults new supported storage profiles and new tasks to RFF V2.
A new RFF profile is a normal archive directory, not a Restic repository: no
Restic password, initialization or binary is required. Existing Restic profiles
and tasks keep their original semantics. Local directories, mounted SMB/NFS,
and managed SFTP are supported for direct RFF. Existing local and managed SFTP
Restic profiles can also store RFF archives in a sibling catalogue. S3 and old
SSH aliases remain Restic-only; a new RFF-only profile does not initialize a
Restic repository. A new managed SFTP profile needs host, port, account,
password or already-authorized unencrypted private key, and a user-confirmed
host fingerprint. No global SSH config is changed.

Tasks select file/config/system/application scope, consistent SQLite and logical
SQL database capture, Zstd Fast/Balanced/Maximum, optional AES-256-GCM (default
off, existing 64-hex-character RFF key), and the existing manual/hourly/daily/
weekly scheduler. The archive key stays in a private server-side task file and
is never returned by RPC. Save the key outside the server if encryption is on.
Direct capture uses the same server RFF V2 envelope with a distinct
`server-direct-backup-v1` payload marker and GNU tar PAX metadata. System capture
is a live file-level copy, not a disk image or atomic OS snapshot.

Retention defaults to seven **unpinned** copies per task identity. Zero means
unlimited count; optional age in days is independent. A new archive is fully
encoded, decoded and validated before publication. For SFTP, RFS stages one
compressed archive locally, uploads to a unique temporary directory, reads back
the stored archive and metadata, verifies the digest, and renames the completed
entry. This needs local free disk space for the compressed archive; it is not a
zero-spool network stream. Rotation only starts after publication. A failed
capture, write or verification never removes an earlier archive. Pinned
archives are exempt; explicit unpin/delete uses the existing confirmation UI.
Ownership is tracked per task identity in the local RFS engine; archives from
other VPSs, other tasks, manual imports and a reattached old catalogue are not
automatically rotated. Interrupted cleanup can leave a hidden retired directory;
rotation errors are logged without invalidating the newly verified archive.

Archives can be listed, downloaded and imported using the existing RFF archive
panel, including managed SFTP. Selective extraction/application and clean-VPS
recovery are separate W4.9D work; this change does not claim bare-metal restore.

## Whole server RFF capture / Весь сервер

New RFF tasks can use `mode: full` (capability `full_server_capture: 1`).
The root filesystem and distinct mounted local block-backed filesystems (and
ZFS) are selected at run time, without a manually entered list of paths.
Network, pseudo and duplicate mounts, mounted images, temporary trees, and
registered backup destinations are excluded. The archive carries the selected
sources, excluded mounts, package/service inventory and backup task/profile
metadata. Existing `system` tasks retain their manual mount selection.
This remains a live file-level copy. Use the existing explicit database
capture settings for consistent SQLite/SQL dumps; automatic discovery and
coordinated recovery of all databases, boot configuration, network identity
and backup-engine secrets are not implemented. Clean VPS deployment remains
W4.9D, and `bare_metal_restore` remains false.

При подключении управляемого SFTP-хранилища безопасные повторные и конечные
слеши нормализуются. Если включено создание каталога, создаётся вся цепочка
недостающих папок; просмотр каталогов остаётся операцией только чтения.
Существующие файлы не изменяются. Для Restic новый репозиторий по-прежнему
должен быть пустым, для RFF разрешено подключение существующего каталога.

## Live progress / W4.13 RFF

New Direct RFF worker runs emit structured `rff_progress` events to the existing
per-run log. `run` returns the latest event with the current phase, phase list,
phase and total elapsed time, and measured counters where available. This also
works after reconnecting to the UI; no change to the archive format or worker
lifecycle is required. The old Restic `status`/`summary` progress is unchanged.

Local or mounted storage: preparation, file enumeration, RFF capture, archive
verification, publication, rotation. Managed SFTP additionally reports upload,
readback and SHA-256 comparison before publication. During file enumeration and
compression the true final size/time is unknown, so display entries found and
actual compressed bytes rather than a synthetic percentage. During verification
show consumed archive bytes; SFTP upload samples the visible size of the unique
remote staging archive with an optional read-only `ls -ln` every five seconds.
If the NAS does not return a usable size, show the phase and elapsed time without
inventing a percentage. The size is not a durability guarantee; the existing
complete readback and SHA-256 comparison still determine success. Readback samples
the actual local file size, and the final hash stage reports bytes hashed. Transfer
and verification semantics, task scheduling and rotation policy are unchanged.
A rotation cleanup failure is a warning, not a failure of the newly verified copy.
Do not restart an active backup just to update the progress display; older workers
continue to emit their original phase log messages without the new counters.


### Storage and task lifecycle (DEV)

- A managed direct-RFF SFTP profile can be edited in place using `profile-update`; the internal ID and linked tasks are retained. The display label is independent of the ID. An empty replacement password/key retains the existing credential only if the endpoint, account, authentication method and host key are unchanged. Existing secrets are never returned by RPC. The replacement is tested for directory access and write permission before an atomic directory exchange.
- A changed destination has a separate rotation scope. Historical rotation records remain bound to the old destination, including its SFTP host fingerprint; old archives are not moved or deleted. Reattach the old destination to browse its archives.
- `profile-check` tests RFF storage access and the ability to create and remove a private probe directory. `profile-enable` pauses/resumes backup tasks linked to a profile without removing the stored credentials or archives. `profile-label` changes the display name for any profile. `profile-remove` disconnects managed RFF SFTP profiles only when no task references remain; it removes local connection metadata, not files on the NAS. Other backend-specific endpoint/credential edits and detach are not yet implemented.
- `task-enable` controls both scheduled and manual starts. `task-delete` removes the task definition only, retaining historical runs, archive ownership/rotation metadata and existing copies. The scheduler skips paused tasks and paused storage. Lifecycle mutations use the existing engine lock and reject queued/running work.
- RouterForge uses one server navigation strip; the selected server, section, backup sub-section and archive storage are represented in the URL. No credentials or shell contents are stored in navigation state. Browser reload can reopen the selected tool; a live terminal/file session itself is not resumed across reload.

## W4.9D — verified recovery preparation (DEV CLI)

From the fresh target VPS, install the current RFS DEV version, install `zstd`
(and `python3-cryptography` for encrypted archives), and attach the existing NAS
catalogue as a direct RFF profile without initialization. Select the exact
archive ID from `rfs backup portable-list --storage nas:DSNAS`.

```sh
rfs backup recovery-inspect ARCHIVE_ID --storage nas:DSNAS
rfs backup recovery-stage ARCHIVE_ID --storage nas:DSNAS
```

Use `--storage server` for a registered local archive or a different registered
NAS profile as appropriate. For encrypted archives use `--key-file` with a
root-owned private 64-hex-character key file. No key is required for unencrypted
archives. `recovery-inspect` only reports the authenticated archive metadata,
full-capture inventory, data size and target OS compatibility. `recovery-stage`
performs the same inspection then extracts to a newly created private recovery
folder inside the backup engine's `restores` directory. The report
`recovery.json` is written beside the staged `root` only after extraction succeeds.
The commands use the existing RFF record validation and the catalogue SHA-256;
for managed SFTP the archive is downloaded into private local temporary storage.
Existing source archives are not changed. The operation reads the RFF twice
(inspect then extract), with no full uncompressed tar spool. It uses GNU tar
with numeric ownership, permissions, ACLs, xattrs and sparse-file support.
The top-level payload directory's own metadata is not applied to the live root.
The source full-capture manifest and OS inventory are required; non-full archives,
unsafe member paths, hardlinks outside earlier regular entries, member paths
under symlinks, and unsupported special files are rejected. The stage must not
be used as a running chroot until reviewed. A failed operation does not publish a
successful stage report. A hard interruption may require later removal of its
private temporary directory. CLI progress uses measured archive-byte counts;
NAS credentials and archive keys are not emitted.

This is **preparation, not OS deployment**. It does not modify the live root,
network, accounts, bootloader, services, package database, or RFS management
configuration. The report explicitly records OS compatibility; staging is
permitted even on a different Ubuntu version. Applying a staged tree, mapping
partitions, adapting the target's network and boot configuration, resolving
runtime databases and services, and reboot acceptance remain subsequent work.
The `recovery_stage: 1` capability advertises this CLI preparation feature only;
`bare_metal_restore` remains false. No UI recovery action is introduced yet.


## W4.9D — Web recovery preparation

`recovery_jobs: 1` advertises the background recovery API (distinct from the
previous CLI-only `recovery_stage: 1`). `recovery-stage-start` accepts exactly
`action`, `storage`, `id` (32-hex archive ID), and `key` (null or a 64-hex RFF
key). The existing run engine starts an isolated worker, returns a run ID,
and exposes measured download/hash/inspect/extract progress via `run`. `runs`,
`run`, and `cancel` retain their existing contract; the key is kept only in the
private worker key file and is removed when consumed, on cancellation or
failure. The engine holds its existing lock through preparation. It never
runs backup retention or writes to the NAS archive during recovery.

RouterForge: select the **destination** VPS in Server Manager, connect the
existing archive storage in Storage, then open Recovery, select a full RFF
and Start preparation. The job continues when the tab/browser is closed;
refresh/reconnect retrieves the same operation. The result reports source and
target OS versions, archive identity, file count, logical data size, database
dump count and the private staging path. Encrypted archives request a key;
older servers show disabled preparation controls and an update instruction.
The ordinary archive browser also exposes a preparation action for full RFFs.

This is verified isolated extraction, **not deployment**. The UI explicitly
keeps Restore server disabled; `bare_metal_restore` remains false. No live
root, network, bootloader, SSH, services or package database are overwritten.
An OS-version match does not prove a bootable or application-consistent
recovery. Applying system files, offline deployment, logical database recovery,
reboot and service acceptance remain W4.9D work. Staged data is retained for
that work; repeated successful staging consumes additional target space.
