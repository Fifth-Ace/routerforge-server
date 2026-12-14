# W4.9C — Backup Center integration

The existing `rfs backup rpc` remains a bounded JSON request/response over a trusted SSH session (no new HTTP service). The `capabilities` result includes `configuration: 1` for the extended management contract. W4.9B clients remain compatible.

New actions:
- `profile-add` with a `spec` containing `id`, `repository`, `mount` (null if unused), `backend`, `password`, `initialize` and `credentials` (null except for S3). Local/NAS directories must already exist; NAS must be mounted. SFTP requires an administrator-configured SSH alias, key and verified host key. Secrets are written only into the private RFS profile, never returned. Retain the Restic password independently of the server.
- `task-save` with the same `spec` accepted by the existing task-save CLI. The task is validated by the engine before storage. Scheduled execution is enabled separately.
- `scheduler-status` and `scheduler-set` with boolean `enabled`. A timer is activated only after an explicit request.
- `retention-preview` with `task`. Returns the output of the dry run and `applied: false`. Destructive retention is still CLI-only (`rfs backup retention ID --apply`); no automatic deletion.

Storage operations, job execution, snapshot checking and restoration use existing engine validation and locks. Isolated restoration does not overwrite the running system. A system backup remains a file-level copy, not a bootable or atomic disk image. Recovery of a fresh VPS is a separate milestone. This update changes runtime code; use the standard controlled bootstrap update on a DEV VPS. Stable and existing live services are not changed by publishing DEV.


## Portable Server RFF V2 / Переносимый серверный архив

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
