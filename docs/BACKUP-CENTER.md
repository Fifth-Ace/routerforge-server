# W4.9C — Backup Center integration

The existing `rfs backup rpc` remains a bounded JSON request/response over a trusted SSH session (no new HTTP service). The `capabilities` result includes `configuration: 1` for the extended management contract. W4.9B clients remain compatible.

New actions:
- `profile-add` with a `spec` containing `id`, `repository`, `mount` (null if unused), `backend`, `password`, `initialize` and `credentials` (null except for S3). Local/NAS directories must already exist; NAS must be mounted. SFTP requires an administrator-configured SSH alias, key and verified host key. Secrets are written only into the private RFS profile, never returned. Retain the Restic password independently of the server.
- `task-save` with the same `spec` accepted by the existing task-save CLI. The task is validated by the engine before storage. Scheduled execution is enabled separately.
- `scheduler-status` and `scheduler-set` with boolean `enabled`. A timer is activated only after an explicit request.
- `retention-preview` with `task`. Returns the output of the dry run and `applied: false`. Destructive retention is still CLI-only (`rfs backup retention ID --apply`); no automatic deletion.

Storage operations, job execution, snapshot checking and restoration use existing engine validation and locks. Isolated restoration does not overwrite the running system. A system backup remains a file-level copy, not a bootable or atomic disk image. Recovery of a fresh VPS is a separate milestone. This update changes runtime code; use the standard controlled bootstrap update on a DEV VPS. Stable and existing live services are not changed by publishing DEV.
