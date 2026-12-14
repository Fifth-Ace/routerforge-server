# Server Software Manager / W4.10 DEV

- `rfs backup-install` or menu **Backup Center → Install / check Restic**: explicit confirmation, APT refresh, Restic installation from configured package repositories; no dist-upgrade.
- `rfs apt-refresh` or menu **Refresh APT cache**: refresh indices only.
- Software Manager exposes a paginated dpkg catalog (40 entries per page) via the existing authenticated SSH RPC. Candidates are local APT cache observations; unknown or unavailable results are not marked current.
- Preview APT updates for installed packages. Actual single-package updates are supported for nginx, nginx-common, nginx-core, nginx-full, caddy, haproxy and restic only. Exact plan and confirmation, existing background worker, old/new authenticated archives and conffile backup, final version and applicable service verification. Dependency changes and removal are not supported; unavailable old archive causes a pre-install failure. Restic upgrades hold the backup engine lock and reject queued/running jobs.
- Arbitrary binaries, container image replacement, SSH, essential OS packages and multi-package transactions are not remotely upgraded by this changeset. Use the existing application inventory and the supported upstream update path. No auto-upgrade and no production deployment are performed.
- DEV integration and real disposable-server acceptance are required before promotion.
