<div align="center">

<a href="https://github.com/Fifth-Ace/routerforge"><img src="https://raw.githubusercontent.com/Fifth-Ace/routerforge/main/docs/assets/routerforge-banner.jpg" alt="RouterForge banner" width="100%"></a>

# RF Server / RouterForge Server

**Linux server CLI manager · monitoring · TLS diagnostics · security**

[🇷🇺 Русский](README.md) · [🇬🇧 English](README.en.md)

[![Stable](https://img.shields.io/badge/release-v1.1.0-38bdf8?style=flat-square)](https://github.com/Fifth-Ace/routerforge-server/releases/tag/v1.1.0)
[![CI](https://img.shields.io/github/actions/workflow/status/Fifth-Ace/routerforge-server/verify.yml?branch=main&style=flat-square&label=Verify)](https://github.com/Fifth-Ace/routerforge-server/actions/workflows/verify.yml)

</div>

## Terminal interface

![RF Server terminal menu](docs/assets/rf-server-terminal.png)

**English documentation.** [Основная документация на русском](README.md)

RouterForge Server is a terminal-based Linux server management tool. Stable releases are published from `main`; development continues in `dev`. Tested on Ubuntu 24.04 LTS (amd64); other distributions have not yet been verified, and some features depend on APT and UFW.

## Features

- Read-only VPS status and opt-in Ubuntu package updates.
- Custom SSH port preparation **without restarting SSH or ssh.socket**; UFW is never automatically enabled.
- RealiTLScanner: select a directly assigned public IPv4, choose scan time (120 seconds by default), see a countdown and a compact TLS log with up to 30 recent successful connections (limited by terminal height).
- Scanner output includes IP, TLS certificate domain and issuer, and optional GeoIP country from `Country.mmdb`. New reports have `GEO_CODE`; old reports are not modified.
- View previous reports through the menu (scope, filtered output, completion messages).
- Optional third-party installers: classic 3x-ui, LucX-UI, RKN Guard, and MTProxyL. Existing x-ui installations are protected against automatic replacement.
- Update checks and user-confirmed self-updates. No unattended update installation.

## Install stable version 1.1.0

Download and inspect the bootstrap before running it as root:

```bash
curl -fsSLo /tmp/rfs-bootstrap.sh https://raw.githubusercontent.com/Fifth-Ace/routerforge-server/v1.1.0/bootstrap.sh
sudo bash /tmp/rfs-bootstrap.sh --channel=main --install
rfs
```

On first interactive installation choose `1 — Russian (default)` or `2 — English`. For non-interactive installs, use `--lang=ru` or `--lang=en`.

## Language

Menu option **17 — Language**, or `sudo rfs lang ru` / `sudo rfs lang en`. The setting is stored in `/opt/routerforge-server/language` and survives self-updates. RU is the default; EN is secondary. Scanner raw logs and CSV column identifiers stay in their original machine-readable format.

## Commands

```bash
rfs                 # Menu
rfs status          # VPS status
rfs scan            # TLS scan
rfs reports         # Scan reports
rfs check-update    # Check RFS updates
rfs self-update     # Update with confirmation
rfs language        # Language selector
```

## Data and security

Reports are under `/var/lib/routerforge-server/reports/`; program files are under `/opt/routerforge-server/`.

Network scanning requires explicit authorization from the network owner/provider. Choosing an IPv4 determines the neighboring `/24` scope but does **not** bind the outgoing TCP source IP. `Country.mmdb` is optional and country attribution is approximate. The scanner works without it.

SSH and UFW are never changed automatically by an RFS update. ICMP DROP rules can harm path MTU discovery. Upstream external installers can modify services and firewall rules and require explicit confirmation.

GitHub HTTPS and the selected branch are currently the update trust root; a commit SHA is not an independent digital signature.

## Monitoring and RouterForge

`rfs status --json` returns machine-readable system metrics; the existing human-readable `rfs status` is unchanged. For Server Manager in RouterForge 1.1.0 Beta 1, the monitoring API may be enabled explicitly:

- `rfs monitor status` — read-only service status.
- `sudo rfs monitor enable` — explicitly start and enable the service; show a token on first activation.
- `sudo rfs monitor disable` — stop and disable the service.
- `sudo rfs monitor token rotate` — revoke the previous token and issue a new one.

The API is disabled by default, listens only on `127.0.0.1:18765`, and requires Python 3 and systemd. Remote polling requires a separately configured trusted HTTPS reverse proxy. `/api/v1/health` returns minimal status; `/api/v1/capabilities` and `/api/v1/status` require Bearer authentication. Never expose the token in URLs or logs. Metrics include CPU, load, RAM/swap, disk space, network counters and rates, uptime and system information. Unknown values are not fabricated as zero. Installation does not activate monitoring or open ports.

## Reverse Proxy and software management

`rfs proxy --help` provides help; `rfs proxy inventory --json` and `rfs proxy managed list` show the inventory and managed profiles. Nginx profiles support preview, validation, explicit apply and recovery. Profiles use dedicated local addresses and ports, loopback upstreams and existing certificates. Unmanaged configurations are not imported or overwritten automatically. Reload affects the entire Nginx process; review configuration before confirmation. Caddy and HAProxy are discovery-only; automated certificate issuance is not supported.

Server Manager provides software inventory, supported service status, logs, package-operation previews and compatible RFS update history. Package installation through the new interface is disabled. Third-party applications and Docker are observation-only. Package candidates come from the local APT cache.

## Updates

Use `main` for Stable; `dev` remains the development channel. `sudo rfs self-update` updates the installed channel after confirmation. The bootstrap downloads source at the exact SHA resolved from the selected branch; downloading the bootstrap itself from a tag does not pin subsequent branch resolution. To switch from Dev to Stable, download and inspect the bootstrap and run `sudo bash /tmp/rfs-bootstrap.sh --channel=main --update` explicitly after backing up and checking for unfinished operations.

Remote updates through Server Manager support compatible source changes in the installed channel (`main` or `dev`), require successful CI for the exact revision and channel, and retain backups and results. Changes to the installer, installed layout, CLI or running service code require the normal supervised terminal update. Remote updates cannot switch channels. Installation and updates do not automatically restart SSH, UFW or monitoring. Resolve unfinished operations before starting an update; do not blindly retry.

[Full 1.1.0 release notes](docs/RELEASE_NOTES_1.1.0_EN.md) · [Русский](docs/RELEASE_NOTES_1.1.0_RU.md)
