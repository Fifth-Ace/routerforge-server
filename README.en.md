<div align="center">

<a href="https://github.com/Fifth-Ace/routerforge"><img src="https://raw.githubusercontent.com/Fifth-Ace/routerforge/main/docs/assets/routerforge-banner.jpg" alt="RouterForge banner" width="100%"></a>

# RF Server / RouterForge Server

**Linux server CLI manager · monitoring · TLS diagnostics · security**

[🇷🇺 Русский](README.md) · [🇬🇧 English](README.en.md)

[![Stable](https://img.shields.io/badge/release-v1.0.0-38bdf8?style=flat-square)](https://github.com/Fifth-Ace/routerforge-server/releases/tag/v1.0.0)
[![CI](https://img.shields.io/github/actions/workflow/status/Fifth-Ace/routerforge-server/verify.yml?branch=dev&style=flat-square&label=Verify)](https://github.com/Fifth-Ace/routerforge-server/actions/workflows/verify.yml)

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

## Install stable version 1.0.0

Download and inspect the bootstrap before running it as root:

```bash
curl -fsSLo /tmp/rfs-bootstrap.sh https://raw.githubusercontent.com/Fifth-Ace/routerforge-server/v1.0.0/bootstrap.sh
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

## Monitoring API (dev)

`rfs status --json` returns local numerical RouterForge v1 metrics; the existing human-readable status remains unchanged. `rfs monitor status` is read-only. Explicit `sudo rfs monitor enable` starts and enables the service and prints a random token on first activation. `sudo rfs monitor disable` stops and disables it; `sudo rfs monitor token rotate` revokes the previous token and prints a replacement without starting an inactive service. Never share the token in URLs or logs. If activation/rotation fails after writing the digest, resolve the error and explicitly rotate again.

Installation/self-update does not enable or restart the API. Python 3 standard library, systemd DynamicUser, loopback only (`127.0.0.1:18765`). Remote access requires a separately configured trusted HTTPS reverse proxy. SSH, UFW, other services and firewall are unchanged. Only a SHA256 digest is stored (root:0600, systemd LoadCredential). `GET /api/v1/health` is minimal and public on loopback; `/api/v1/capabilities` and `/api/v1/status` require Bearer authentication. CPU/load/memory/swap/root filesystem/network bytes and byte rates/uptime/system fields follow shared metrics v1 (RouterForge commit `a40f15c83068def49a715a42d7b4be06366d7d9b`, schema blob `0386920b92f64803f708007d2053444fd1000f9f`). Unknown fields are null, service/config/SSH details are not exposed. Consumers bind observation identities separately.

## Reverse Proxy Manager (dev, W4.6A)

Menu 19: Nginx inventory, TCP listeners, certificate status and a preview wizard. `rfs proxy inventory --json`, `rfs proxy wizard`, `rfs proxy preview --help`, `rfs proxy validate-preview --help`. No apply, reload or certificate issuance in this delivery. Caddy/HAProxy detection only. [Contract and limitations](docs/W46A-reverse-proxy.md).

### W4.6B — Managed Nginx profiles (dev)

`rfs proxy managed --help`, `rfs proxy managed list`: owned profiles, plan/diff, explicit apply, full Nginx validation, HTTP verification and rollback. Initial scope: exclusive loopback port and loopback upstream; existing vhosts are never imported. Reload uses the entire current disk configuration. [Contract, examples and limitations](docs/W46B-managed-proxy.md).

W4.6C+D — HTTPS, SNI, routes and trusted SSH control: [contract and boundaries](docs/W46CD-public-proxy.md).
