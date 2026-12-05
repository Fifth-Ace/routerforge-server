# RouterForge Server 1.1.0

A major stable update to RouterForge Server, extending Linux server monitoring, maintenance and integration with RouterForge. The standalone terminal interface remains available, with additional tools for centralized server management from RouterForge.

## Monitoring API

- Optional system metrics API: CPU usage and load average, RAM and swap, disk usage, network traffic and rates, uptime, operating system, kernel, architecture and hostname.
- Machine-readable system metrics from the command line.

## RouterForge integration

- Connect servers to the new Server Manager module.
- View metrics, measurement history and interactive charts in the RouterForge web interface.
- View installed software, manage supported services and update operations.
- Manage supported reverse proxy configurations over trusted SSH connections.

## Reverse Proxy Manager

- Discover Nginx, Caddy and HAProxy; view listeners and available TLS certificates.
- Create managed Nginx configurations with multiple domains and routes, HTTP, HTTPS and WebSocket support.
- Use existing TLS certificates and redirect HTTP to HTTPS.
- Preview and validate configuration changes; back up managed configurations and recover from apply failures.

Existing third-party web server configurations are not automatically imported or overwritten.

## Software management

- View installed applications, detected versions and installation methods.
- Inspect system package information and Docker container or supported binary metadata.
- View supported service status, available updates, package-operation previews and operation history.

## RouterForge Server updates

- Extended RFS self-update mechanism with compatibility checks.
- Backups, file verification and recovery for supported update failures.
- Update history and operation durations; observe compatible updates from RouterForge.
- Support for the stable and development channels without automatic channel switching.

## Security and reliability

- Opt-in monitoring API, token authentication, rotation and revocation, and request limits.
- Separate monitoring and administrative access mechanisms.
- Improved protection against conflicting maintenance operations and additional validation before modifying managed server configurations.
- Improved detection of unfinished operations, error reporting and recovery status.

## Compatibility and limitations

RouterForge Server continues to work independently of RouterForge and the browser extension. The monitoring API is disabled by default and requires explicit activation. Installation does not open external ports automatically.

Managed reverse proxy configuration is supported for Nginx; Caddy and HAProxy are discovery-only. Automated TLS certificate issuance is not included.

System package installation and updates through the new interface are temporarily limited to preview. Automated Docker and third-party application updates are unsupported. Remote RFS updates are limited to compatible source changes; full updates use the normal supervised terminal update path.

Primary tested server platform: Ubuntu 24.04 LTS (amd64). For all supported remote-management features, pair RouterForge 1.1.0 Beta 1 with RouterForge Server 1.1.0 Stable.
