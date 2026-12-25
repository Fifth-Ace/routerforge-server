# RouterForge Server 1.2.0

English version


### Backup and Recovery

- Added support for portable server backups in the RFF V2 format.
- Implemented streaming processing of large archives.
- Added support for recovering system environments, applications, and user data.
- Improved handling of permissions, ownership, ACLs, extended attributes, and file links.
- Improved SQLite, PostgreSQL, and MariaDB backup and recovery.
- Added support for recovering Docker containers and associated networks.
- Improved recovery of systemd services, user services, timers, and cron jobs.

### Live Migrator

- Introduced live server migration over SSH and rsync.
- Implemented migration of supported system environments, installed applications, configurations, and user data.
- Added final data synchronisation before target server cutover.
- Added support for resuming interrupted operations.
- Implemented cutover management and the ability to return to the source server.
- Added preservation of target server network configuration and system identity.
- Improved package dependency handling during recovery.

### SWAP Manager

- Added a SWAP management section to the RouterForge Server main menu.
- Added automatic and manual SWAP size selection.
- Implemented creation, resizing, activation, deactivation, and removal of managed swapfiles.
- Added swappiness configuration.
- Added configuration persistence across reboots.
- Implemented detection of existing swapfiles and SWAP partitions.
- Integrated SWAP management with backup and migration operations.
- Fixed migration of invalid sparse swapfiles.

### RouterForge Integration

- Expanded remote server management capabilities.
- Added support for backup, recovery, and migration operations through the existing API.
- Improved background job coordination.
- Improved handling of operation states, errors, and results.

### General Improvements

- Unified several backup and migration mechanisms.
- Improved verification of recovered data and services.
- Improved handling of interrupted operations.
- Improved system environment recovery reliability.
- Fixed identified issues.

### Compatibility and Limitations

- RouterForge 1.1.0 Beta 3 or a newer compatible version is recommended for accessing the new capabilities through the web interface.
- Live Migrator supports migration between compatible Ubuntu 24.04 and Ubuntu 26.04 servers on x86_64.
- Portable archive recovery supports isolated extraction and selective application of data. Fully automated server recovery onto a clean system is not yet supported.
- Full system recovery equivalence between backup recovery and direct server migration has not yet been verified.
- Users are advised to create backups of important data before updating or performing recovery and migration operations.
