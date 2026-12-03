# W4.6B — Managed Nginx profiles (dev)

Exact RFS base: `937437eaa4db2df3d709cad1aa41e4842e6a455d`. Existing W4.6A preview remains read-only. Fixes entrypoint symlink resolution for `rfs` and `vps-manager`, supports public PEM certificate chains under `/root/cert` as well as previous roots, displays safe literal/named and a limited subset of regex locations. Unsupported regex/variables remain labelled unsupported. Certificate dates are not a trust or hostname check. Certificate-key directives are not inspected, non-certificate and mixed PEM are rejected, and raw file data is not printed.

## Managed profile boundary

Menu 19: inventory, original preview wizard, managed profile list, managed wizard, CLI help. The managed wizard proposes an exact diff and waits for explicit `APPLY`. CLI plan is separate from apply, with a SHA256 token binding the operation, old/new spec, Nginx master identity and disk snapshot. It never writes a managed config or reloads. `nginx -T` and isolated `nginx -t` perform Nginx validation (the former may open existing logs and create Nginx temp paths); neither is a pure filesystem-only read.

Only an exclusive `127.0.0.1` listener on port 1024–65535 and a fixed loopback IP upstream are supported. HTTP listener only; original preview still supports public binds/TLS without applying them. Optional WebSocket and verified HTTPS upstream with an explicit CA are available through CLI. The exact prefix and health GET path must be safe literal paths. Upstream must not share the listener port. Expected HTTP status is explicit (200 by default, 200–399 supported); use a side-effect-free GET endpoint. No DNS, issuance, public bind, shared listener, arbitrary config import, shell, monitoring API change, new package installation or firewall changes. Caddy/HAProxy remain detection-only.

The production adapter requires the conventional Ubuntu `/usr/sbin/nginx`, systemd master PID, default config path and recognized master arguments. Requires exactly one direct `http` include `/etc/nginx/conf.d/*.conf`, complete bounded disk inventory matching `nginx -T` file set, no Nginx warnings, no configured or observed TCP listener on the selected port except the exact active owned listener. Unsupported layouts and drift fail closed. Dedicated files `rf-managed-<name>.conf`; no adoption of existing files (including `routerforge-monitor.conf`). Profile metadata and backups in private `/var/lib/routerforge-server/proxy-managed`. Root-owned, non-writable directories; no symlink/hardlink config/state files. One exclusive flock for RFS mutations. No other administrator should edit or reload Nginx concurrently: the lock cannot serialize external processes. Disk fingerprints and rechecks reduce but do not eliminate external TOCTOU races. The module cannot prove current worker configuration equals disk configuration before applying. **Reload loads the entire disk config, including unrelated previously unapplied edits.** Explicit acknowledgment required. Do not apply until other disk edits have been reviewed.

## Commands (examples, not an instruction to apply to production)

```sh
rfs proxy managed list
rfs proxy managed plan upsert --name demo --domain demo.invalid \
  --listen 18081 --upstream-host 127.0.0.1 --upstream-port 18765 \
  --health-path /health --expected-status 200 --websocket
# Review the diff, exact current disk config, and printed PLAN_TOKEN first.
rfs proxy managed apply upsert --name demo --domain demo.invalid \
  --listen 18081 --upstream-host 127.0.0.1 --upstream-port 18765 \
  --health-path /health --expected-status 200 --websocket \
  --token <PLAN_TOKEN> --confirm --ack-full-reload
rfs proxy managed plan disable --name demo
rfs proxy managed apply disable --name demo --token <NEW_PLAN_TOKEN> --confirm --ack-full-reload
rfs proxy managed plan remove --name demo
rfs proxy managed apply remove --name demo --token <NEW_PLAN_TOKEN> --confirm --ack-full-reload
```

Re-enable/update with `upsert`, using the full desired spec. Existing owned profile's listener port is immutable; remove and create a new profile if a port change is needed. A disabled profile retains its metadata and no active conf file. No-op requests fail without changes. Removing an already disabled profile does not reload Nginx. Each successful transaction preserves a private backup record with old and new structured profile, not a raw config dump. Disabled records can be removed only if their old exclusive port is still conflict-free (conservative initial behavior).

Before mutation, create/fsync a private durable journal; install only the exact managed file with no-clobber creation or atomic replace, validate the full disk config and include effect, signal the identified Nginx master (HUP, no restart), and verify the actual loopback HTTP response with exact generated revision header (hide upstream header) and expected status, or absence of the exclusive listener after disabling/removal. Recheck other file fingerprints before finalizing. Verification does not validate unrelated vhosts or TLS chains. No automatic replay. On failure restore prior owned file/metadata, validate and reload if attempted; confirm prior revision (not its previous application health) or listener absence. If rollback cannot be confirmed, retain the journal, block further plans, inspect the cause; `rfs proxy managed recover --confirm --ack-full-reload` attempts restoration only, not a retry of the failed operation. If external config/master identity changed, recovery refuses reload and requires operator reconciliation. SIGTERM/interrupt during apply triggers rollback; SIGKILL/power loss can leave journal or temp files requiring recovery, and a crash between no-clobber link and unlink may need manual review. There is no global transaction across unrelated Nginx configurations.

## Acceptance

Portable model, preview, mocked transaction and drift tests run on Windows and existing CI. Real isolated Nginx syntax tests are conditional on binary availability; root Linux lifecycle fixture uses a temporary standalone master, a local disposable HTTP server, random free loopback ports, private config/state, real HUP, wrong-status rollback and remove. It is skipped if the platform lacks root/nginx/ss. It does not activate the installed Nginx service. Tests in `tests/test.sh` exercise both CLI aliases against a symlinked source entrypoint, verify installer/bootstrap anchors, and existing RFS regression suite. Live master acceptance is separate, first read-only CLI/inventory/plan, then a separately authorized disposable profile activation. No automatic RFS install or VPS mutation by Windows runner.
