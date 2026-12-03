# W4.6A — Reverse Proxy Manager foundation (Nginx-first)

Base: `8ffe9940aa3020532c80ca63d9bdd31eb3abcc5c` (routerforge-server dev).

## Contract

`rfs proxy inventory [--json]` reads conventional `/etc/nginx/nginx.conf` and bounded includes inside `/etc/nginx`. It identifies installed Nginx, Caddy and HAProxy binaries and systemd service states, observes TCP listeners (`ss`), reports HTTP/stream virtual hosts, direct location proxy targets and explicitly configured leaf certificate dates/fingerprints. The JSON is local CLI schemaVersion 1, not part of the HTTP monitoring API. No raw config dump, arbitrary directive values, auth credentials, private key contents or raw nginx validation diagnostics are printed. Inventory does not validate trust chains, evaluate variables/regex, expand external includes, infer inherited TLS, or establish that files match the running process. Partial/unsupported data is not proof of absence. Caddy and HAProxy are detection-only.

`rfs proxy wizard` is an interactive preview generator (menu 19). `rfs proxy preview` emits deterministic candidate config plus SHA256 and advisory existing server-name overlap; **never writes it into Nginx**. One exact domain, fixed upstream host/port, optional subpath (prefix ending `/`, original URI preserved), WebSocket, existing TLS files, explicit upstream CA for HTTPS, optional existing basic-auth file only over TLS. Public Host header is fixed; this is not a general forward proxy. Default bind is loopback, port 8080. No automatic port selection. Only user-selected domain/upstream; no dynamic proxy_pass. All paths and tokens restricted to safe subsets. No DNS/ACME, no certificates created, no credentials stored. Paths are references only and shown to the operator; this is a preview, not confirmation of access or file validity.

`rfs proxy validate-preview` uses the same arguments and performs `nginx -t` on a private temporary standalone configuration with isolated pid/log/temp paths. It does not reload, bind listeners, test the running configuration, validate an application endpoint or guarantee an absence of conflicts. Nginx may read referenced cert/key/CA files and resolve upstream names. The temporary directory is cleaned on return. No persistent configuration writes. Only use existing paths explicitly selected by the operator. On missing nginx, validation is unavailable, not PASS.

Examples (illustrative endpoints, no deployment):

```sh
rfs proxy inventory
rfs proxy inventory --json
rfs proxy wizard
rfs proxy preview --name example --domain proxy.example.org \
  --upstream-host 127.0.0.1 --upstream-port 2233 --path /api/ --websocket
rfs proxy validate-preview --name example --domain proxy.example.org \
  --upstream-host 127.0.0.1 --upstream-port 2233 --path /api/ --websocket
```

## Safety and acceptance

This delivery intentionally stops before installation of managed virtual hosts. There is no `apply`, `reload`, `remove` or rollback command. Next W4.6 stage: verified effective config and include context, managed-file ownership, concurrency/conflicts, exact diff/backup, explicit activation after full `nginx -t`, endpoint verification and rollback of only the owned file. Do not manually copy previews into production without separate review. RFS installer updates only its program files; existing SSH/firewall/monitor services are untouched. No new API capabilities or monitor token scope. Existing RFS version remains 1.0.0; dev revision is the source SHA.

Tests: `python3 -B tests/test_proxy.py`, invoked by existing `bash tests/test.sh`. Fixture tests cover parse bounds, includes, redaction, invalid input, TLS policy, deterministic preview and no writes. Real isolated `nginx -t` tests run when the binary exists; missing nginx/openssl skips only those cases explicitly. Production discovery and live activation are separate acceptance boundaries.
