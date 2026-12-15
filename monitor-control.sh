#!/usr/bin/env bash
# Explicit opt-in controller. No changes during install/self-update.
set -Eeuo pipefail
set +x
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
umask 077
unit=routerforge-monitor.service
app=/opt/routerforge-server
conf=/etc/routerforge-server/monitor
hash="$conf/token.sha256"
unitpath="/etc/systemd/system/$unit"
fail(){ printf 'STATE: FAIL / %s\n' "$*" >&2; exit 1; }
status(){
 local active enabled
 active=$(systemctl is-active "$unit" 2>/dev/null || true)
 enabled=$(systemctl is-enabled "$unit" 2>/dev/null || true)
 printf 'MONITOR: %s\nAUTOSTART: %s\nBIND: 127.0.0.1:18765\n' "${active:-unknown}" "${enabled:-unknown}"
}
[[ $# -ge 1 ]] || fail 'monitor status|enable|disable|token rotate'
case "$*" in
 status) status; exit 0;;
 enable|disable|'token rotate') ;;
 *) fail 'monitor status|enable|disable|token rotate';;
esac
(( EUID == 0 )) || fail 'root required'
# Refuse an unexpected existing service file, symlink, or configuration path.
for p in /etc/routerforge-server "$conf" "$hash" "$unitpath" "$app" "$app/monitor.py" "$app/$unit" "$conf/.control.lock"; do
 [[ ! -L "$p" ]] || fail "symlink: $p"
done
for p in /etc/routerforge-server "$conf" "$app"; do
 if [[ -e "$p" ]]; then
  [[ -d "$p" && $(stat -c %u "$p") == 0 ]] || fail "unsafe directory: $p"
  mode=$(stat -c %a "$p"); (( (8#$mode & 022) == 0 )) || fail "writable directory: $p"
 fi
done
if [[ -e "$unitpath" ]]; then
 [[ -f "$unitpath" && $(stat -c %u "$unitpath") == 0 ]] || fail 'unsafe service file'
 cmp -s "$unitpath" "$app/$unit" || fail 'existing service differs; explicit review required'
fi
if [[ "$*" == disable && ! -f "$unitpath" ]]; then status; exit 0; fi
for p in "$app/monitor.py" "$app/$unit"; do
 [[ -f "$p" && $(stat -c %u "$p") == 0 ]] || fail "unsafe installed file: $p"
 mode=$(stat -c %a "$p"); (( (8#$mode & 022) == 0 )) || fail "writable installed file: $p"
done
[[ -x /usr/bin/python3 ]] || fail 'python3 required'
install -d -m 0700 "$conf"
if [[ -e "$conf/.control.lock" ]]; then
 [[ -f "$conf/.control.lock" && $(stat -c %u:%a "$conf/.control.lock") == 0:600 ]] || fail 'unsafe control lock'
fi
exec 9>"$conf/.control.lock"
flock -n 9 || fail 'monitor operation already in progress'
if [[ "$*" == disable ]]; then
 systemctl disable --now "$unit"
 status
 exit 0
fi
if [[ -e "$hash" ]]; then
 [[ -f "$hash" && $(stat -c %u:%a "$hash") == 0:600 ]] || fail 'unsafe token hash'
 [[ $(wc -c < "$hash") == 65 ]] && grep -Eq '^[0-9a-f]{64}$' "$hash" || fail 'invalid token hash'
fi
if [[ "$*" == 'token rotate' ]]; then
 [[ -f "$unitpath" && -f "$hash" ]] || fail 'enable monitoring first'
fi
token=''
if [[ ! -f "$hash" || "$*" == 'token rotate' ]]; then
 # Secret only in shell memory and terminal on success. Store SHA256 atomically.
 token=$(/usr/bin/python3 - "$conf" <<'PY'
import hashlib, os, secrets, sys, tempfile
from pathlib import Path
p=Path(sys.argv[1]); token=secrets.token_urlsafe(32)
fd,tmp=tempfile.mkstemp(dir=p, prefix='.token-')
try:
    with os.fdopen(fd,'w') as f:
        f.write(hashlib.sha256(token.encode('ascii')).hexdigest()+'\n');f.flush();os.fsync(f.fileno())
    os.replace(tmp,p/'token.sha256')
finally:
    if os.path.exists(tmp): os.unlink(tmp)
print(token)
PY
 )
fi
if [[ "$*" == enable ]]; then
 if [[ ! -f "$unitpath" ]]; then
  install -m 0644 "$app/$unit" "$unitpath"
  systemctl daemon-reload
 fi
 systemctl enable --now "$unit"
else
 # Rotation updates systemd's loaded credential. Do not enable a stopped service.
 if systemctl is-active --quiet "$unit"; then systemctl restart "$unit"; fi
fi
if [[ "$*" == enable ]] || systemctl is-active --quiet "$unit"; then
 systemctl is-active --quiet "$unit" || fail 'service inactive'
 # Verify the actual local response, not just systemctl's start result.
 /usr/bin/python3 - <<'PY'
import json, time, urllib.request
opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
for _ in range(25):
    try:
        with opener.open('http://127.0.0.1:18765/api/v1/health',timeout=1) as r:
            if r.status==200 and json.loads(r.read(2048))=={'schemaVersion':1,'service':'rfs-monitor','status':'ok'}: break
    except (OSError, ValueError): pass
    time.sleep(.2)
else: raise SystemExit('FAIL: monitor health not confirmed')
PY
fi
status
if [[ -n "$token" ]]; then
 printf 'MONITORING-ONLY TOKEN (optional; copy once; do not paste into logs): %s\n' "$token"
fi
printf 'STATE: PASS\nSSH / UFW / OTHER SERVICES: UNTOUCHED\n'
