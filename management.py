#!/usr/bin/env python3
"""W4.12 native management gateway protocol and privileged backup RPC broker.
The HTTP frontend remains unprivileged. Only the Unix broker can run the existing
backup engine, and only after checking a distinct management credential.
"""
import argparse
import hashlib
import fcntl
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import socket
import stat
import subprocess
import sys
import tempfile

APP = Path(__file__).resolve().parent
SOCKET = '/run/routerforge-management.sock'
CONF = Path('/etc/routerforge-server/management')
HASH = CONF / 'token.sha256'
TOKEN = re.compile(r'[A-Za-z0-9_-]{43}\Z', re.ASCII)
REQUEST_MAX = 32768
FRAME_MAX = REQUEST_MAX + 512
RESPONSE_MAX = 256 * 1024
PATH = '/api/v1/manage/backup'
SOCKET_UNIT = 'routerforge-management.socket'
SERVICE_UNIT = 'routerforge-management@.service'
MONITOR_UNIT = 'routerforge-monitor.service'
GROUP = 'routerforge-management'
SYSTEMD = Path('/etc/systemd/system')


def encoded(obj):
    return json.dumps(obj, ensure_ascii=False, allow_nan=False, separators=(',', ':')).encode('utf-8')


def unique_pairs(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError('duplicate key')
        out[key] = value
    return out


def decode(raw):
    return json.loads(raw, object_pairs_hook=unique_pairs, parse_constant=lambda _: (_ for _ in ()).throw(ValueError('invalid number')))


def error(code):
    return {'ok': False, 'error': code}


def digest_token(token):
    return hashlib.sha256(token.encode('ascii')).hexdigest()


def load_digest(path=HASH):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o077 or st.st_size != 65:
            raise ValueError('unsafe management credential')
        value = f.read(66).decode('ascii').strip()
    if not re.fullmatch('[a-f0-9]{64}', value):
        raise ValueError('invalid management credential')
    return value


def backup_rpc(request, app=APP):
    # Fixed executable and operation. Never interpolate shell, token or credentials
    # into argv or the environment. The existing engine owns validation and locks.
    raw = encoded(request)
    if len(raw) > REQUEST_MAX:
        return error('RPC_REQUEST_SIZE')
    env = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'HOME': '/root', 'LC_ALL': 'C.UTF-8'}
    try:
        p = subprocess.run([sys.executable, '-B', str(app/'backup.py'), 'rpc'], input=raw,
                           stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env, timeout=85)
        if p.returncode or len(p.stdout) > RESPONSE_MAX:
            return error('MANAGEMENT_RPC_FAILED')
        result = decode(p.stdout)
        if not valid_response(result):
            return error('MANAGEMENT_RPC_FAILED')
        return result
    except subprocess.TimeoutExpired:
        return error('MANAGEMENT_OUTCOME_UNKNOWN')
    except (OSError, ValueError, TypeError, RecursionError):
        return error('MANAGEMENT_RPC_FAILED')


def valid_response(result):
    return isinstance(result, dict) and (set(result) == {'ok', 'result'} and result['ok'] is True or
        set(result) == {'ok', 'error'} and result['ok'] is False and isinstance(result['error'], str))


def dispatch(frame, digest, execute=backup_rpc):
    if not isinstance(frame, dict) or set(frame) != {'token', 'request'}:
        return 400, error('INVALID_MANAGEMENT_REQUEST')
    token = frame['token']
    if not isinstance(token, str) or not TOKEN.fullmatch(token) or not hmac.compare_digest(digest_token(token), digest):
        return 401, error('MANAGEMENT_UNAUTHORIZED')
    request = frame['request']
    if not isinstance(request, dict) or not isinstance(request.get('action'), str):
        return 400, error('INVALID_MANAGEMENT_REQUEST')
    result = execute(request)
    if not valid_response(result):
        return 502, error('MANAGEMENT_RPC_FAILED')
    if result == error('MANAGEMENT_OUTCOME_UNKNOWN'):
        return 504, result
    if result == error('MANAGEMENT_RPC_FAILED'):
        return 502, result
    return 200, result


def broker(source, destination, digest, execute=backup_rpc):
    try:
        raw = source.readline(FRAME_MAX + 1)
        if not raw.endswith(b'\n') or len(raw) > FRAME_MAX:
            raise ValueError('frame size')
        status, response = dispatch(decode(raw), digest, execute)
    except (ValueError, TypeError, OSError, RecursionError):
        status, response = 400, error('INVALID_MANAGEMENT_REQUEST')
    data = encoded({'status': status, 'response': response}) + b'\n'
    if len(data) > RESPONSE_MAX + 512:
        data = encoded({'status': 502, 'response': error('MANAGEMENT_RESPONSE_LIMIT')}) + b'\n'
    destination.write(data)
    destination.flush()


def forward(token, request, path=SOCKET):
    """Called by the unprivileged HTTP process; no privilege escalation there."""
    frame = encoded({'token': token, 'request': request}) + b'\n'
    if len(frame) > FRAME_MAX:
        return 400, error('RPC_REQUEST_SIZE')
    sent = False
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
            conn.settimeout(3)
            conn.connect(path)
            # After connect, even an interrupted send may have reached the broker.
            sent = True
            conn.sendall(frame)
            conn.settimeout(95)
            with conn.makefile('rb') as source:
                raw = source.readline(RESPONSE_MAX + 513)
        if len(raw) > RESPONSE_MAX + 512 or not raw.endswith(b'\n'):
            raise ValueError('invalid broker frame')
        result = decode(raw)
        if set(result) != {'status', 'response'} or result['status'] not in (200, 400, 401, 502, 504) or not valid_response(result['response']):
            raise ValueError('invalid broker response')
        return result['status'], result['response']
    except (OSError, ValueError, TypeError, RecursionError):
        return (504, error('MANAGEMENT_OUTCOME_UNKNOWN')) if sent else (503, error('MANAGEMENT_UNAVAILABLE'))


def systemctl(*args, check=True):
    return subprocess.run(['/usr/bin/systemctl', *args], check=check)


def safe_dir(path, mode):
    path.mkdir(mode=mode, parents=True, exist_ok=True)
    for p in (path, *path.parents):
        st = p.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022:
            raise ValueError('unsafe directory: '+str(p))
    if mode == 0o700 and path.stat().st_mode & 0o077:
        raise ValueError('management state must be private')


def install_config(path, data):
    if path.exists() or path.is_symlink():
        st = path.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022 or path.read_bytes() != data:
            raise ValueError('existing configuration differs: '+str(path))
        return
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
    with os.fdopen(fd, 'wb') as f:
        f.write(data)


def rotate_token():
    token = secrets.token_urlsafe(32)
    fd, tmp = tempfile.mkstemp(prefix='.token-', dir=CONF)
    try:
        with os.fdopen(fd, 'w', encoding='ascii') as f:
            f.write(digest_token(token)+'\n');f.flush();os.fsync(f.fileno())
        os.replace(tmp, HASH)
    finally:
        if os.path.exists(tmp):os.unlink(tmp)
    return token


def control(action):
    if os.geteuid() != 0:
        raise ValueError('ROOT_REQUIRED')
    if action == 'status':
        systemctl('is-active', SOCKET_UNIT, check=False)
        print('MANAGEMENT TOKEN: '+('configured' if HASH.is_file() else 'not configured'))
        return
    safe_dir(CONF, 0o700)
    fd=os.open(CONF/'.control.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        return configure(action)
    finally:os.close(fd)


def configure(action):
    if action == 'disable':
        if (SYSTEMD/SOCKET_UNIT).is_file():systemctl('disable','--now',SOCKET_UNIT)
        print('MANAGEMENT: DISABLED / MONITORING UNTOUCHED')
        return
    if HASH.exists() or HASH.is_symlink():load_digest()
    if action == 'rotate':
        if not HASH.is_file():raise ValueError('enable management first')
        print('MANAGEMENT TOKEN (copy once): '+rotate_token())
        return
    systemctl('is-active', '--quiet', MONITOR_UNIT)
    safe_dir(APP,0o755)
    import grp
    try:grp.getgrnam(GROUP)
    except KeyError:subprocess.run(['/usr/sbin/groupadd','--system',GROUP],check=True)
    safe_dir(SYSTEMD,0o755)
    for name in (SOCKET_UNIT,SERVICE_UNIT):install_config(SYSTEMD/name,(APP/name).read_bytes())
    drop = SYSTEMD/(MONITOR_UNIT+'.d');safe_dir(drop,0o755)
    dropfile=drop/'40-routerforge-management.conf'
    new_drop=not dropfile.exists() and not dropfile.is_symlink()
    was_active=systemctl('is-active','--quiet',SOCKET_UNIT,check=False).returncode==0
    install_config(dropfile,('[Service]\nSupplementaryGroups='+GROUP+'\n').encode())
    token = rotate_token() if not HASH.exists() else None
    try:
        systemctl('daemon-reload')
        systemctl('enable','--now',SOCKET_UNIT)
        systemctl('restart',MONITOR_UNIT)
        systemctl('is-active','--quiet',SOCKET_UNIT)
        # Verify both the real broker and the unprivileged HTTP frontend after activation.
        import urllib.request
        opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
        probe=urllib.request.Request('http://127.0.0.1:18765'+PATH,data=b'{"action":"capabilities"}',headers={'Content-Type':'application/json','Authorization':'Bearer '+(token or secrets.token_urlsafe(32))},method='POST')
        try:
            with opener.open(probe,timeout=10) as r:
                if token is None or r.status!=200 or not decode(r.read(RESPONSE_MAX))['ok']:raise ValueError('MANAGEMENT_HEALTH_FAILED')
        except urllib.error.HTTPError as exc:
            if token is not None or exc.code!=401:raise ValueError('MANAGEMENT_HEALTH_FAILED') from None
    except BaseException:
        if not was_active:
            systemctl('disable','--now',SOCKET_UNIT,check=False)
        if new_drop:
            dropfile.unlink(missing_ok=True)
            systemctl('daemon-reload',check=False)
            systemctl('restart',MONITOR_UNIT,check=False)
        raise
    print('MANAGEMENT: ENABLED / '+PATH)
    if token:print('MANAGEMENT TOKEN (copy once): '+token)
    else:print('Existing token preserved. Use rfs management rotate if lost.')


def main():
    parser=argparse.ArgumentParser(description='RFS management API')
    parser.add_argument('action',choices=('broker','enable','disable','status','rotate'))
    action=parser.parse_args().action
    if action=='broker':
        if os.geteuid()!=0:raise ValueError('ROOT_REQUIRED')
        # systemd socket activation gives us only one request per process.
        broker(sys.stdin.buffer,sys.stdout.buffer,load_digest())
    else:control(action)


if __name__=='__main__':
    try:main()
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        # No request bodies, tokens, subprocess argv or credentials in logs.
        print('STATE: FAIL / '+(str(exc) if isinstance(exc,ValueError) else type(exc).__name__),file=sys.stderr)
        sys.exit(1)
