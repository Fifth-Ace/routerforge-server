#!/usr/bin/env python3
"""Managed HTTPS entrypoint. Only the RFS-owned virtual host is changed."""
import argparse
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile

STATE = Path('/etc/routerforge-server/https')
CONFIG = Path('/etc/nginx/conf.d/routerforge-api.conf')
WEBROOT = Path('/var/lib/routerforge-server/acme')
MARKER = '# RouterForge Server managed HTTPS v1\n'


def require(ok, message):
    if not ok:
        raise ValueError(message)


def run(*args, capture=False):
    return subprocess.run(args, check=True, text=True, stdout=subprocess.PIPE if capture else None,
                          stderr=subprocess.STDOUT if capture else None)


def atomic(path, data, mode=0o600):
    fd, tmp = tempfile.mkstemp(prefix='.' + path.name + '-', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as f:
            os.fchmod(f.fileno(), mode)
            f.write(data); f.flush(); os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)


def host_value(host):
    host = host.strip().lower().rstrip('.')
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        require(len(host) <= 253 and '.' in host and all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', x) for x in host.split('.')), 'INVALID_HOST')
        return host
    require(ip.version == 4 and ip.is_global, 'PUBLIC_IPV4_REQUIRED')
    return str(ip)


def cert_path(value):
    require(isinstance(value, str) and re.fullmatch(r'/[A-Za-z0-9_./-]+', value) and '..' not in value.split('/'), 'INVALID_CERTIFICATE_PATH')
    return value


def validate(s):
    require(set(s) == {'host','port','cert','key','automatic','enabled'}, 'INVALID_HTTPS_SETTINGS')
    require(s['host'] == host_value(s['host']) and type(s['port']) is int and 1 <= s['port'] <= 65535 and s['port'] not in (22,80,18765), 'INVALID_HTTPS_PORT')
    cert_path(s['cert']); cert_path(s['key'])
    require(type(s['automatic']) is bool and type(s['enabled']) is bool, 'INVALID_HTTPS_SETTINGS')
    return s


def read_state():
    p = STATE/'settings.json'
    if not p.exists(): return None
    require(not p.is_symlink() and p.is_file() and p.stat().st_uid == 0 and not p.stat().st_mode & 0o077, 'UNSAFE_HTTPS_SETTINGS')
    return validate(json.loads(p.read_text()))


def route(path, body='', prefix=False):
    return f'''    location {'^~ ' if prefix else '= '}{path} {{
        proxy_pass http://127.0.0.1:18765;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header Authorization $http_authorization;
        proxy_set_header Connection "";
        proxy_buffering off;
{body}    }}
'''


def render(s, challenge_only=False):
    validate(s)
    host, port = s['host'], s['port']
    out = MARKER
    if s['automatic']:
        out += f'''server {{
    listen 80;
    server_name {host};
    access_log off;
    location ^~ /.well-known/acme-challenge/ {{ root {WEBROOT}; try_files $uri =404; }}
    location / {{ return 404; }}
}}
'''
    if not s['enabled'] or challenge_only:
        return out if s['automatic'] else ''
    out += f'''server {{
    listen {port} ssl;
    server_name {host};
    ssl_certificate {s['cert']};
    ssl_certificate_key {s['key']};
    ssl_protocols TLSv1.2 TLSv1.3;
    access_log off;
    client_max_body_size 32k;
'''
    for path in ('health','status','capabilities'):
        out += route('/api/v1/'+path)
    out += route('/api/v1/manage/backup', '        proxy_read_timeout 110s;\n')
    stream = '        proxy_request_buffering off;\n        proxy_read_timeout 3600s;\n        proxy_send_timeout 3600s;\n        send_timeout 3600s;\n'
    out += route('/api/v1/manage/backup/download', stream)
    out += route('/api/v1/manage/backup/import', '        client_max_body_size 0;\n'+stream)
    # WebSocket needs a different Connection header from the other routes.
    out += route('/api/v1/manage/native/', stream+'        proxy_set_header Upgrade $http_upgrade;\n', True).replace('proxy_set_header Connection "";', 'proxy_set_header Connection "upgrade";')
    return out+'    location / { return 404; }\n}\n'


def config_snapshot():
    if not CONFIG.exists() and not CONFIG.is_symlink(): return None
    require(CONFIG.is_file() and not CONFIG.is_symlink() and CONFIG.stat().st_uid == 0 and not CONFIG.stat().st_mode & 0o022, 'HTTPS_CONFIG_CONFLICT')
    data = CONFIG.read_bytes()
    require(data.startswith(MARKER.encode()), 'HTTPS_CONFIG_CONFLICT: existing file is not managed by RFS')
    return data


def write_config(data):
    if data: atomic(CONFIG, data, 0o644)
    else: CONFIG.unlink(missing_ok=True)


def nginx_reload():
    result = run('nginx','-t',capture=True).stdout
    require('conflicting server name' not in result, 'HTTPS_HOST_CONFLICT: nginx already serves this name/port')
    run('systemctl','enable','--now','nginx')
    run('systemctl','reload','nginx')


def local_health(s):
    context = ssl.create_default_context()
    with socket.create_connection(('127.0.0.1',s['port']), timeout=5) as raw:
        with context.wrap_socket(raw, server_hostname=s['host']) as sock:
            sock.sendall(('GET /api/v1/health HTTP/1.0\r\nHost: '+s['host']+'\r\n\r\n').encode())
            data = b''
            while len(data) < 65536:
                chunk = sock.recv(4096)
                if not chunk: break
                data += chunk
    head, sep, body = data.partition(b'\r\n\r\n')
    require(sep and re.match(br'HTTP/1\.[01] 200 ',head) and json.loads(body).get('service') == 'rfs-monitor', 'HTTPS_HEALTH_FAILED')


def ensure_dependencies(automatic):
    packages = []
    if not shutil.which('nginx'): packages.append('nginx')
    if automatic and not shutil.which('certbot'): packages.append('certbot')
    if packages:
        run('apt-get','update'); run('apt-get','install','-y','--no-install-recommends',*packages)


def certificate_settings(host,port,automatic,cert='',key=''):
    if automatic:
        name='routerforge-api-'+hashlib.sha256(host.encode()).hexdigest()[:16]
        cert='/etc/letsencrypt/live/'+name+'/fullchain.pem'
        key='/etc/letsencrypt/live/'+name+'/privkey.pem'
    return validate(dict(host=host_value(host),port=port,cert=cert,key=key,automatic=automatic,enabled=True))


def issue(s):
    name=Path(s['cert']).parent.name
    args=['certbot','certonly','--webroot','-w',str(WEBROOT),'--cert-name',name,'--non-interactive','--agree-tos','--register-unsafely-without-email','--keep-until-expiring','--deploy-hook','nginx -t && systemctl reload nginx']
    try: ipaddress.ip_address(s['host'])
    except ValueError: args += ['-d',s['host']]
    else:
        helptext=run('certbot','--help','all',capture=True).stdout
        require('--ip-address' in helptext and '--preferred-profile' in helptext,'CERTBOT_IP_UNSUPPORTED: install Certbot 5.4+ or use a domain/existing certificate')
        args += ['--preferred-profile','shortlived','--ip-address',s['host']]
    run(*args)
    # Ubuntu package or snap must have a renewal timer. Never silently issue a
    # short-lived cert without a renewal mechanism.
    timers=run('systemctl','list-timers','--all','--no-legend',capture=True).stdout
    if 'certbot.timer' not in timers and 'snap.certbot.renew.timer' not in timers:
        run('systemctl','enable','--now','certbot.timer')


def configure(s, obtain=False):
    old=config_snapshot()
    if s['enabled']: run('systemctl','is-active','--quiet','routerforge-monitor.service')
    ensure_dependencies(s['automatic'] and obtain)
    CONFIG.parent.mkdir(parents=True,exist_ok=True)
    try:
        if s['automatic'] and obtain:
            # Keep unrelated nginx virtual hosts untouched. Duplicate names are
            # a real conflict; use an existing certificate in that case.
            WEBROOT.mkdir(parents=True,exist_ok=True,mode=0o755)
            write_config(render(s,challenge_only=True).encode()); nginx_reload()
            issue(s)
        if s['enabled']:
            require(Path(s['cert']).is_file() and Path(s['key']).is_file(),'CERTIFICATE_NOT_FOUND')
        write_config(render(s).encode()); nginx_reload()
        if s['enabled']: local_health(s)
        atomic(STATE/'settings.json',(json.dumps(s,sort_keys=True)+'\n').encode())
    except BaseException:
        write_config(old)
        try: nginx_reload()
        except Exception: print('ROLLBACK: nginx reload failed; inspect nginx -t',file=sys.stderr)
        raise
    print('HTTPS API: '+('ON' if s['enabled'] else 'OFF'))
    print('URL: https://'+s['host']+':'+str(s['port']))


def status():
    s=read_state()
    if not s or not s['enabled']:
        print('HTTPS API: OFF'); return
    try:
        require(config_snapshot()==render(s).encode(),'HTTPS_CONFIG_DRIFT')
        local_health(s)
    except (OSError,ValueError): print('HTTPS API: ERROR')
    else: print('HTTPS API: ON')
    print('URL: https://'+s['host']+':'+str(s['port']))


def default_ipv4():
    try:
        data=json.loads(run('ip','-j','-4','addr','show','scope','global',capture=True).stdout)
        addresses=sorted({str(ipaddress.IPv4Address(x['local'])) for row in data for x in row.get('addr_info',[]) if ipaddress.IPv4Address(x['local']).is_global})
        return addresses[0] if len(addresses)==1 else ''
    except (OSError,ValueError,KeyError,subprocess.CalledProcessError):return ''


def prompt():
    old=read_state()
    ru=os.environ.get('RFS_LANG','ru')=='ru'
    def ask(r,e,default=''):
        value=input((r if ru else e)+(f' [{default}]' if default else '')+': ').strip()
        return value or default
    host=host_value(ask('Домен или публичный IPv4','Domain or public IPv4',old['host'] if old else default_ipv4()))
    port=int(ask('Порт HTTPS','HTTPS port',str(old['port'] if old else 2233)))
    mode=ask('Сертификат: 1 — автоматически, 2 — существующий','Certificate: 1 automatic, 2 existing','1' if not old or old['automatic'] else '2')
    require(mode in ('1','2'),'INVALID_CERTIFICATE_MODE')
    cert=key=''
    if mode=='2':
        cert=ask('Путь fullchain.pem','Fullchain path',old['cert'] if old and not old['automatic'] else '')
        key=ask('Путь privkey.pem','Private key path',old['key'] if old and not old['automatic'] else '')
    s=certificate_settings(host,port,mode=='1',cert,key)
    print(('Для автоматической выдачи и продления нужен доступ из Интернета к TCP 80; принимаются условия Let’s Encrypt. ' if ru else 'Automatic issuance and renewal require public TCP 80 and acceptance of the Let’s Encrypt terms. ') if s['automatic'] else '')
    print(('Разрешите входящий TCP ' if ru else 'Allow inbound TCP ')+str(port)+(' в сетевом экране VPS/хостинга, если он включён.' if ru else ' in the VPS/provider firewall, if enabled.'))
    print('HTTPS: https://'+host+':'+str(port))
    require(ask('Включить HTTPS? [y/N]','Enable HTTPS? [y/N]').lower() in ('y','yes','д','да'),'CANCELLED')
    configure(s,obtain=s['automatic'])


def main():
    p=argparse.ArgumentParser();p.add_argument('action',choices=['status','enable','disable','settings','reconcile']); a=p.parse_args()
    require(os.geteuid()==0,'ROOT_REQUIRED')
    if a.action=='status': status();return
    STATE.mkdir(parents=True,exist_ok=True,mode=0o700)
    require(not STATE.is_symlink() and STATE.stat().st_uid==0 and not STATE.stat().st_mode&0o077,'UNSAFE_HTTPS_STATE')
    with (STATE/'lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        old=read_state()
        if a.action=='reconcile' and not old: return
        if a.action=='disable':
            if not old: print('HTTPS API: OFF');return
            configure(dict(old,enabled=False));return
        if a.action=='reconcile': configure(old);return
        if a.action=='enable' and old:
            print('HTTPS: https://'+old['host']+':'+str(old['port']))
            configure(dict(old,enabled=True),obtain=old['automatic']);return
        prompt()


if __name__=='__main__':
    try: main()
    except (ValueError,OSError,subprocess.CalledProcessError,EOFError) as e:
        print('HTTPS API: FAIL / '+str(e),file=sys.stderr);sys.exit(1)
