#!/usr/bin/env python3
"""Managed HTTPS entrypoint. Only the RFS-owned virtual host is changed."""
import argparse
import fcntl
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import time

STATE = Path('/etc/routerforge-server/https')
CONFIG = Path('/etc/nginx/conf.d/routerforge-api.conf')
LEGACY_WEBROOT = Path('/var/lib/routerforge-server/acme')
WEBROOT = Path('/var/www/routerforge-acme')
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
    location ^~ /.well-known/acme-challenge/ {{ root {challenge_root(s)}; try_files $uri =404; }}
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


MAIN = Path('/etc/nginx/nginx.conf')


def isolate(job):
    """Use only the local management vhost while application activation is fenced."""
    settings=read_state()
    require(settings and settings['enabled'] and job.is_dir(),'HTTPS_MIGRATION_STATE')
    require(MAIN.resolve()==MAIN and MAIN.is_file(),'HTTPS_NGINX_MAIN')
    original=job/'nginx.before'
    old=MAIN.read_bytes()
    if not original.exists():atomic(original,old)
    previous=config_snapshot()
    write_config(render(settings).encode())
    data=(MARKER+'events {}\nhttp { include '+str(CONFIG)+'; }\n').encode()
    if old!=data:atomic(MAIN,data,0o644)
    try:
        nginx_reload()
    except Exception:
        atomic(MAIN,old,0o644)
        write_config(previous)
        raise


def release(job,rollback=False):
    saved=job/'nginx.before'
    if not saved.exists():return
    old=MAIN.read_bytes()
    if rollback or old.startswith(MARKER.encode()):
        atomic(MAIN,saved.read_bytes(),0o644)
    try:
        write_config(render(read_state()).encode())
        nginx_reload()
        local_health(read_state())
    except Exception:
        isolate(job)
        raise
    if rollback:saved.unlink()


def reconcile_migration(settings):
    import migration
    state=migration.api_read(migration.ROOT/'current.json')
    if not state or not settings['enabled']:return False
    migration.reconcile_fences(state,True)
    if state['phase'] not in ('final','resume-source','publish','recovering','retry','returned',
                              'returning','deferred','undo','restart-source'):return False
    isolate(migration.ROOT/state['id'])
    local_health(settings)
    return True


def nginx_reload():
    result = run('nginx','-t',capture=True).stdout
    require('conflicting server name' not in result, 'HTTPS_HOST_CONFLICT: nginx already serves this name/port')
    run('systemctl','enable','nginx')
    active=subprocess.run(['systemctl','is-active','--quiet','nginx']).returncode==0
    run('systemctl','reload' if active else 'start','nginx')
    run('systemctl','is-active','--quiet','nginx')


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


ACME_VERSION = '3.1.6'
ACME_BLOB = '9561ff768478f994ea7992a56411c376e073c7f6'
ACME_URL = 'https://raw.githubusercontent.com/acmesh-official/acme.sh/'+ACME_VERSION+'/acme.sh'
UNIT_DIR = Path('/etc/systemd/system')
RENEW_UNIT = 'routerforge-https-renew'
UNIT_MARKER = '# RouterForge Server managed ACME renewal v1\n'


def acme_home():
    return STATE/'acme-client'


def blob_id(data):
    return hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest()


def ensure_acme():
    home=acme_home(); home.mkdir(mode=0o700,exist_ok=True)
    require(not home.is_symlink() and home.stat().st_uid==0 and not home.stat().st_mode&0o077,'UNSAFE_ACME_HOME')
    script=home/'acme.sh'
    require(not script.is_symlink(),'UNSAFE_ACME_CLIENT')
    if script.is_file() and blob_id(script.read_bytes())==ACME_BLOB: return
    # Download a fixed upstream release, verify its exact Git blob before executing.
    fd,tmp=tempfile.mkstemp(prefix='.acme-download-',dir=home);os.close(fd)
    try:
        print('ACME: installing acme.sh '+ACME_VERSION,flush=True)
        run('curl','--fail','--silent','--show-error','--location','--proto','=https','--proto-redir','=https','--connect-timeout','20','--max-time','120','-o',tmp,ACME_URL)
        data=Path(tmp).read_bytes()
        require(blob_id(data)==ACME_BLOB,'ACME_DOWNLOAD_INTEGRITY_FAILED')
        atomic(script,data,0o700)
    finally:Path(tmp).unlink(missing_ok=True)


def acme_command(*args, allow_skip=False):
    home=acme_home();script=home/'acme.sh'
    require(script.is_file() and not script.is_symlink() and blob_id(script.read_bytes())==ACME_BLOB,'ACME_CLIENT_NOT_READY')
    cmd=['/bin/sh',str(script),'--home',str(home),'--config-home',str(home),'--cert-home',str(home),*args]
    result=subprocess.run(cmd,check=False)
    if result.returncode!=0 and not (allow_skip and result.returncode==2):
        raise subprocess.CalledProcessError(result.returncode,cmd)


def managed_paths(host):
    name=hashlib.sha256(host.encode()).hexdigest()[:16]
    directory=STATE/'certs'/name
    return str(directory/'fullchain.pem'),str(directory/'privkey.pem')


def managed_acme(s):
    return s['automatic'] and (s['cert'],s['key'])==managed_paths(s['host'])


def install_renewal():
    units={
      RENEW_UNIT+'.service':UNIT_MARKER+'''[Unit]
Description=RouterForge Server certificate renewal
After=network-online.target nginx.service
Wants=network-online.target
[Service]
Type=oneshot
ExecStart=/usr/local/bin/rfs https renew
UMask=0077
''',
      RENEW_UNIT+'.timer':UNIT_MARKER+'''[Unit]
Description=Check RouterForge TLS certificate renewal every six hours
[Timer]
OnCalendar=*-*-* 00,06,12,18:00:00
Persistent=true
RandomizedDelaySec=300
[Install]
WantedBy=timers.target
'''}
    for name in units:
        path=UNIT_DIR/name
        require(not path.is_symlink() and (not path.exists() or (path.is_file() and path.read_text().startswith(UNIT_MARKER))),'ACME_RENEWAL_UNIT_CONFLICT')
    for name,content in units.items():
        path=UNIT_DIR/name
        if not path.exists() or path.read_text()!=content:atomic(path,content.encode(),0o644)
    run('systemctl','daemon-reload')
    run('systemctl','enable','--now',RENEW_UNIT+'.timer')
    run('systemctl','is-active','--quiet',RENEW_UNIT+'.timer')


def ensure_dependencies(automatic):
    packages=[]
    if not shutil.which('nginx'):packages.append('nginx')
    if automatic:
        for name in ('curl','openssl'):
            if not shutil.which(name):packages.append(name)
        if not Path('/etc/ssl/certs/ca-certificates.crt').is_file():packages.append('ca-certificates')
    if packages:
        run('apt-get','update');run('apt-get','install','-y','--no-install-recommends',*packages)
    if automatic:ensure_acme()


def certificate_settings(host,port,automatic,cert='',key=''):
    host=host_value(host)
    if automatic:cert,key=managed_paths(host)
    return validate(dict(host=host,port=port,cert=cert,key=key,automatic=automatic,enabled=True))


def issue(s):
    require(managed_acme(s),'ACME_SETTINGS_REQUIRED')
    args=['--issue','--server','letsencrypt','--webroot',str(WEBROOT),'-d',s['host'],'--keylength','ec-256']
    try:ipaddress.ip_address(s['host'])
    except ValueError:pass
    else:args+=['--certificate-profile','shortlived','--days','3']
    # Exit 2 means an already issued certificate is not yet due for renewal.
    acme_command(*args,allow_skip=True)
    directory=Path(s['cert']).parent;directory.mkdir(mode=0o700,parents=True,exist_ok=True)
    for path in (Path(s['cert']),Path(s['key'])):
        require(not path.is_symlink() and (not path.exists() or path.is_file()),'UNSAFE_ACME_CERTIFICATE_PATH')
        if not path.exists():path.touch(mode=0o600)
        path.chmod(0o600)
    acme_command('--install-cert','-d',s['host'],'--ecc','--key-file',s['key'],'--fullchain-file',s['cert'],'--reloadcmd','nginx -t && systemctl reload nginx')
    require(all(Path(s[k]).is_file() and Path(s[k]).stat().st_size>0 for k in ('cert','key')),'ACME_CERTIFICATE_INSTALL_FAILED')
    install_renewal()


def renew(s):
    # Old Certbot and user-supplied certificates keep their original renewal mechanism.
    if not s or not managed_acme(s):return
    verify_http01(s)
    migrate_acme_webroot(s)
    acme_command('--renew','-d',s['host'],'--ecc',allow_skip=True)
    if s['enabled']:local_health(s)
    print('ACME RENEWAL: PASS')


def challenge_root(s):
    # Existing Certbot renewal configurations retain their original webroot.
    # Explicit automatic activation already migrates them to managed acme.sh.
    return WEBROOT if managed_acme(s) else LEGACY_WEBROOT


def prepare_webroot():
    # Only public HTTP-01 data belongs here. Never relax the permissions of
    # /var/lib/routerforge-server or the private ACME account/key directory.
    parent=WEBROOT.parent
    if not parent.exists():
        parent.mkdir(mode=0o755,parents=True)
        parent.chmod(0o755)
    for directory in (WEBROOT,WEBROOT/'.well-known',WEBROOT/'.well-known'/'acme-challenge'):
        require(not directory.is_symlink(),'ACME_WEBROOT_SYMLINK: '+str(directory))
        directory.mkdir(mode=0o755,exist_ok=True)
        st=directory.lstat()
        require(stat.S_ISDIR(st.st_mode) and st.st_uid==0 and not st.st_mode&0o022,
                'ACME_WEBROOT_UNSAFE: '+str(directory))
        # The renewal service runs with UMask=0077. Explicit modes matter.
        directory.chmod(0o755)
    return WEBROOT/'.well-known'/'acme-challenge'


def verify_http01(s, port=80, attempts=8):
    directory=prepare_webroot()
    payload=secrets.token_urlsafe(32).encode('ascii')
    fd,name=tempfile.mkstemp(prefix='rfs-probe-',dir=directory)
    probe=Path(name)
    try:
        with os.fdopen(fd,'wb') as f:
            os.fchmod(f.fileno(),0o644)
            f.write(payload)
        last='no HTTP response'
        for attempt in range(attempts):
            c=http.client.HTTPConnection('127.0.0.1',port,timeout=2)
            try:
                c.request('GET','/.well-known/acme-challenge/'+probe.name,
                          headers={'Host':s['host'],'Connection':'close'})
                res=c.getresponse()
                if res.status==200 and res.read(len(payload)+1)==payload:
                    print('ACME HTTP-01 LOCAL WEBROOT: PASS',flush=True)
                    return
                last='HTTP '+str(res.status)+' (unexpected challenge response)'
            except (OSError,http.client.HTTPException) as exc:
                last=str(exc)
            finally:c.close()
            if attempt+1<attempts:time.sleep(0.5)
        raise ValueError('ACME_HTTP01_LOCAL_FAILED: '+last+'; '+str(WEBROOT)+
                         '; check Nginx routing and worker access (no CA request made)')
    finally:probe.unlink(missing_ok=True)


def migrate_acme_webroot(s):
    # acme.sh 3.1.6 renew() sources Le_Webroot from its saved domain.conf;
    # --renew --webroot does not override it. Update only the exact RFS-owned
    # legacy value, without sourcing shell code or forcing a new certificate.
    host=s['host']
    conf=acme_home()/(host+'_ecc')/(host+'.conf')
    if not conf.exists() and not conf.is_symlink():return
    require(not conf.is_symlink() and conf.is_file() and conf.stat().st_uid==0
            and not conf.stat().st_mode&0o022,'ACME_DOMAIN_CONFIG_UNSAFE')
    data=conf.read_bytes()
    previous=("Le_Webroot='"+str(LEGACY_WEBROOT)+"'").encode('ascii')
    current=("Le_Webroot='"+str(WEBROOT)+"'").encode('ascii')
    lines=data.splitlines(keepends=True)
    if previous==current:return
    found=[i for i,line in enumerate(lines) if line.rstrip(b'\r\n')==previous]
    if not found:return
    require(len(found)==1 and sum(line.startswith(b'Le_Webroot=') for line in lines)==1,
            'ACME_DOMAIN_WEBROOT_AMBIGUOUS')
    i=found[0]; lines[i]=current+lines[i][len(previous):]
    atomic(conf,b''.join(lines),0o600)
    print('ACME WEBROOT MIGRATION: PASS',flush=True)


def check_listeners(settings):
    ports={settings['port']}
    if settings['automatic']:ports.add(80)
    for port in sorted(ports):
        listeners=run('ss','-Hlnpt','sport = :'+str(port),capture=True).stdout
        for line in listeners.splitlines():
            owners=set(re.findall(r'\("([^"]+)",pid=',line))
            if owners!={'nginx'}:
                raise ValueError('TCP '+str(port)+' occupied: '+', '.join(sorted(owners) or ['unknown'])+
                                 (' / use an external certificate and a free HTTPS port' if port==80 else ''))


def configure(s, obtain=False):
    if s['enabled']:check_listeners(s)
    if obtain and s['automatic'] and not managed_acme(s):
        s=certificate_settings(s['host'],s['port'],True)
    old=config_snapshot()
    if s['enabled']: run('systemctl','is-active','--quiet','routerforge-monitor.service')
    ensure_dependencies(s['automatic'] and obtain)
    CONFIG.parent.mkdir(parents=True,exist_ok=True)
    try:
        if s['automatic'] and obtain:
            # Keep unrelated nginx virtual hosts untouched. Duplicate names are
            # a real conflict; use an existing certificate in that case.
            prepare_webroot()
            write_config(render(s,challenge_only=True).encode()); nginx_reload()
            verify_http01(s)
            issue(s)
        if s['enabled']:
            require(Path(s['cert']).is_file() and Path(s['key']).is_file(),'CERTIFICATE_NOT_FOUND')
        if managed_acme(s) and s['enabled']:prepare_webroot()
        write_config(render(s).encode()); nginx_reload()
        if managed_acme(s) and not obtain and s['enabled']:verify_http01(s)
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
    if host and port:
        try:check_listeners(dict(port=port,automatic=True))
        except ValueError as exc:
            if not str(exc).startswith('TCP 80 '):raise
            print(str(exc))
            print('Используй сертификат с внешним продлением и свободный порт HTTPS.' if ru else
                  'Use an externally renewed certificate on an available HTTPS port.')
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
    p=argparse.ArgumentParser();p.add_argument('action',choices=['status','enable','disable','settings','reconcile','renew']); a=p.parse_args()
    require(os.geteuid()==0,'ROOT_REQUIRED')
    if a.action=='status': status();return
    STATE.mkdir(parents=True,exist_ok=True,mode=0o700)
    require(not STATE.is_symlink() and STATE.stat().st_uid==0 and not STATE.stat().st_mode&0o077,'UNSAFE_HTTPS_STATE')
    with (STATE/'lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        old=read_state()
        if a.action=='renew':renew(old);return
        if a.action=='reconcile' and not old: return
        if a.action=='disable':
            if not old: print('HTTPS API: OFF');return
            configure(dict(old,enabled=False));return
        if a.action=='reconcile':
            if not reconcile_migration(old):configure(old)
            return
        if a.action=='enable' and old:
            print('HTTPS: https://'+old['host']+':'+str(old['port']))
            configure(dict(old,enabled=True),obtain=old['automatic']);return
        prompt()


if __name__=='__main__':
    try: main()
    except (ValueError,OSError,subprocess.CalledProcessError,EOFError) as e:
        print('HTTPS API: FAIL / '+str(e),file=sys.stderr);sys.exit(1)
