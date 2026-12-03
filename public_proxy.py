"""W4.6CD: structured, owned multi-vhost HTTP/TLS profiles. No shell inputs."""
import http.client
import ipaddress
import os
import re
import socket
import ssl
import stat
import subprocess
import time
from pathlib import Path
import proxy

need=proxy.need
Invalid=proxy.Invalid
ROOTS=proxy.CERT_ROOTS
CA_FILE="/etc/ssl/certs/ca-certificates.crt"
MAX_HOSTS=4
MAX_ROUTES=8

def keys(obj, required, optional=()):
    need(type(obj) is dict and set(required)<=set(obj)<=set(required)|set(optional),'INVALID_FIELDS')

def integer(v,lo,hi):
    need(type(v) is int and lo<=v<=hi,'INVALID_INTEGER');return v

def text(v,limit=253):
    need(type(v) is str and 0<len(v)<=limit,'INVALID_TEXT');return v

def boolean(v):
    need(type(v) is bool,'INVALID_BOOLEAN');return v

def address(v):
    try:
        v=text(v,64);need('%' not in v,'SCOPED_ADDRESS_UNSUPPORTED');a=ipaddress.ip_address(v)
        need(not (a.is_unspecified or a.is_multicast or a.is_link_local or (a.is_reserved and not a.is_loopback)) and not getattr(a,'ipv4_mapped',None),'UNSUPPORTED_BIND_ADDRESS')
        return str(a)
    except ValueError as e:
        if isinstance(e,Invalid):raise
        raise Invalid('INVALID_BIND_ADDRESS') from None

def listen_addr(bind,port):return ('['+bind+']' if ':' in bind else bind)+':'+str(port)

def material_path(v):
    v=proxy.safe_file(text(v,240));p=Path(v)
    need(any(r in p.parents for r in ROOTS),'TLS_PATH_UNSUPPORTED');return v

def normalize(spec):
    keys(spec,('name','bind','listen','redirectPort','hosts'))
    name=text(spec['name'],40);need(bool(re.fullmatch(r'[a-z][a-z0-9_-]{0,39}',name)),'INVALID_NAME')
    bind=address(spec['bind']);port=integer(spec['listen'],1,65535);redirect=spec['redirectPort']
    if redirect is not None:redirect=integer(redirect,1,65535);need(redirect!=port,'REDIRECT_PORT_COLLISION')
    hosts=spec['hosts'];need(type(hosts) is list and 1<=len(hosts)<=MAX_HOSTS,'HOST_LIMIT')
    out=[];domains=set();total=0;tls_mode=None
    for h in hosts:
        keys(h,('domain','certificate','key','routes'))
        domain=proxy.hostname(text(h['domain']));need(domain not in domains,'DUPLICATE_DOMAIN');domains.add(domain)
        cert,key=h['certificate'],h['key'];need((cert is None)==(key is None),'TLS_PAIR_REQUIRED')
        tls=cert is not None
        if tls:cert=material_path(cert);key=material_path(key);need(cert!=key,'TLS_PAIR_REQUIRED')
        if tls_mode is None:tls_mode=tls
        need(tls_mode==tls,'MIXED_TLS_LISTENER_UNSUPPORTED')
        rows=h['routes'];need(type(rows) is list and 1<=len(rows)<=MAX_ROUTES,'ROUTE_LIMIT');total+=len(rows);need(total<=MAX_ROUTES,'TOTAL_ROUTE_LIMIT')
        seen=set();routes=[]
        for r in rows:
            keys(r,('path','upstreamHost','upstreamPort','scheme','upstreamCA','upstreamName','websocket','connectTimeout','readTimeout','healthPath','expectedStatus'))
            path=text(r['path'],200);need(proxy.safe_route(path) and path.endswith('/') and path not in seen,'INVALID_OR_DUPLICATE_PREFIX');seen.add(path)
            ip=address(r['upstreamHost']);need(ipaddress.ip_address(ip).is_loopback,'FIXED_LOOPBACK_UPSTREAM_REQUIRED')
            up=integer(r['upstreamPort'],1,65535);need(up not in (port,redirect),'UPSTREAM_LISTENER_COLLISION')
            scheme=r['scheme'];need(scheme in ('http','https'),'INVALID_SCHEME')
            ca,sni=r['upstreamCA'],r['upstreamName']
            if scheme=='https':ca=material_path(ca);sni=proxy.hostname(text(sni))
            else:need(ca is None and sni is None,'UNEXPECTED_UPSTREAM_TLS')
            hp=text(r['healthPath'],200);need(proxy.safe_route(hp) and hp.startswith(path),'INVALID_HEALTH_PATH')
            routes.append({'path':path,'upstreamHost':ip,'upstreamPort':up,'scheme':scheme,'upstreamCA':ca,'upstreamName':sni,'websocket':boolean(r['websocket']),'connectTimeout':integer(r['connectTimeout'],1,10),'readTimeout':integer(r['readTimeout'],1,60),'healthPath':hp,'expectedStatus':integer(r['expectedStatus'],200,399)})
        for r in routes:
            # The health URI must actually select this route under longest-prefix matching.
            need(max((q['path'] for q in routes if r['healthPath'].startswith(q['path'])),key=len)==r['path'],'HEALTH_PATH_SHADOWED')
        out.append({'domain':domain,'certificate':cert,'key':key,'routes':sorted(routes,key=lambda r:r['path'])})
    need(redirect is None or tls_mode,'REDIRECT_REQUIRES_TLS')
    return {'name':name,'bind':bind,'listen':port,'redirectPort':redirect,'hosts':sorted(out,key=lambda h:h['domain'])}

def model(spec):return {'schemaVersion':2,'spec':normalize(spec),'enabled':True}

def is_v2(record):return bool(record and record.get('schemaVersion')==2)

def validate_record(record):
    keys(record,('schemaVersion','spec','enabled'));need(record['schemaVersion']==2 and normalize(record['spec'])==record['spec'] and type(record['enabled']) is bool,'INVALID_V2_RECORD')

def ports(record):
    if not record:return []
    s=record['spec'];return sorted({s['listen'],s['redirectPort']} if is_v2(record) and s['redirectPort'] is not None else {s['listen']})

def render(record,revision):
    validate_record(record)
    if not record['enabled']:return None
    s=record['spec'];bind=s['bind'];port=s['listen'];tls=bool(s['hosts'][0]['certificate']);addr=listen_addr(bind,port)
    var='$rfs_v2_'+__import__('hashlib').sha256(s['name'].encode()).hexdigest()[:20]+'_upgrade'
    head=['# RouterForge managed profile: '+s['name']+' / schema 2']
    if any(r['websocket'] for h in s['hosts'] for r in h['routes']):head+=['map $http_upgrade '+var+' {','    default upgrade;','    "" close;','}']
    head+=['server {','    listen '+addr+(' ssl' if tls else '')+' default_server;','    server_name _;']
    if tls:head+=['    ssl_reject_handshake on;','    ssl_protocols TLSv1.2 TLSv1.3;']
    head+=['    return 421;','}']
    for h in s['hosts']:
        domain=h['domain'];head+=['server {','    listen '+addr+(' ssl' if tls else '')+';','    server_name '+domain+';','    if ($host != '+domain+') { return 421; }']
        if tls:head+=['    ssl_certificate '+h['certificate']+';','    ssl_certificate_key '+h['key']+';','    ssl_protocols TLSv1.2 TLSv1.3;','    if ($ssl_server_name != '+domain+') { return 421; }']
        if not any(r['path']=='/' for r in h['routes']):head+=['    location / { return 404; }']
        for r in h['routes']:
            head+=['    location ^~ '+r['path']+' {','        proxy_pass '+r['scheme']+'://'+listen_addr(r['upstreamHost'],r['upstreamPort'])+';','        proxy_http_version 1.1;','        proxy_hide_header X-RouterForge-Revision;','        add_header X-RouterForge-Revision '+revision+' always;','        proxy_connect_timeout '+str(r['connectTimeout'])+'s;','        proxy_read_timeout '+str(r['readTimeout'])+'s;','        proxy_send_timeout '+str(r['readTimeout'])+'s;','        proxy_set_header Host '+domain+';','        proxy_set_header X-Real-IP $remote_addr;','        proxy_set_header X-Forwarded-For $remote_addr;','        proxy_set_header X-Forwarded-Proto $scheme;','        proxy_set_header Forwarded "";']
            if r['websocket']:head+=['        proxy_set_header Upgrade $http_upgrade;','        proxy_set_header Connection '+var+';']
            else:head+=['        proxy_set_header Connection "";']
            if r['scheme']=='https':head+=['        proxy_ssl_verify on;','        proxy_ssl_trusted_certificate '+r['upstreamCA']+';','        proxy_ssl_server_name on;','        proxy_ssl_name '+r['upstreamName']+';']
            head+=['    }']
        head+=['}']
    if s['redirectPort'] is not None:
        red=listen_addr(bind,s['redirectPort']);head+=['server {','    listen '+red+' default_server;','    server_name _;','    return 421;','}']
        for h in s['hosts']:
            d=h['domain'];dest='https://'+d+(':'+str(port) if port!=443 else '')
            head+=['server {','    listen '+red+';','    server_name '+d+';','    if ($host != '+d+') { return 421; }','    add_header X-RouterForge-Revision '+revision+' always;','    return 308 '+dest+'$request_uri;','}']
    return ('\n'.join(head)+'\n').encode()

def trust_directories(p):
    for q in p.parents:
        st=q.stat();need(stat.S_ISDIR(st.st_mode) and st.st_uid==0 and not st.st_mode&0o022,'UNSAFE_TLS_DIRECTORY')

def file_identity(value):
    p=Path(material_path(value));resolved=p.resolve(strict=True)
    need(any(r in resolved.parents for r in ROOTS),'TLS_RESOLVED_PATH_UNSUPPORTED')
    trust_directories(p);trust_directories(resolved)
    st=resolved.stat();need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and not st.st_mode&0o022 and 0<st.st_size<=1024*1024,'UNSAFE_TLS_FILE')
    return [str(resolved),st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns]

def materials(*records):
    result={}
    for record in records:
        if not is_v2(record) or not record['enabled']:continue
        validate_record(record)
        for h in record['spec']['hosts']:
            if h['certificate']:
                for path in (h['certificate'],h['key']):result[path]=file_identity(path)
                cert={'path':h['certificate']};proxy.cert_status(cert);need(cert.get('status')=='not_expired','CERTIFICATE_EXPIRED_OR_INVALID')
                result_check=proxy.command(['openssl','verify','-CAfile',CA_FILE,'-no-CApath','-purpose','sslserver','-verify_hostname',h['domain'],'-untrusted',h['certificate'],h['certificate']],10)
                need(result_check is not None and result_check.returncode==0,'CERTIFICATE_TRUST_OR_HOSTNAME_FAILED')
            for r in h['routes']:
                if r['upstreamCA']:result[r['upstreamCA']]=file_identity(r['upstreamCA'])
    return result

def verify_once(record,rev,strict,context=None):
    s=record['spec'];bind=s['bind'];port=s['listen'];tls=bool(s['hosts'][0]['certificate'])
    # Direct connection to selected local address; TLS uses exact hostname and
    # system trust. No DNS, environment proxy, or redirect following.
    for h in s['hosts']:
        for r in h['routes']:
            c=http.client.HTTPConnection(bind,port,timeout=2)
            try:
                if tls:
                    ctx=context or ssl.create_default_context(cafile=CA_FILE)
                    c.sock=ctx.wrap_socket(socket.create_connection((bind,port),timeout=2),server_hostname=h['domain'])
                c.request('GET',r['healthPath'],headers={'Host':h['domain'],'Connection':'close'})
                res=c.getresponse();ok=res.getheader('X-RouterForge-Revision')==rev and (not strict or res.status==r['expectedStatus'])
                if not ok:return False
            except (OSError,http.client.HTTPException,ValueError):return False
            finally:c.close()
        if s['redirectPort'] is not None:
            c=http.client.HTTPConnection(bind,s['redirectPort'],timeout=2)
            try:
                c.request('GET','/',headers={'Host':h['domain'],'Connection':'close'});res=c.getresponse()
                expected='https://'+h['domain']+(':'+str(port) if port!=443 else '')+'/'
                if res.status!=308 or res.getheader('Location')!=expected or res.getheader('X-RouterForge-Revision')!=rev:return False
            except (OSError,http.client.HTTPException):return False
            finally:c.close()
    return True
