#!/usr/bin/env python3
"""W4.6A: bounded local inventory and Nginx candidate preview, never deploy."""
import argparse
import glob
import hashlib
import ipaddress
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

MAX_FILES = 128
MAX_BYTES = 2 * 1024 * 1024
MAX_NODES = 20000
CERT_ROOTS = (Path('/etc/ssl'), Path('/etc/nginx'), Path('/etc/letsencrypt'), Path('/root/cert'))


class Invalid(ValueError):
    pass


def need(ok, message):
    if not ok:
        raise Invalid(message)


def clean(value, limit=240):
    return value[:limit] if len(value) <= limit and all(32 <= ord(c) < 127 for c in value) else '[unsupported]'


def hostname(value):
    value = value.lower()
    need(len(value) <= 253 and '.' in value and all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', x) for x in value.split('.')), 'INVALID_DOMAIN')
    return value


def host(value):
    need('%' not in value, 'SCOPED_ADDRESS_UNSUPPORTED')
    try:
        ip = ipaddress.ip_address(value)
        return str(ip)
    except ValueError:
        if re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?', value):
            return value.lower()
        return hostname(value)


def safe_route(value):
    return bool(re.fullmatch(r'/[A-Za-z0-9._~/-]{0,199}', value) and '//' not in value and not any(x in ('.','..') for x in value.split('/')))


def safe_file(value):
    need(bool(re.fullmatch(r'/[A-Za-z0-9._/-]{1,239}', value)) and '//' not in value and not any(x in ('.','..') for x in value.split('/')), 'INVALID_FILE_PATH')
    return value


def endpoint(value):
    """Never return credentials, query strings, variables or arbitrary directive text."""
    try:
        u = urlsplit(value)
        need(u.scheme in ('http','https') and u.hostname and not u.username and not u.password and not u.query and not u.fragment, 'UNSUPPORTED')
        h = host(u.hostname)
        p = u.port
        if ':' in h:
            h = '['+h+']'
        return u.scheme+'://'+h+(':'+str(p) if p else '')
    except (ValueError, Invalid):
        return '[dynamic or unsupported]'


def lex(text):
    """Small conservative lexer: quoting, comments, escaped chars and block delimiters.
    Braces in unquoted ${variable} are tokens; unsupported syntax is not guessed.
    """
    out = []
    word = ''
    have = False
    quote = None
    i = 0
    def flush():
        nonlocal word, have
        if have:
            out.append(('word', word))
        word, have = '', False
    while i < len(text):
        c = text[i]
        if c == '\\':
            need(i+1 < len(text), 'UNTERMINATED_ESCAPE')
            word += c+text[i+1]; have = True; i += 2; continue
        if quote:
            if c == quote:
                quote = None
            else:
                word += c
            i += 1; continue
        if c in ('"', "'"):
            quote = c; have = True
        elif c == '#':
            flush()
            j = text.find('\n', i)
            if j < 0: break
            i = j; continue
        elif c == '$' and text[i:i+2] == '${':
            j = text.find('}', i+2)
            need(j >= 0, 'UNTERMINATED_VARIABLE')
            word += text[i:j+1]; have = True; i = j+1; continue
        elif c in '{};':
            flush(); out.append((c,c))
        elif c.isspace():
            flush()
        else:
            word += c; have = True
        need(len(out) <= MAX_NODES*8, 'TOKEN_LIMIT')
        i += 1
    need(not quote, 'UNTERMINATED_QUOTE')
    flush()
    return out


@dataclass
class Node:
    words: list
    children: object
    source: str


def parse(text, source):
    tokens = lex(text)
    i = 0
    count = 0
    def level(depth=0):
        nonlocal i,count
        need(depth <= 32, 'NESTING_LIMIT')
        nodes, words = [], []
        while i < len(tokens):
            kind, value = tokens[i]; i += 1
            if kind == 'word':
                words.append(value)
            elif kind in (';', '{'):
                need(words, 'EMPTY_DIRECTIVE')
                count += 1; need(count <= MAX_NODES, 'DIRECTIVE_LIMIT')
                w, words = words, []
                nodes.append(Node(w,level(depth+1) if kind=='{' else None,source))
            else:
                need(depth and not words, 'UNEXPECTED_CLOSING_BRACE')
                return nodes
        need(depth == 0 and not words, 'UNTERMINATED_DIRECTIVE')
        return nodes
    return level()


class Inventory:
    def __init__(self, base):
        self.base = Path(base).resolve()
        self.files = set()
        self.total = 0
        self.count = 0
        self.warnings = []

    def warn(self, code, source):
        item = {'code':code,'source':clean(source)}
        if item not in self.warnings and len(self.warnings)<128:
            self.warnings.append(item)

    def load(self, file, chain=()):
        source = str(file)
        try:
            path = Path(file).resolve(strict=True)
            need(self.base in path.parents, 'OUTSIDE_CONFIG_ROOT')
            need(path not in chain and len(chain)<16, 'INCLUDE_CYCLE_OR_DEPTH')
            need(len(self.files)<MAX_FILES or path in self.files, 'FILE_LIMIT')
            need(stat.S_ISREG(path.stat().st_mode), 'NOT_REGULAR_FILE')
            with path.open('rb') as f:
                data = f.read(MAX_BYTES+1)
            self.total += len(data); need(self.total <= MAX_BYTES, 'BYTE_LIMIT')
            self.files.add(path)
            nodes = parse(data.decode('utf-8'),str(path))
            return self.expand(nodes,chain+(path,))
        except (OSError, UnicodeError, Invalid, RuntimeError) as e:
            self.warn(str(e) if isinstance(e,Invalid) else 'CONFIG_UNAVAILABLE',source)
            return []

    def expand(self,nodes,chain):
        result=[]
        for n in nodes:
            self.count += 1
            if self.count > MAX_NODES:
                self.warn('EXPANDED_DIRECTIVE_LIMIT',n.source); break
            if n.words[0]=='include':
                if n.children is not None or len(n.words)!=2 or not re.fullmatch(r'[A-Za-z0-9_./*?\[\]-]+',n.words[1]) or '**' in n.words[1]:
                    self.warn('UNSUPPORTED_INCLUDE',n.source); continue
                pattern=Path(n.words[1]); pattern=pattern if pattern.is_absolute() else self.base/pattern
                # Reject external patterns before enumeration, including parent traversal.
                if self.base not in pattern.parents or '..' in pattern.parts:
                    self.warn('OUTSIDE_CONFIG_ROOT',n.source); continue
                # Limit glob enumeration; symlinks are checked again by load().
                matches=[]
                for item in glob.iglob(str(pattern)):
                    matches.append(item)
                    if len(matches)>MAX_FILES: break
                if len(matches)>MAX_FILES:
                    self.warn('INCLUDE_MATCH_LIMIT',n.source); continue
                if not matches and not glob.has_magic(str(pattern)):
                    self.warn('INCLUDE_NOT_FOUND',n.source)
                for match in sorted(matches): result.extend(self.load(match,chain))
            else:
                children=self.expand(n.children,chain) if n.children is not None else None
                result.append(Node(n.words,children,n.source))
        return result

    def scan(self):
        nodes=self.load(self.base/'nginx.conf')
        servers=[]
        for block in nodes:
            if block.words not in (['http'],['stream']) or block.children is None: continue
            for s in block.children:
                if s.words!=['server'] or s.children is None: continue
                names=[]; listens=[]; routes=[]; certs=[]
                for n in s.children:
                    directive,*args=n.words
                    if directive=='server_name':
                        names.extend(x if re.fullmatch(r'[A-Za-z0-9.*_-]{1,253}',x) else '[dynamic or unsupported]' for x in args)
                    elif directive=='listen' and args:
                        addr=args[0]
                        listens.append({'address':addr if re.fullmatch(r'[A-Za-z0-9.:[\]*_-]{1,100}',addr) else '[unsupported]','tls':'ssl' in args,'default':'default_server' in args})
                    elif directive=='ssl_certificate' and len(args)==1:
                        value=args[0]
                        try: certs.append({'path':safe_file(value)})
                        except Invalid: certs.append({'path':'[dynamic or unsupported]'})
                    elif directive=='location' and n.children is not None:
                        path=args[-1] if args else ''
                        visible=safe_route(path) or bool(re.fullmatch(r'@[A-Za-z0-9_-]{1,80}',path)) or (len(args)==2 and args[0] in ('~','~*') and bool(re.fullmatch(r'\^?/[A-Za-z0-9._~/*+?()|^$-]{0,199}',path)))
                        routes.append({'path':path if visible else '[dynamic or unsupported]','modifier':args[0] if len(args)==2 and args[0] in ('=','^~','~','~*') else '', 'upstreams':[endpoint(x.words[1]) for x in n.children if x.words[0]=='proxy_pass' and len(x.words)==2]})
                    elif directive=='proxy_pass' and block.words==['stream'] and len(args)==1:
                        routes.append({'path':'TCP/UDP','upstreams':[clean(args[0]) if re.fullmatch(r'[A-Za-z0-9.:[\]_-]{1,253}',args[0]) else '[dynamic or unsupported]']})
                if len(servers)>=256:
                    self.warn('SERVER_LIMIT',s.source); break
                if len(names)>64 or len(listens)>64 or len(routes)>64 or len(certs)>16:
                    self.warn('SERVER_DETAIL_LIMIT',s.source)
                names,listens,routes,certs=names[:64],listens[:64],routes[:64],certs[:16]
                servers.append({'context':block.words[0],'source':clean(s.source),'names':names,'listen':listens,'routes':routes,'certificates':certs})
        return {'configRoot':str(self.base),'state':'partial' if self.warnings else 'parsed','files':len(self.files),'warnings':self.warnings,'servers':servers,'effectiveConfigConfirmed':False}


def command(argv,timeout=8):
    try:
        return subprocess.run(argv,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=timeout,encoding='utf-8',errors='replace',env={**os.environ,'LC_ALL':'C'})
    except (OSError,subprocess.TimeoutExpired): return None


def cert_status(entry):
    # Inspect only public PEM certificate chains; never pass arbitrary paths to openssl.
    try:
        p=Path(entry['path']).resolve(strict=True)
        need(any(r in p.parents for r in CERT_ROOTS),'CERT_PATH_UNSUPPORTED')
        fd=os.open(str(p),os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,'rb') as f:
            st=os.fstat(f.fileno())
            need(stat.S_ISREG(st.st_mode) and st.st_size<=1024*1024,'CERT_SIZE_OR_TYPE_UNSUPPORTED')
            data=f.read(1024*1024+1)
        need(len(data)<=1024*1024,'CERT_SIZE_LIMIT')
        inside=False;count=0;has_body=False
        for line in data.splitlines():
            line=line.strip()
            if not line:continue
            if line==b'-----BEGIN CERTIFICATE-----' and not inside:inside=True;has_body=False
            elif line==b'-----END CERTIFICATE-----' and inside and has_body:inside=False;count+=1
            elif inside and re.fullmatch(rb'[A-Za-z0-9+/=]+',line):has_body=True
            else:raise Invalid('PUBLIC_CERTIFICATE_PEM_REQUIRED')
        need(count>0 and not inside,'PUBLIC_CERTIFICATE_PEM_REQUIRED')
        openssl=shutil.which('openssl');need(openssl,'OPENSSL_UNAVAILABLE')
        def check(*args):
            try:return subprocess.run([openssl,'x509','-noout',*args],input=data,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=8)
            except (OSError,subprocess.TimeoutExpired):return None
        result=check('-startdate','-enddate','-fingerprint','-sha256')
        need(result is not None and result.returncode==0,'CERT_PARSE_FAILED')
        values={}
        for line in result.stdout.decode('ascii',errors='replace').splitlines():
            key,sep,value=line.partition('=')
            if sep and key in ('notBefore','notAfter','sha256 Fingerprint','SHA256 Fingerprint'):values[key]=clean(value)
        expiry=check('-checkend','0')
        entry.update({'status':'not_expired' if expiry and expiry.returncode==0 else 'expired_or_unknown','details':values,'chainVerified':False})
    except (OSError,Invalid,RuntimeError,AttributeError) as e:
        entry['status']=str(e) if isinstance(e,Invalid) else 'unavailable'


def inventory():
    doc=Inventory('/etc/nginx').scan()
    services={}
    for name in ('nginx','caddy','haproxy'):
        binary=shutil.which(name)
        active=command(['systemctl','is-active',name+'.service'])
        state=active.stdout.strip() if active else 'unknown'
        services[name]={'binaryPresent':bool(binary),'serviceState':state if state in ('active','inactive','failed','activating','deactivating') else 'unknown'}
    checked={}
    for s in doc['servers']:
        for cert in s['certificates']:
            path=cert['path']
            if path not in checked:
                if len(checked)>=32:
                    cert['status']='CERT_INSPECTION_LIMIT'; continue
                cert_status(cert); checked[path]=dict(cert)
            else: cert.update(checked[path])
    result=command(['ss','-H','-ltn'])
    listeners=[]
    if result and result.returncode==0:
        for line in result.stdout.splitlines()[:2048]:
            parts=line.split()
            if len(parts)>=5: listeners.append(clean(parts[3]))
    return {'schemaVersion':1,'mode':'read_only_disk_inventory','services':services,'tcpListeners':listeners,'listenersAvailable':bool(result and result.returncode==0),'nginx':doc,'caveats':['static disk configuration, not running configuration','only /etc/nginx includes; nested locations, inherited directives and complex syntax may be incomplete','certificate dates do not verify hostname or trust chain','Caddy and HAProxy detection only']}


def preview(a):
    need(bool(re.fullmatch(r'[a-z][a-z0-9_-]{0,39}',a.name)), 'INVALID_NAME')
    domain=hostname(a.domain)
    need(safe_route(a.path),'INVALID_PATH')
    need(a.path=='/' or a.path.endswith('/'),'PREFIX_MUST_END_WITH_SLASH')
    h=host(a.upstream_host)
    need(1<=a.upstream_port<=65535 and 1<=a.listen<=65535,'INVALID_PORT')
    need('%' not in a.bind,'SCOPED_ADDRESS_UNSUPPORTED')
    try: bind=str(ipaddress.ip_address(a.bind))
    except ValueError: raise Invalid('INVALID_BIND_ADDRESS')
    need(bool(a.tls_cert)==bool(a.tls_key),'TLS_CERT_AND_KEY_REQUIRED')
    tls=bool(a.tls_cert)
    need(not a.auth_file or tls,'BASIC_AUTH_REQUIRES_TLS')
    need(a.scheme=='http' or bool(a.upstream_ca),'HTTPS_UPSTREAM_CA_REQUIRED')
    need(a.scheme=='https' or not a.upstream_ca,'UNEXPECTED_UPSTREAM_CA')
    for p in (a.tls_cert,a.tls_key,a.auth_file,a.upstream_ca):
        if p: safe_file(p)
    address=('[%s]'%bind if ':' in bind else bind)+':'+str(a.listen)
    upstream=('[%s]'%h if ':' in h else h)+':'+str(a.upstream_port)
    config=['# RouterForge Server preview only: '+a.name]
    var='$rfs_'+a.name.replace('-','_')+'_upgrade'
    if a.websocket:
        config+=['map $http_upgrade '+var+' {','    default upgrade;','    "" close;','}']
    config+=['server {','    listen '+address+(' ssl' if tls else '')+';','    server_name '+domain+';']
    if tls: config+=['    ssl_certificate '+a.tls_cert+';','    ssl_certificate_key '+a.tls_key+';','    ssl_protocols TLSv1.2 TLSv1.3;']
    # Explicit exact Host match prevents this candidate acting as a catch-all
    # if it later happens to be the default vhost. Preview is never installed.
    config+=['    if ($host != '+domain+') { return 421; }']
    if a.path!='/': config+=['    location / { return 404; }']
    config+=['    location ^~ '+a.path+' {','        proxy_pass '+a.scheme+'://'+upstream+';','        proxy_http_version 1.1;','        proxy_set_header Host '+domain+';','        proxy_set_header X-Real-IP $remote_addr;','        proxy_set_header X-Forwarded-For $remote_addr;','        proxy_set_header X-Forwarded-Proto $scheme;','        proxy_set_header Forwarded "";']
    if a.websocket: config+=['        proxy_set_header Upgrade $http_upgrade;','        proxy_set_header Connection '+var+';']
    else: config+=['        proxy_set_header Connection "";']
    if a.scheme=='https':
        config+=['        proxy_ssl_verify on;','        proxy_ssl_trusted_certificate '+a.upstream_ca+';','        proxy_ssl_server_name on;','        proxy_ssl_name '+h+';']
    if a.auth_file: config+=['        auth_basic "Restricted";','        auth_basic_user_file '+a.auth_file+';']
    config+=['    }','}']
    return '\n'.join(config)+'\n'



def assess_candidate(a, doc):
    domain=hostname(a.domain)
    observed=[]
    uncertain=False
    for s in doc['servers']:
        if s['context']!='http': continue
        for name in s['names']:
            name=name.lower()
            if name==domain or (name.startswith('*.') and domain.endswith(name[1:])) or (name.startswith('.') and (domain==name[1:] or domain.endswith(name))) or (name.endswith('.*') and domain.startswith(name[:-1])):
                observed.append({'source':s['source'],'name':name})
            if name=='[dynamic or unsupported]': uncertain=True
    return {'diskInventoryState':doc['state'],'observedNameOverlaps':observed[:64],
            'unsupportedNamesPresent':uncertain,'authoritativeConflictCheck':False,
            'note':'Disk-only advisory across all ports. No absence-of-conflict guarantee.'}

def validate_candidate(config):
    nginx=shutil.which('nginx')
    if not nginx: return {'state':'unavailable','reason':'NGINX_NOT_INSTALLED'}
    # Windows local tests do not invoke system nginx. On Linux this creates only
    # ephemeral files under a private temp directory; never changes /etc/nginx.
    with tempfile.TemporaryDirectory(prefix='rfs-proxy-preview-') as td:
        p=Path(td)
        need(bool(re.fullmatch(r'/[A-Za-z0-9._/-]+',td)),'UNSAFE_TEMP_PATH')
        for name in ('body','proxy','fastcgi','uwsgi','scgi'): (p/name).mkdir()
        (p/'candidate.conf').write_text(config,encoding='utf-8')
        (p/'nginx.conf').write_text('error_log stderr;\npid '+td+'/nginx.pid;\nevents {}\nhttp {\naccess_log off;\n'+''.join(k+'_temp_path '+td+'/'+v+';\n' for k,v in [('client_body','body'),('proxy','proxy'),('fastcgi','fastcgi'),('uwsgi','uwsgi'),('scgi','scgi')])+'include '+td+'/candidate.conf;\n}\n',encoding='utf-8')
        r=command([nginx,'-t','-p',td+'/', '-c',str(p/'nginx.conf')],20)
        return {'state':'pass' if r and r.returncode==0 else 'fail','scope':'isolated_candidate_only','liveConfigValidated':False,'reason':'OK' if r and r.returncode==0 else 'NGINX_VALIDATION_FAILED_OR_TIMEOUT'}


def preview_args(p):
    p.add_argument('--name',required=True);p.add_argument('--domain',required=True)
    p.add_argument('--upstream-host',required=True);p.add_argument('--upstream-port',type=int,required=True)
    p.add_argument('--scheme',choices=('http','https'),default='http');p.add_argument('--path',default='/')
    p.add_argument('--bind',default='127.0.0.1');p.add_argument('--listen',type=int,default=8080)
    p.add_argument('--tls-cert');p.add_argument('--tls-key');p.add_argument('--upstream-ca');p.add_argument('--auth-file')
    p.add_argument('--websocket',action='store_true');p.add_argument('--json',action='store_true')


def wizard():
    en=os.getenv('RFS_LANG')=='en'
    def ask(ru,en_text,default=None):
        v=input((en_text if en else ru)+(f' [{default}]' if default is not None else '')+': ').strip()
        return v or default or ''
    name=ask('Имя профиля','Profile name','example')
    domain=ask('Домен','Domain')
    upstream=ask('Upstream host','Upstream host','127.0.0.1')
    port=ask('Upstream порт','Upstream port','8080')
    path=ask('Префикс пути','Path prefix','/')
    bind=ask('Адрес прослушивания','Bind address','127.0.0.1')
    listen=ask('Порт прослушивания','Listen port','8081')
    scheme=ask('Протокол upstream (http/https)','Upstream scheme (http/https)','http')
    args=['preview','--name='+name,'--domain='+domain,'--upstream-host='+upstream,'--upstream-port='+port,'--path='+path,'--bind='+bind,'--listen='+listen,'--scheme='+scheme]
    if scheme=='https': args+=['--upstream-ca='+ask('CA upstream (путь)','Upstream CA path','/etc/ssl/certs/ca-certificates.crt')]
    if ask('WebSocket (y/n)','WebSocket (y/n)','n').lower()=='y': args+=['--websocket']
    if ask('Существующий TLS (y/n)','Existing TLS (y/n)','n').lower()=='y':
        args+=['--tls-cert='+ask('Путь сертификата','Certificate path'),'--tls-key='+ask('Путь ключа (не содержимое)','Key path (not contents)')]
        auth=ask('Файл basic auth (пусто — нет)','Basic auth file (empty = none)')
        if auth: args+=['--auth-file='+auth]
    if ask('Проверить синтаксис в изоляции (y/n)','Validate syntax in isolation (y/n)','n').lower()=='y': args[0]='validate-preview'
    return main(args)


def main(argv=None):
    if argv is None: argv=sys.argv[1:]
    if argv and argv[0]=='rpc':
        import proxy_rpc
        return proxy_rpc.main(argv[1:])
    if argv and argv[0]=='managed':
        import managed_proxy
        return managed_proxy.main(argv[1:])
    p=argparse.ArgumentParser(description='RFS reverse proxy / inventory, preview, managed profiles (managed --help)')
    sub=p.add_subparsers(dest='action',required=True)
    inv=sub.add_parser('inventory');inv.add_argument('--json',action='store_true')
    for name in ('preview','validate-preview'): preview_args(sub.add_parser(name))
    sub.add_parser('wizard')
    a=p.parse_args(argv)
    try:
        if a.action=='wizard': return wizard()
        if a.action=='inventory':
            d=inventory()
            if a.json: print(json.dumps(d,ensure_ascii=False,indent=2))
            else:
                en=os.getenv('RFS_LANG')=='en'
                print('=== REVERSE PROXY / READ ONLY ===')
                for name,row in d['services'].items(): print(f"{name}: binary={row['binaryPresent']} service={row['serviceState']}")
                print(('TCP listeners: ' if en else 'TCP слушатели: ')+', '.join(d['tcpListeners']))
                print('NGINX DISK INVENTORY: '+d['nginx']['state']+' / files='+str(d['nginx']['files']))
                for s in d['nginx']['servers']:
                    print('\n  '+s['context'].upper()+' / '+(', '.join(s['names']) or '—'))
                    print('    '+('Source' if en else 'Файл')+': '+s['source'])
                    print('    '+('Listen' if en else 'Слушает')+': '+(', '.join(x['address']+(' TLS' if x['tls'] else '')+(' default' if x['default'] else '') for x in s['listen']) or '—'))
                    for route in s['routes']:
                        print('    '+(route['modifier']+' ' if route.get('modifier') else '')+route['path']+' → '+(', '.join(route['upstreams']) or '—'))
                    for cert in s['certificates']:
                        print('    TLS: '+cert['path']+' / '+cert.get('status','unknown')+' / '+cert.get('details',{}).get('notAfter','—'))
                for warning in d['nginx']['warnings']: print('WARNING: '+json.dumps(warning,ensure_ascii=False))
                print('RUNNING CONFIG / TLS CHAIN: NOT VERIFIED\nCONFIG / SERVICES: UNTOUCHED')
            return 0
        config=preview(a)
        result={'mode':'preview_only','sha256':hashlib.sha256(config.encode()).hexdigest(),'config':config,'validation':{'state':'not_run'},'applied':False,'advisory':assess_candidate(a,Inventory('/etc/nginx').scan())}
        if a.action=='validate-preview': result['validation']=validate_candidate(config)
        if a.json: print(json.dumps(result,ensure_ascii=False,indent=2))
        else:
            print('=== NGINX / PREVIEW ONLY ===\n'+config,end='')
            print('SHA256: '+result['sha256'])
            print('VALIDATION: '+result['validation']['state'])
            print('DISK NAME OVERLAPS: '+str(len(result['advisory']['observedNameOverlaps'])))
            for overlap in result['advisory']['observedNameOverlaps']: print('WARNING: '+json.dumps(overlap,ensure_ascii=False))
            print('CONFLICT CHECK: ADVISORY ONLY / '+result['advisory']['diskInventoryState'])
            print('LIVE CONFIG / RELOAD / FIREWALL: UNTOUCHED')
        return 0 if a.action=='preview' or result['validation']['state']=='pass' else 1
    except (Invalid,EOFError,KeyboardInterrupt) as e:
        print('STATE: FAIL / '+(str(e) if isinstance(e,Invalid) else 'CANCELLED'),file=sys.stderr)
        return 2


if __name__=='__main__': sys.exit(main())
