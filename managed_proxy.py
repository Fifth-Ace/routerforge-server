"""W4.6B: explicit, exclusive-loopback Nginx profiles. No automatic import."""
import argparse
import difflib
import fnmatch
import hashlib
import http.client
import ipaddress
import json
import os
import re
import shutil
import signal
import socket
import stat
import subprocess
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
import proxy
import public_proxy as public

MAX_CONFIG=2*1024*1024
HEADER='X-RouterForge-Revision'
FIELDS=('name','domain','upstream_host','upstream_port','scheme','path','bind','listen','tls_cert','tls_key','upstream_ca','auth_file','websocket')
need=proxy.need
Invalid=proxy.Invalid

def encoded(v): return json.dumps(v,sort_keys=True,ensure_ascii=True,separators=(',',':')).encode()
def sha(data): return hashlib.sha256(data).hexdigest()
def profile_name(n):
    need(bool(re.fullmatch(r'[a-z][a-z0-9_-]{0,39}',n)), 'INVALID_NAME'); return n

def model(a):
    spec={k:getattr(a,k) for k in FIELDS}
    profile_name(spec['name']); proxy.preview(SimpleNamespace(**spec))
    need(spec['bind']=='127.0.0.1' and 1024<=spec['listen']<=65535,'MANAGED_LOOPBACK_HIGH_PORT_ONLY')
    need(not spec['tls_cert'] and not spec['tls_key'] and not spec['auth_file'],'MANAGED_HTTP_LISTENER_ONLY')
    need(ipaddress.ip_address(spec['upstream_host']).is_loopback if is_ip(spec['upstream_host']) else False,'MANAGED_LOOPBACK_UPSTREAM_ONLY')
    need(spec['upstream_port']!=spec['listen'],'UPSTREAM_LISTENER_COLLISION')
    need(proxy.safe_route(a.health_path) and a.health_path.startswith(spec['path']),'INVALID_HEALTH_PATH')
    need(200<=a.expected_status<=399,'INVALID_HEALTH_STATUS')
    return {'spec':spec,'healthPath':a.health_path,'expectedStatus':a.expected_status,'enabled':True}

def is_ip(s):
    try: ipaddress.ip_address(s); return True
    except ValueError: return False

def revision(record): return sha(encoded(record))
def render(record):
    if public.is_v2(record):return public.render(record,revision(record))
    if not record or not record['enabled']: return None
    a=SimpleNamespace(**record['spec']); config=proxy.preview(a)
    config=config.replace('# RouterForge Server preview only: ', '# RouterForge managed profile: ',1)
    anchor='        proxy_http_version 1.1;'
    need(config.count(anchor)==1,'RENDER_ANCHOR')
    return config.replace(anchor,anchor+'\n        proxy_hide_header '+HEADER+';\n        add_header '+HEADER+' '+revision(record)+' always;\n        proxy_connect_timeout 3s;\n        proxy_read_timeout 10s;\n        proxy_send_timeout 10s;',1).encode()

def trusted_directory(p, private=False):
    # Reject symlinked components, non-root ownership and writable parents.
    for q in (p,*p.parents):
        st=q.lstat();need(stat.S_ISDIR(st.st_mode) and st.st_uid==0 and not st.st_mode&0o022,'UNSAFE_DIRECTORY')
    if private: need(not p.stat().st_mode&0o077,'STATE_DIRECTORY_NOT_PRIVATE')

def read_file(p, limit=MAX_CONFIG, private=False):
    try: fd=os.open(str(p),os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    except FileNotFoundError: return None
    with os.fdopen(fd,'rb') as f:
        st=os.fstat(f.fileno());need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and not st.st_mode&0o022 and st.st_nlink==1,'UNSAFE_FILE')
        if private: need(not st.st_mode&0o077,'STATE_FILE_NOT_PRIVATE')
        b=f.read(limit+1);need(len(b)<=limit,'FILE_LIMIT');return b

def syncdir(p):
    fd=os.open(str(p),os.O_RDONLY|os.O_DIRECTORY);os.fsync(fd);os.close(fd)

def replace_file(p,data,mode,expected,private=False):
    need(read_file(p,private=private)==expected,'EXTERNAL_FILE_DRIFT')
    if data is None:
        if expected is not None: p.unlink();syncdir(p.parent)
        return
    fd,tmp=tempfile.mkstemp(prefix='.rfs-',dir=str(p.parent))
    try:
        with os.fdopen(fd,'wb') as f:
            os.fchmod(f.fileno(),mode);f.write(data);f.flush();os.fsync(f.fileno())
        need(read_file(p,private=private)==expected,'EXTERNAL_FILE_DRIFT')
        if expected is None:
            # Atomic no-clobber publication for new files.
            os.link(tmp,p);os.unlink(tmp)
        else: os.replace(tmp,p)
        syncdir(p.parent)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)


def decoded(b): return json.loads(b) if b is not None else None

def walk(nodes):
    for n in nodes:
        yield n
        if n.children is not None: yield from walk(n.children)

def listen_port(value):
    if value.startswith('unix:'): return None
    if value.isdigit(): return int(value)
    if ':' in value and value.rsplit(':',1)[1].isdigit(): return int(value.rsplit(':',1)[1])
    # Nginx listen address without port uses 80; refuse ambiguous grammar.
    if value=='*' or is_ip(value.strip('[]')): return 80
    raise Invalid('UNSUPPORTED_LISTEN_SYNTAX')

class Nginx:
    def __init__(self):
        self.base=Path('/etc/nginx');self.confdir=self.base/'conf.d';self.binary='/usr/sbin/nginx'
    def run(self,argv,timeout=20):
        r=proxy.command(argv,timeout);need(r is not None and r.returncode==0,'NGINX_OR_SYSTEM_COMMAND_FAILED');return r
    def identity(self):
        trusted_directory(self.confdir)
        need(self.base.resolve()==self.base and self.confdir.resolve()==self.confdir,'NONSTANDARD_CONFIG_PATH')
        v=self.run([self.binary,'-V']).stderr
        need('--conf-path=/etc/nginx/nginx.conf' in v,'NONSTANDARD_NGINX_DEFAULT_CONFIG')
        pid=int(self.run(['systemctl','show','nginx.service','--property=MainPID','--value']).stdout.strip())
        need(pid>1,'NGINX_NOT_ACTIVE')
        proc=Path('/proc')/str(pid)
        need((proc/'exe').resolve()==Path(self.binary).resolve(),'NGINX_MASTER_BINARY_MISMATCH')
        cmd=(proc/'cmdline').read_bytes().replace(b'\x00',b' ').strip()
        need(cmd in (b'nginx: master process /usr/sbin/nginx', b'nginx: master process /usr/sbin/nginx -g daemon on; master_process on;'),'NONSTANDARD_NGINX_MASTER_ARGS')
        start=(proc/'stat').read_text().rsplit(')',1)[1].split()[19]
        return [pid,start]
    def snapshot(self,target):
        identity=self.identity()
        scan=proxy.Inventory(self.base);nodes=scan.load(self.base/'nginx.conf');need(not scan.warnings,'INCOMPLETE_CONFIG_INVENTORY')
        root=self.base/'nginx.conf';need(root.resolve()==root,'NONSTANDARD_ROOT_CONFIG')
        hashes={};matches=[]
        for p in sorted(scan.files):
            b=p.read_bytes();need(len(b)<=MAX_CONFIG,'CONFIG_FILE_LIMIT')
            raw=proxy.parse(b.decode('utf-8'),str(p));hashes[str(p)]=sha(b)
            direct=[n for block in raw if block.words==['http'] and block.children is not None for n in block.children if n.words==['include',str(self.confdir/'*.conf')]] if p==root else []
            for n in walk(raw):
                if n.words[0]=='include' and len(n.words)==2:
                    pattern=n.words[1]; pattern=pattern if pattern.startswith('/') else str(self.base/pattern)
                    if fnmatch.fnmatchcase(str(target),pattern): matches.append(p==root and any(n is x for x in direct))
        need(matches==[True],'MANAGED_INCLUDE_CONTEXT_UNSUPPORTED')
        result=self.run([self.binary,'-T','-c',str(root)])
        need(len(result.stdout.encode())<=MAX_CONFIG*2 and '[warn]' not in result.stderr,'FULL_CONFIG_WARNING_OR_LIMIT')
        files=re.findall(r'^# configuration file (/.+):$',result.stdout,re.M)
        need(files and {str(Path(x).resolve()) for x in files}==set(hashes),'EFFECTIVE_FILE_SET_MISMATCH')
        # Only fingerprints and parsed safe data escape this method, not -T output.
        for p,h in hashes.items(): need(sha(Path(p).read_bytes())==h,'CONFIG_DRIFT_DURING_SCAN')
        ports=set()
        for n in walk(nodes):
            if n.source==str(target):continue
            if n.words[0]=='listen' and len(n.words)>1:
                port=listen_port(n.words[1]);
                if port is not None: ports.add(port)
        # Implicit HTTP server listen is port 80 (or 8000 for unprivileged).
        # Reserve both conservatively; never assume a free port from ss alone.
        for block in nodes:
            if block.words==['http'] and block.children is not None:
                for server in block.children:
                    if server.source!=str(target) and server.words==['server'] and server.children is not None and not any(x.words[0]=='listen' for x in server.children):ports.update((80,8000))
        hashes.pop(str(target),None)
        return {'identity':identity,'otherFiles':hashes,'ports':sorted(ports),'targetLoaded':str(target) in files,'dumpDigest':sha(result.stdout.encode())}
    def listeners(self,port):
        r=self.run(['ss','-H','-ltn']); out=[]
        for line in r.stdout.splitlines():
            parts=line.split();need(len(parts)>=5,'UNSUPPORTED_SS_OUTPUT')
            local=parts[3]
            if local.rsplit(':',1)[-1]==str(port):out.append(local)
        return sorted(out)
    def reload(self,identity):
        need(self.identity()==identity,'NGINX_MASTER_CHANGED')
        r=self.run([self.binary,'-t','-c',str(self.base/'nginx.conf')]);need('[warn]' not in r.stderr,'FULL_CONFIG_WARNING')
        need(self.identity()==identity,'NGINX_MASTER_CHANGED')
        os.kill(identity[0],signal.SIGHUP)
    def verify(self,record,port,strict=True):
        if public.is_v2(record):return self.verify_public(record,strict)
        # Only local listener and exact revision are verified. No redirects followed.
        end=time.monotonic()+15;matches=0
        while time.monotonic()<end:
            ok=False
            if not record or not record['enabled']:
                ok=not self.listeners(port)
            else:
                c=http.client.HTTPConnection('127.0.0.1',port,timeout=2)
                try:
                    c.request('GET',record['healthPath'],headers={'Host':record['spec']['domain'],'Connection':'close'})
                    r=c.getresponse()
                    ok=r.getheader(HEADER)==revision(record) and (not strict or r.status==record['expectedStatus'])
                except (OSError,http.client.HTTPException):pass
                finally:c.close()
            matches=matches+1 if ok else 0
            if matches>=3:return
            time.sleep(.25)
        raise Invalid('LIVE_REVISION_OR_HEALTH_NOT_CONFIRMED')
    def verify_public(self,record,strict=True):
        ports=public.ports(record);s=record['spec'];active=record['enabled'];end=time.monotonic()+25;matches=0
        while time.monotonic()<end:
            ok=all(self.listeners(p)==([public.listen_addr(s['bind'],p)] if active else []) for p in ports)
            if ok and active:ok=public.verify_once(record,revision(record),strict,getattr(self,'test_tls_context',None))
            matches=matches+1 if ok else 0
            if matches>=2:return
            time.sleep(.25)
        raise Invalid('LIVE_REVISION_OR_HEALTH_NOT_CONFIRMED')

class Manager:
    def __init__(self,nginx=None,root=None):
        self.nginx=nginx or Nginx();self.root=root or Path('/var/lib/routerforge-server/proxy-managed');self.journal=self.root/'pending.json'
    def paths(self,name):
        name=profile_name(name);return self.nginx.confdir/('rf-managed-'+name+'.conf'),self.root/(name+'.profile.json')
    def setup(self):
        need(os.name=='posix' and os.geteuid()==0,'ROOT_LINUX_REQUIRED')
        # Create only the RFS-owned state directory. No chmod on existing paths.
        self.root.parent.mkdir(mode=0o750,exist_ok=True)
        trusted_directory(self.root.parent)
        self.root.mkdir(mode=0o700,exist_ok=True);trusted_directory(self.root,True)
    @contextmanager
    def lock(self):
        import fcntl
        self.setup();fd=os.open(str(self.root/'lock'),os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
        try:
            s=os.fstat(fd);need(stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_nlink==1 and not s.st_mode&0o077,'UNSAFE_LOCK')
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB);yield
        finally:os.close(fd)
    def owned(self,name):
        conf,meta=self.paths(name);old=decoded(read_file(meta,private=True));raw=read_file(conf)
        need(old is None or old['spec']['name']==name,'PROFILE_NAME_MISMATCH')
        need(raw==render(old),'UNOWNED_FILE_OR_MANAGED_DRIFT')
        return old
    def plan(self,action,name,new=None):
        need(read_file(self.journal,private=True) is None,'RECOVERY_REQUIRED')
        old=self.owned(name);conf,meta=self.paths(name)
        if action=='upsert':
            need(new is not None and new['spec']['name']==name,'INVALID_PROFILE')
            if public.is_v2(new) and old is None:need(sum(1 for _ in self.root.glob('*.profile.json'))<64,'PROFILE_LIMIT')
            if old:
                need(public.is_v2(old)==public.is_v2(new),'MANAGED_SCHEMA_CHANGE_UNSUPPORTED')
                need(public.ports(old)==public.ports(new) and old['spec']['bind']==new['spec']['bind'] and old['spec']['listen']==new['spec']['listen'],'MANAGED_LISTENER_CHANGE_UNSUPPORTED')
                if public.is_v2(old):need(bool(old['spec']['hosts'][0]['certificate'])==bool(new['spec']['hosts'][0]['certificate']),'MANAGED_PROTOCOL_CHANGE_UNSUPPORTED')
        else:
            need(old is not None,'PROFILE_NOT_FOUND')
            new={**old,'enabled':False} if action=='disable' else None
        need(old!=new,'NO_CHANGE')
        current=new or old;port=current['spec']['listen'];ports=public.ports(current);snapshot=self.nginx.snapshot(conf)
        need(not set(ports)&set(snapshot['ports']),'CONFIGURED_PORT_CONFLICT')
        need(snapshot['targetLoaded']==bool(render(old)),'MANAGED_INCLUDE_NOT_EFFECTIVE')
        active=bool(render(old))
        for p in ports:
            listeners=self.nginx.listeners(p)
            need(listeners==([public.listen_addr(current['spec']['bind'],p)] if active else []),'LIVE_PORT_CONFLICT_OR_DRIFT')
        if active:self.nginx.verify(old,port,strict=False)
        candidate=render(new)
        materials=public.materials(old,new)
        if candidate:need(proxy.validate_candidate(candidate.decode())['state']=='pass','CANDIDATE_VALIDATION_FAILED')
        data={'name':name,'action':action,'old':old,'new':new,'baseline':snapshot,'port':port}
        if public.is_v2(current):data.update(ports=ports,materials=materials)
        return {**data,'token':sha(encoded(data)),'diff':''.join(difflib.unified_diff((render(old) or b'').decode().splitlines(True),(candidate or b'').decode().splitlines(True),fromfile='before',tofile='after'))}
    def check_context(self,j,target):
        now=self.nginx.snapshot(target);before=j['baseline']
        need(now['identity']==before['identity'] and now['otherFiles']==before['otherFiles'],'UNRELATED_CONFIG_OR_MASTER_DRIFT')
        if 'materials' in j:need(public.materials(j['old'],j['new'])==j['materials'],'TLS_MATERIAL_DRIFT')
        return now
    def rollback(self,j):
        conf,meta=self.paths(j['name']);old,new=j['old'],j['new']
        raw=read_file(conf);m=read_file(meta,private=True)
        oldmeta=encoded(old) if old else None;newmeta=encoded(new) if new else None
        need(raw in (render(old),render(new)) and m in (oldmeta,newmeta),'RECOVERY_EXTERNAL_DRIFT')
        # Restore owned file first, even if the candidate is syntactically invalid.
        if raw!=render(old):replace_file(conf,render(old),0o644,raw)
        if m!=oldmeta:replace_file(meta,oldmeta,0o600,m,True)
        now=self.check_context(j,conf);need(now['targetLoaded']==bool(render(old)),'ROLLBACK_INCLUDE_MISMATCH')
        if j.get('reloadAttempted'):
            self.nginx.reload(now['identity'])
        self.verify_target(old,j,strict=False)
        replace_file(self.journal,None,0o600,read_file(self.journal,private=True),True)
    def verify_target(self,record,j,strict=True):
        if record is None and 'ports' in j:
            # For absence after removing a multi-listener profile use the same
            # v2 verification path, with the original profile disabled.
            record={**(j['old'] or j['new']),'enabled':False}
        self.nginx.verify(record,j['port'],strict=strict)
    def require_mutation_ready(self):
        # Called under the managed proxy lock, including the direct CLI path.
        # Custom fixture roots never read production state.
        if self.root!=Path('/var/lib/routerforge-server/proxy-managed'):return
        import software_inventory as software
        try:
            software.update_allowed()
            last=software.last_operation(self)
            software.require(not last or last.get('state') not in ('pending','outcome_unknown','verification_failed'),'SOFTWARE_RECONCILIATION_REQUIRED')
        except (ValueError,OSError) as exc:
            raise Invalid(str(exc) if isinstance(exc,software.SoftwareError) else 'SOFTWARE_STATE_UNAVAILABLE') from None
    def apply(self,action,name,new,token):
        with self.lock():
            self.require_mutation_ready()
            j=self.plan(action,name,new);need(j['token']==token,'STALE_PLAN_TOKEN')
            conf,meta=self.paths(name);old,new=j['old'],j['new'];j.pop('diff');j['reloadAttempted']=False
            # Durable rollback journal, written before any Nginx mutation.
            replace_file(self.journal,encoded(j),0o600,None,True)
            try:
                replace_file(conf,render(new),0o644,render(old))
                now=self.check_context(j,conf);need(now['targetLoaded']==bool(render(new)),'CANDIDATE_INCLUDE_MISMATCH')
                need(read_file(conf)==render(new),'CANDIDATE_FILE_DRIFT')
                if render(old)!=render(new):
                    previous=encoded(j);j['reloadAttempted']=True
                    replace_file(self.journal,encoded(j),0o600,previous,True)
                    self.nginx.reload(now['identity'])
                self.verify_target(new,j)
                final=self.check_context(j,conf)
                need(final['targetLoaded']==bool(render(new)) and read_file(conf)==render(new),'POST_RELOAD_CONFIG_DRIFT')
                replace_file(meta,encoded(new) if new else None,0o600,encoded(old) if old else None,True)
                # Preserve a private record of the previous profile; never raw -T output.
                backup=self.root/('backup-'+str(time.time_ns())+'.json')
                replace_file(backup,encoded(j),0o600,None,True)
                replace_file(self.journal,None,0o600,encoded(j),True)
            except BaseException as e:
                reason=str(e) if isinstance(e,Invalid) else type(e).__name__
                try:self.rollback(j)
                except BaseException as recovery:
                    detail=str(recovery) if isinstance(recovery,Invalid) else type(recovery).__name__
                    raise Invalid('RECOVERY_REQUIRED / ROLLBACK_NOT_CONFIRMED / '+reason+' / '+detail) from None
                raise Invalid('APPLY_FAILED / ROLLBACK_CONFIRMED / '+reason) from None
    def recover(self):
        with self.lock():
            j=decoded(read_file(self.journal,private=True));need(j is not None,'NO_PENDING_RECOVERY');self.rollback(j)


def main(argv):
    p=argparse.ArgumentParser(description='RFS managed Nginx profiles (exclusive loopback only)')
    sub=p.add_subparsers(dest='operation',required=True)
    for verb in ('plan','apply'):
        q=sub.add_parser(verb);q.add_argument('action',choices=['upsert','disable','remove']);q.add_argument('--name',required=True)
        q.add_argument('--domain');q.add_argument('--upstream-host',default='127.0.0.1');q.add_argument('--upstream-port',type=int);q.add_argument('--listen',type=int);q.add_argument('--path',default='/');q.add_argument('--scheme',choices=['http','https'],default='http');q.add_argument('--upstream-ca');q.add_argument('--websocket',action='store_true');q.add_argument('--health-path',default='/');q.add_argument('--expected-status',type=int,default=200)
        if verb=='apply':q.add_argument('--token',required=True);q.add_argument('--confirm',action='store_true',required=True);q.add_argument('--ack-full-reload',action='store_true',required=True,help='acknowledge that reload uses ALL current disk configuration, including other pending edits')
    q=sub.add_parser('recover');q.add_argument('--confirm',action='store_true',required=True);q.add_argument('--ack-full-reload',action='store_true',required=True)
    sub.add_parser('list');sub.add_parser('wizard')
    a=p.parse_args(argv)
    try:
        need(os.name=='posix' and os.geteuid()==0,'ROOT_LINUX_REQUIRED');m=Manager()
        if a.operation=='recover':
            journal=decoded(read_file(m.journal,private=True));need(not journal or 'ports' not in journal,'V2_RECOVERY_USE_RPC');m.recover();print('STATE: PASS / RECOVERY CONFIRMED');return 0
        interactive=a.operation=='wizard'
        if interactive:
            en=os.getenv('RFS_LANG')=='en'
            def ask(ru,english,default=None):
                value=input((english if en else ru)+(f' [{default}]' if default is not None else '')+': ').strip()
                return value or default or ''
            action=ask('Действие (upsert/disable/remove, пусто — выход)','Action (upsert/disable/remove, empty = exit)')
            if not action:return 0
            need(action in ('upsert','disable','remove'),'INVALID_ACTION')
            argv=['plan',action,'--name='+ask('Имя профиля','Profile name')]
            if action=='upsert':
                argv+=['--domain='+ask('Домен','Domain'), '--listen='+ask('Выделенный loopback-порт','Exclusive loopback port','18081'), '--upstream-host='+ask('Локальный IP upstream','Loopback upstream IP','127.0.0.1'), '--upstream-port='+ask('Порт upstream','Upstream port'), '--path='+ask('Префикс пути','Path prefix','/'), '--health-path='+ask('Безопасный GET health-check','Safe GET health-check path','/'), '--expected-status='+ask('Ожидаемый HTTP-код','Expected HTTP status','200')]
                if ask('WebSocket (y/n)','WebSocket (y/n)','n')=='y':argv+=['--websocket']
            a=p.parse_args(argv)

        if a.operation=='list':
            if m.root.exists():
                trusted_directory(m.root,True)
                for f in sorted(m.root.glob('*.profile.json')):
                    n=f.name[:-13];r=m.owned(n);domains=','.join(h['domain'] for h in r['spec']['hosts']) if public.is_v2(r) else r['spec']['domain'];print(n, 'enabled' if r['enabled'] else 'disabled',domains,r['spec']['listen'])
                if read_file(m.journal,private=True):print('RECOVERY_REQUIRED')
            print('CONFIG / SERVICES: UNTOUCHED');return 0
        name=profile_name(a.name);new=None
        if a.action=='upsert':
            need(a.domain and a.upstream_port and a.listen,'MISSING_UPSERT_ARGUMENTS')
            a.bind='127.0.0.1';a.tls_cert=a.tls_key=a.auth_file=None;new=model(a)
        if a.operation=='plan':
            if m.root.exists():trusted_directory(m.root,True)
            j=m.plan(a.action,name,new);print(j['diff'],end='');print('PLAN_TOKEN: '+j['token']);print('FULL RELOAD USES ALL CURRENT DISK CONFIG / RUNNING CONFIG NOT CONFIRMED');print('NO MANAGED CONFIG WRITES / NO RELOAD')
            if not interactive:return 0
            if ask('Для применения и полной перезагрузки конфигурации введите APPLY','Type APPLY to apply and reload the entire disk configuration')!='APPLY':print('CANCELLED');return 0
            a.token=j['token']
        def interrupted(signum,frame): raise KeyboardInterrupt()
        need(not public.is_v2(m.owned(name)),'V2_APPLY_USE_RPC')
        previous=signal.signal(signal.SIGTERM,interrupted)
        try:m.apply(a.action,name,new,a.token)
        finally:signal.signal(signal.SIGTERM,previous)
        print('STATE: PASS / MANAGED PROFILE / LIVE VERIFIED');return 0
    except (Invalid,OSError,ValueError,KeyError,TypeError,KeyboardInterrupt,EOFError) as e:
        print('STATE: FAIL / '+(str(e) if isinstance(e,Invalid) else 'MANAGED_OPERATION_FAILED'),file=__import__('sys').stderr);return 1
