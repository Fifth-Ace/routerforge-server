"""Bounded local inventory. No network, arbitrary commands, configuration or package writes."""
import os,re,selectors,subprocess,time,stat,json
from pathlib import Path
from datetime import datetime,timezone

# Curated aliases are evidence, not a claim about a project's install method.
APPS={
 '3x-ui':('3x-ui','x-ui'), 'LucX-UI':('lucx-ui','lucx','lucx-country-reapply'), 'MTProxyL':('mtproxyl','mtproxy-l','mtproxyl-zapret2'), 'MTProxyMax':('mtproxymax','mtproxy-max'),
 'rkn-guard':('rkn-guard','rknguard'), 'Telemt':('telemt',), 'Xray':('xray',), 'sing-box':('sing-box',),
 'Hysteria 2':('hysteria','hysteria2'), 'Nginx':('nginx','nginx-core','nginx-full'), 'Caddy':('caddy',),
 'HAProxy':('haproxy',), 'Docker':('docker','docker-ce','docker.io'), 'AmneziaWG':('amneziawg','awg-quick'),
 'WireGuard':('wireguard','wireguard-tools','wg-quick'), 'nfqws2 / Zapret2':('nfqws2','zapret2','zapret'),
 'Restic':('restic',), 'Fail2ban':('fail2ban',), 'CrowdSec':('crowdsec',), 'Forgejo':('forgejo',), 'RouterForge Server':('routerforge-monitor','routerforge-server')}
BIN={'systemctl':'/usr/bin/systemctl','dpkg-query':'/usr/bin/dpkg-query','apt-cache':'/usr/bin/apt-cache','dpkg':'/usr/bin/dpkg','docker':'/usr/bin/docker','curl':'/usr/bin/curl'}
SAFE=re.compile(r'[A-Za-z0-9][A-Za-z0-9_.@:+~/-]{0,159}\Z')
UNIT=re.compile(r'[A-Za-z0-9_.@:-]{1,120}\.service\Z')
VERSION=re.compile(r'[A-Za-z0-9][A-Za-z0-9.+:~_-]{0,119}\Z')
MAX_ROWS=100

def run(tool,args,deadline):
    path=BIN[tool]
    if not os.path.isfile(path):return None,None
    budget=min(5,deadline-time.monotonic())
    if budget<=0:return None,'timeout'
    p=None
    try:
        p=subprocess.Popen([path,*args],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C','SYSTEMD_PAGER':'cat','SYSTEMD_COLORS':'0','HOME':'/nonexistent','DOCKER_HOST':'unix:///var/run/docker.sock'},start_new_session=True)
        stop=time.monotonic()+budget;buf=bytearray()
        with selectors.DefaultSelector() as sel:
            sel.register(p.stdout,selectors.EVENT_READ)
            while True:
                left=stop-time.monotonic()
                if left<=0 or not sel.select(left):return None,'timeout'
                b=os.read(p.stdout.fileno(),65536)
                if not b:break
                buf.extend(b)
                if len(buf)>512*1024:return None,'output_limit'
        rc=p.wait(timeout=max(.01,stop-time.monotonic()))
        return buf.decode('utf-8','replace'),rc
    except (OSError,subprocess.TimeoutExpired):return None,'unavailable'
    finally:
        if p is not None:
            if p.poll() is None:p.kill();p.wait()
            if p.stdout:p.stdout.close()

def group(name):
    base=(name[:-8] if name.endswith('.service') else name).split('@')[0].lower()
    return next((label for label,aliases in APPS.items() if base in aliases),None)

def container_owner(name,image):
    # Match both the exact container name and known local image family; names alone are not proof.
    families={'mtproxyl':('MTProxyL','mtproxyl-telemt'), 'mtproxymax':('MTProxyMax','mtproxymax-telemt'), 'amnezia-awg2':('AmneziaWG','amnezia-awg2')}
    spec=families.get(name)
    if spec and (image==spec[1] or image.startswith(spec[1]+':')):return spec[0]
    return None

def local_rfs_version(root=Path('/opt/routerforge-server')):
    def read_small(name):
        fd=os.open(str(root/name),os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,'rb') as f:
            st=os.fstat(f.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_size>128 or st.st_uid!=0 or st.st_mode&0o022:return ''
            return f.read(129).decode('ascii').strip()
    try:
        if root.is_symlink():return None
        st=root.stat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid!=0 or st.st_mode&0o022:return None
        revision,channel=read_small('revision'),read_small('channel')
        if re.fullmatch('[a-f0-9]{40}',revision) and channel in ('dev','main','local'):
            return {'revision':revision,'channel':channel}
    except (OSError,UnicodeError,AttributeError):pass
    return None

def check_rfs_release(v,call=run):
    # Explicit request only. No credentials, config, arbitrary host, or redirect.
    checked=datetime.now(timezone.utc).isoformat()
    result={'state':'unknown','checkedAt':checked,'candidate':None}
    if not v or v.get('channel') not in ('dev','main') or not re.fullmatch('[a-f0-9]{40}',v.get('revision','')):return result
    deadline=time.monotonic()+12
    def get(path):
        data,rc=call('curl',['-q','--proto','=https','--tlsv1.2','--connect-timeout','3','--max-time','5','--max-filesize','524288','--fail','--silent','--show-error','-H','Accept: application/vnd.github+json','-H','User-Agent: RouterForge-Server','https://api.github.com/repos/Fifth-Ace/routerforge-server/'+path],deadline)
        if rc!=0 or not data:return None
        try:return json.loads(data)
        except (ValueError,TypeError):return None
    try:
        obj=get('git/ref/heads/'+v['channel'])
        remote=obj['object']['sha']
        if obj['object']['type']!='commit' or not re.fullmatch('[a-f0-9]{40}',remote):return result
        result['candidate']=remote
        if remote==v['revision']:result['state']='current';return result
        cmp=get('compare/'+v['revision']+'...'+remote+'?per_page=1')
        if cmp and cmp.get('status')=='ahead' and cmp.get('behind_by')==0 and type(cmp.get('ahead_by')) is int and cmp['ahead_by']>0:
            result['state']='available'
        elif cmp and cmp.get('status') in ('behind','diverged'):result['state']='different'
    except (TypeError,KeyError,AttributeError):pass
    return result

def scan(call=None,online=False,*,standalone=False):
    # A migration peer has no RFS management state. Keep OS and adapter probes.
    local_management = not standalone and call is None and os.name=='posix' and os.geteuid()==0
    deadline=time.monotonic()+25
    warnings=[];rows={};sources={}
    def query(tool,args,allow_rc=()):
        data,rc=(call or run)(tool,args,deadline)
        ok=data is not None and (rc==0 or rc in allow_rc)
        sources[tool]='ok' if ok and sources.get(tool)!='unavailable' else 'unavailable'
        if not ok:warnings.append(tool+'_unavailable')
        return data if ok else ''
    def row(label,kind='application'):
        if label not in rows:
            rows[label]={'name':label,'kind':kind,'services':[],'packages':[],'containers':[],'evidence':[]}
        return rows[label]
    def unit(name,state=None,enable=None,substate=None):
        if not UNIT.fullmatch(name) or name.endswith('@.service'):return
        label=group(name)
        if not label and state not in ('active','failed','activating') and not any(x['name']==name for r in rows.values() for x in r['services']):return
        r=row(label or name,'application' if label else 'service')
        item=next((x for x in r['services'] if x['name']==name),None)
        if item is None:
            if len(r['services'])>=16:return
            item={'name':name,'state':'unknown','enablement':'unknown','substate':'unknown'};r['services'].append(item)
        if state in ('active','inactive','failed','activating','deactivating'):item['state']=state
        if substate and re.fullmatch('[a-z-]{1,32}',substate):item['substate']=substate
        if enable in ('enabled','disabled','static','masked','indirect','generated','enabled-runtime','alias'):item['enablement']=enable
        if 'systemd' not in r['evidence']:r['evidence'].append('systemd')
    for line in query('systemctl',['--no-pager','--plain','list-units','--type=service','--all','--no-legend']).splitlines():
        fields=line.split()
        if len(fields)>=4:unit(fields[0],fields[2],substate=fields[3])
    for line in query('systemctl',['--no-pager','--plain','list-unit-files','--type=service','--no-legend']).splitlines():
        fields=line.split()
        if len(fields)>=2:unit(fields[0],enable=fields[1])
    # Only curated installed packages, not every dependency on the system.
    names=sorted({a for aliases in APPS.values() for a in aliases if not a.endswith('-quick')})
    packages={}
    data=query('dpkg-query',['-W','-f=${Package}\t${Version}\t${db:Status-Status}\n',*names],(1,))
    for line in data.splitlines():
        f=line.split('\t')
        if len(f)==3 and f[0] in names and f[2]=='installed' and VERSION.fullmatch(f[1]):packages[f[0]]=f[1]
    candidates={};current=None
    if packages:
        for line in query('apt-cache',['policy',*sorted(packages)]).splitlines():
            if line and not line[0].isspace():current=line[:-1] if line.endswith(':') else None
            elif line.strip().startswith('Candidate:') and current in packages:
                value=line.strip().split(':',1)[1].strip()
                if VERSION.fullmatch(value):candidates[current]=value
    for name,version in sorted(packages.items()):
        r=row(group(name) or name);candidate=candidates.get(name);update='unknown'
        if candidate:
            if candidate==version:update='current_cache'
            else:
                _,rc=(call or run)('dpkg',['--compare-versions',version,'lt',candidate],deadline)
                update='available_cache' if rc==0 else 'not_newer_cache' if rc==1 else 'unknown'
        r['packages'].append({'name':name,'installed':version,'candidate':candidate,'update':update})
        if 'dpkg' not in r['evidence']:r['evidence'].append('dpkg')
    if os.path.isfile(BIN['docker']) or call:
        for line in query('docker',['ps','-a','--format','{{.Names}}\t{{.Image}}\t{{.State}}']).splitlines()[:100]:
            f=line.split('\t')
            if len(f)!=3 or not all(SAFE.fullmatch(x) for x in f):continue
            name,image,state=f;owner=container_owner(name,image);r=row(owner or 'Container: '+name,'application' if owner else 'container')
            if len(r['containers'])<16 and not any(c['name']==name for c in r['containers']):
                r['containers'].append({'name':name,'image':image,'state':state if state in ('running','exited','paused','created','restarting','dead','removing') else 'unknown'})
            if 'docker' not in r['evidence']:r['evidence'].append('docker')
    # Known installed files: existence only; never execute unverified binaries.
    for label,paths in {'3x-ui':('/usr/local/x-ui/x-ui',), 'LucX-UI':('/usr/local/lucx-ui/lucx-ui',), 'MTProxyL':('/opt/mtproxyl',), 'rkn-guard':('/opt/rkn-guard',), 'RouterForge Server':('/opt/routerforge-server/manager.sh',)}.items():
        if any(os.path.exists(p) for p in paths):
            r=row(label);r['evidence'].append('known_path')
    # The RFS installed marker is the only non-package application revision we can attest locally.
    if 'RouterForge Server' in rows:
        v=local_rfs_version()
        if v:
            rows['RouterForge Server']['revision']=v['revision'];rows['RouterForge Server']['channel']=v['channel']
            rows['RouterForge Server']['evidence'].append('revision_marker')
            if online:rows['RouterForge Server']['releaseCheck']=check_rfs_release(v,call or run)
    # Auxiliary LucX or zapret service alone is not proof of the main panel binary.
    for r in rows.values():
        r['identityConfirmed']=bool(r['packages'] or r['containers']) or 'known_path' in r['evidence'] or any(group(x['name'])==r['name'] and x['name'] not in ('lucx-country-reapply.service','mtproxyl-zapret2.service','x-ui.service') for x in r['services'])
        if r['name']=='3x-ui':r['identityConfirmed']=False # x-ui name/path is shared by forks
    # Capabilities are server-derived. All actual actions are revalidated on RPC.
    for r in rows.values():
        for service in r['services']:
            service['journal']=service['name'] in JOURNAL_UNITS
            service['actions']=[]
        for pkg in r['packages']:
            pkg['preview']=pkg['update']=='available_cache'
    nginx=rows.get('Nginx')
    if nginx and any(x['name']=='nginx.service' for x in nginx['services']):
        try:
            observed=nginx_snapshot(call or run,deadline)
            unit=next(x for x in nginx['services'] if x['name']=='nginx.service')
            unit['actions']=['stop','restart'] if observed['ActiveState']=='active' else ['start']
        except (SoftwareError,OSError,AttributeError):pass
    operation=None
    if local_management:
        try:operation=last_operation()
        except (ValueError,OSError) as exc:
            warnings.append('software_operation_state_unavailable')
            if nginx:
                for service in nginx['services']:service['actions']=[]
    update=None;update_available=False;history=[]
    if local_management:
        try:update=update_status();update_available=os.path.isfile('/usr/bin/systemd-run') and os.path.isdir('/run/systemd/system')
        except (ValueError,OSError):warnings.append('software_update_state_unavailable')
        try:history=update_history(current=update)
        except (ValueError,OSError):history=None;warnings.append('software_update_history_unavailable')
    pkg_job=None;pkg_available=False
    if local_management:
        try:pkg_job=package_status();pkg_available=update_available and os.path.isfile('/usr/bin/apt-get') and os.path.isfile('/usr/bin/dpkg-deb')
        except (ValueError,OSError):warnings.append('software_package_state_unavailable')
    adapter_deadline=min(deadline,time.monotonic()+3)
    for r in rows.values():
        if r['kind']=='application':r['adapter']=adapter_metadata(r,call or run,adapter_deadline,probe=call is None)
        for p in r['packages']:p['installSupported']=PACKAGE_INSTALL_ENABLED and pkg_available and p['name'] in PACKAGE_UNITS and p['update']=='available_cache'
    ordered=sorted(rows.values(),key=lambda x:({'application':0,'container':1,'service':2}.get(x['kind'],3),x['name'].lower()))
    return {'schemaVersion':1,'mode':'read_only','scannedAt':datetime.now(timezone.utc).isoformat(),'rows':ordered[:MAX_ROWS],'truncated':len(ordered)>MAX_ROWS,'sources':sources,'warnings':sorted(set(warnings)),'updateSource':'local_apt_cache','mutationsSupported':False,'managementVersion':1,'lastOperation':operation,'updateEngineVersion':1,'updateAvailable':update_available,'rfsUpdate':update,'rfsUpdateHistory':history,'aptCatalogVersion':1,'packageEngineVersion':1,'packageInstallEnabled':PACKAGE_INSTALL_ENABLED,'packageAvailable':pkg_available,'packageJob':pkg_job}


# W4.7SM. Read-only inspection and one explicitly supported service adapter.
# No generic exec, arbitrary unit/path or package install is exposed.
JOURNAL_UNITS=frozenset(('x-ui.service','lucx-ui.service','lucx-country-reapply.service','mtproxyl.service','mtproxyl-zapret2.service','mtproxymax.service','telemt.service','rkn-guard.service','nginx.service','caddy.service','haproxy.service','docker.service','fail2ban.service','crowdsec.service','forgejo.service','routerforge-monitor.service','xray.service','sing-box.service','hysteria.service','hysteria2.service'))
SERVICE_ACTIONS=('start','stop','restart')
BIN.update({'journalctl':'/usr/bin/journalctl','apt-get':'/usr/bin/apt-get','nginx':'/usr/sbin/nginx'})

class SoftwareError(ValueError):pass

def require(ok,code):
    if not ok:raise SoftwareError(code)

def command_result(call,tool,args,deadline,code):
    text,rc=call(tool,args,deadline)
    require(rc==0 and text is not None,code)
    return text

def supported_packages():
    return {a for aliases in APPS.values() for a in aliases if not a.endswith('-quick')}

def unit_snapshot(name,call=run,deadline=None):
    require(name in JOURNAL_UNITS,'SOFTWARE_UNIT_UNSUPPORTED')
    deadline=deadline or time.monotonic()+15
    keys=('Id','LoadState','ActiveState','SubState','UnitFileState','FragmentPath','DropInPaths','CanStart','CanStop','RefuseManualStop','Type','MainPID','InvocationID','ActiveEnterTimestampMonotonic','InactiveEnterTimestampMonotonic','Job')
    text=command_result(call,'systemctl',['--no-pager','show',*['--property='+x for x in keys],name],deadline,'SOFTWARE_UNIT_UNAVAILABLE')
    p={k:v for k,sep,v in (line.partition('=') for line in text.splitlines()) if sep and k in keys}
    require(p.get('Id')==name and p.get('LoadState')=='loaded','SOFTWARE_UNIT_NOT_LOADED')
    return p

def file_fingerprint(path):
    import hashlib
    fd=os.open(str(path),os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        st=os.fstat(f.fileno())
        require(stat.S_ISREG(st.st_mode) and st.st_uid==0 and not st.st_mode&0o022 and st.st_size<=64*1024*1024,'SOFTWARE_UNTRUSTED_FILE')
        return hashlib.sha256(f.read(64*1024*1024+1)).hexdigest()

def nginx_snapshot(call=run,deadline=None,fingerprint=file_fingerprint):
    deadline=deadline or time.monotonic()+20
    p=unit_snapshot('nginx.service',call,deadline)
    require(p.get('FragmentPath') in ('/lib/systemd/system/nginx.service','/usr/lib/systemd/system/nginx.service') and not p.get('DropInPaths') and p.get('Type')=='forking','SOFTWARE_CUSTOM_UNIT_UNSUPPORTED')
    require(p.get('UnitFileState') in ('enabled','disabled','static','enabled-runtime') and p.get('Job','0') in ('','0') and p.get('CanStart')=='yes' and p.get('CanStop')=='yes' and p.get('RefuseManualStop')=='no','SOFTWARE_UNIT_NOT_MANAGEABLE')
    owner,rc=call('dpkg-query',['-S','/lib/systemd/system/nginx.service','/usr/lib/systemd/system/nginx.service'],deadline)
    require(owner is not None and rc in (0,1) and any(re.fullmatch(r'nginx(?:-common|-core|-full)?(?::[a-z0-9-]+)?: /(?:usr/)?lib/systemd/system/nginx\.service',x) for x in owner.splitlines()),'SOFTWARE_PACKAGE_OWNERSHIP_UNCONFIRMED')
    require(p.get('ActiveState') in ('active','inactive','failed') and (p['ActiveState']!='active' or p.get('SubState')=='running'),'SOFTWARE_UNSTABLE_UNIT')
    p['unitHash']=fingerprint(Path(p['FragmentPath']));p['binaryHash']=fingerprint(Path(BIN['nginx']));return p

def service_plan(name,action,call=run,clock=time.time,snapshot=None):
    import hashlib
    require(name=='nginx.service' and action in SERVICE_ACTIONS,'SOFTWARE_ACTION_UNSUPPORTED')
    s=snapshot() if snapshot else nginx_snapshot(call)
    active=s['ActiveState']=='active'
    require((action=='start' and not active) or (action in ('stop','restart') and active),'SOFTWARE_ACTION_NOT_APPLICABLE')
    expires=(int(clock())//120+1)*120
    body={'name':name,'action':action,'state':s,'expiresAt':expires}
    token=hashlib.sha256(json.dumps(body,sort_keys=True,separators=(',',':')).encode()).hexdigest()
    return {'name':name,'action':action,'state':s['ActiveState'],'substate':s['SubState'],'expiresAt':expires,'token':token,'disruptive':True,'configCheck':action!='stop','applied':False}

def execute_service(action):
    # The caller validates the operation, performs config check and records intent.
    try:
        p=subprocess.run([BIN['systemctl'],'--no-ask-password','--job-mode=fail',action,'nginx.service'],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=30,env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C','SYSTEMD_PAGER':'cat'})
        return 'returned' if p.returncode==0 else 'outcome_unknown'
    except (OSError,subprocess.TimeoutExpired):return 'outcome_unknown'

def service_apply(name,action,token,manager=None,call=run,clock=time.time,snapshot=None,execute=execute_service):
    import managed_proxy as mp
    require(name=='nginx.service' and action in SERVICE_ACTIONS and type(token) is str and re.fullmatch('[a-f0-9]{64}',token),'SOFTWARE_ACTION_UNSUPPORTED')
    m=manager or mp.Manager()
    with m.lock(): # share the reverse-proxy transaction lock, never overlap its reload
        if manager is None or isinstance(m,mp.Manager):update_allowed()
        require(mp.read_file(m.journal,private=True) is None,'RECOVERY_REQUIRED')
        path=m.root/'software-last-operation.json';old=mp.read_file(path,private=True)
        last=json.loads(old) if old else {}
        require(last.get('token')!=token,'SOFTWARE_TOKEN_ALREADY_USED')
        require(last.get('state') not in ('pending','outcome_unknown','verification_failed'),'SOFTWARE_RECONCILIATION_REQUIRED')
        before=snapshot() if snapshot else nginx_snapshot(call)
        plan=service_plan(name,action,call,clock,lambda:before)
        require(plan['token']==token,'SOFTWARE_PLAN_STALE')
        if plan['configCheck']:
            command_result(call,'nginx',['-t','-q'],time.monotonic()+5,'SOFTWARE_CONFIG_CHECK_FAILED')
        # Revalidate after the config test. No mutation if the planned service drifted.
        require(service_plan(name,action,call,clock,snapshot)['token']==token,'SOFTWARE_PLAN_STALE')
        record={'token':token,'name':name,'action':action,'state':'pending','at':datetime.now(timezone.utc).isoformat()}
        raw=json.dumps(record,sort_keys=True).encode();mp.replace_file(path,raw,0o600,old,private=True)
        outcome='outcome_unknown';after=None
        try:
            if execute(action)=='returned':
                after=snapshot() if snapshot else unit_snapshot(name,call)
                ok=(after['ActiveState']=='inactive' and after['SubState']=='dead') if action=='stop' else (after['ActiveState']=='active' and after['SubState']=='running')
                if action=='restart':
                    ok=ok and any(before.get(k) and after.get(k) and before[k]!=after[k] for k in ('InvocationID','ActiveEnterTimestampMonotonic'))
                outcome='applied' if ok else 'verification_failed'
        except (SoftwareError,OSError,KeyError,ValueError):pass
        record['state']=outcome;record['observedState']=after.get('ActiveState') if after else None
        mp.replace_file(path,json.dumps(record,sort_keys=True).encode(),0o600,raw,private=True)
        return {k:v for k,v in record.items() if k!='token'}

def service_reconcile(name,confirm,manager=None,call=run):
    """Explicit acknowledgement of the observed state; does not execute a service action."""
    import managed_proxy as mp
    require(name=='nginx.service' and confirm is True,'SOFTWARE_CONFIRMATION_REQUIRED')
    m=manager or mp.Manager()
    with m.lock():
        path=m.root/'software-last-operation.json';raw=mp.read_file(path,private=True)
        require(raw is not None,'SOFTWARE_NO_OPERATION')
        d=json.loads(raw);require(d.get('state') in ('pending','outcome_unknown','verification_failed'),'SOFTWARE_NO_RECONCILIATION_REQUIRED')
        state=unit_snapshot(name,call)
        require(state.get('Job','0') in ('','0') and state.get('ActiveState') in ('active','inactive','failed'),'SOFTWARE_UNSTABLE_UNIT')
        d['state']='acknowledged';d['observedState']=state['ActiveState'];d['acknowledgedAt']=datetime.now(timezone.utc).isoformat()
        mp.replace_file(path,json.dumps(d,sort_keys=True).encode(),0o600,raw,private=True)
        return {k:v for k,v in d.items() if k!='token'}

def last_operation(manager=None):
    import managed_proxy as mp
    m=manager or mp.Manager()
    if not m.root.exists():return None
    mp.trusted_directory(m.root,True)
    raw=mp.read_file(m.root/'software-last-operation.json',private=True)
    if raw is None:return None
    d=json.loads(raw)
    return {k:d.get(k) for k in ('name','action','state','at','observedState')}

def journal(name,call=run):
    require(name in JOURNAL_UNITS,'SOFTWARE_UNIT_UNSUPPORTED')
    unit_snapshot(name,call)
    text=command_result(call,'journalctl',['--no-pager','--quiet','--output=short-iso','--lines=40','--unit='+name],time.monotonic()+5,'SOFTWARE_JOURNAL_UNAVAILABLE')
    # Strip control bytes and common credential-shaped fields. Logs may still be sensitive.
    text=''.join(c for c in text if c in '\n\t' or (ord(c)>=32 and ord(c)!=127))
    text=re.sub(r'(?i)\b(authorization|password|passwd|token|secret|api[_-]?key)\s*[:=]\s*[^\r\n]+',r'\1=[REDACTED]',text)
    return {'name':name,'text':text[-12000:],'limited':True,'sensitive':True}

# W4.10: complete, paged dpkg inventory. Candidates are from the local APT cache.
APT_NAME=re.compile(r'[a-z0-9][a-z0-9+.-]{0,119}(?::[a-z0-9][a-z0-9-]{0,31})?\Z')
APT_QUERY=re.compile(r'[a-z0-9+.:\-]{0,64}\Z')
APT_PAGE_SIZE=40


def valid_apt_name(name):
    return isinstance(name,str) and len(name)<=120 and bool(APT_NAME.fullmatch(name))


def apt_catalog(query='',page=0,call=run):
    require(isinstance(query,str) and bool(APT_QUERY.fullmatch(query)) and type(page) is int and 0<=page<=9999,'APT_CATALOG_REQUEST_INVALID')
    deadline=time.monotonic()+25
    text=command_result(call,'dpkg-query',['-W','-f=${binary:Package}\t${Version}\t${Architecture}\t${db:Status-Status}\n'],deadline,'APT_CATALOG_UNAVAILABLE')
    records={}; skipped=0
    for line in text.splitlines():
        f=line.split('\t')
        if len(f)!=4: skipped+=1; continue
        name,version,arch,state=f
        if state!='installed':continue
        if not valid_apt_name(name) or not VERSION.fullmatch(version) or not re.fullmatch(r'[a-z0-9][a-z0-9-]{0,31}',arch): skipped+=1;continue
        if query not in name:continue
        records[name]={'name':name,'installed':version,'architecture':arch}
    names=sorted(records);total=len(names)
    selected=names[page*APT_PAGE_SIZE:(page+1)*APT_PAGE_SIZE]
    candidates={};current=None;cache_available=True
    if selected:
        text,rc=call('apt-cache',['policy',*selected],deadline)
        cache_available=rc==0 and text is not None
        if cache_available:
            for line in text.splitlines():
                if line and not line[0].isspace():
                    header=line[:-1] if line.endswith(':') else ''
                    current=header if header in selected else None
                    if current is None and header and ':' not in header:
                        matches=[n for n in selected if n.split(':')[0]==header]
                        if len(matches)==1:current=matches[0]
                elif current and line.strip().startswith('Candidate:'):
                    candidate=line.strip().split(':',1)[1].strip()
                    if VERSION.fullmatch(candidate):candidates[current]=candidate
    rows=[]
    for name in selected:
        row=records[name];candidate=candidates.get(name);update='unknown'
        if candidate==row['installed']:update='current_cache'
        elif candidate:
            _,rc=call('dpkg',['--compare-versions',row['installed'],'lt',candidate],deadline)
            update='available_cache' if rc==0 else 'not_newer_cache' if rc==1 else 'unknown'
        row.update(candidate=candidate,update=update,preview=update=='available_cache',installSupported=PACKAGE_INSTALL_ENABLED and name in PACKAGE_UNITS and update=='available_cache')
        rows.append(row)
    return {'schemaVersion':1,'page':page,'pageSize':APT_PAGE_SIZE,'total':total,'rows':rows,'skipped':skipped,'cacheAvailable':cache_available,'updateSource':'local_apt_cache'}


def apt_plan(name,call=run):
    require(valid_apt_name(name),'SOFTWARE_PACKAGE_UNSUPPORTED')
    deadline=time.monotonic()+15
    installed=command_result(call,'dpkg-query',['-W','-f=${Package}\t${Version}\t${db:Status-Status}\n',name],deadline,'SOFTWARE_PACKAGE_NOT_INSTALLED').strip().split('\t')
    require(len(installed)==3 and installed[0]==name.split(':')[0] and installed[2]=='installed' and VERSION.fullmatch(installed[1]),'SOFTWARE_PACKAGE_NOT_INSTALLED')
    policy=command_result(call,'apt-cache',['policy',name],deadline,'SOFTWARE_APT_CACHE_UNAVAILABLE')
    matches=re.findall(r'^\s*Candidate:\s*(\S+)\s*$',policy,re.M)
    require(len(matches)==1 and VERSION.fullmatch(matches[0]),'SOFTWARE_APT_CANDIDATE_UNKNOWN')
    candidate=matches[0];_,rc=call('dpkg',['--compare-versions',installed[1],'lt',candidate],deadline)
    require(rc==0,'SOFTWARE_NO_NEWER_APT_CANDIDATE')
    text=command_result(call,'apt-get',['-s','-o','Debug::NoLocking=1','--only-upgrade','--no-remove','install',name+'='+candidate],deadline,'SOFTWARE_APT_SIMULATION_FAILED')
    changes=[]
    for line in text.splitlines():
        if line.startswith(('Inst ','Conf ','Remv ','Purg ')):
            require(not line.startswith(('Remv ','Purg ')),'SOFTWARE_APT_REMOVAL_BLOCKED')
            # Return package names, not repository credentials/URLs or arbitrary output.
            f=line.split();require(len(f)>=2 and re.fullmatch(r'[a-z0-9][a-z0-9+.-]*(?::[a-z0-9-]+)?',f[1]),'SOFTWARE_APT_PLAN_INVALID')
            changes.append({'operation':f[0],'package':f[1]});require(len(changes)<=100,'SOFTWARE_APT_PLAN_LIMIT')
    require(any(x['operation']=='Inst' and x['package'].split(':')[0]==name.split(':')[0] for x in changes),'SOFTWARE_APT_PLAN_INVALID')
    return {'name':name,'installed':installed[1],'candidate':candidate,'changes':changes,'simulationOnly':True}

# W4.7SU: source-only self update, detached systemd worker, durable bounded state.
# Only this existing two-file adapter layout is eligible. A different install
# manifest or changes to running monitor/service code require manual activation.
UPDATE_APP=Path('/opt/routerforge-server')
UPDATE_ROOT=Path('/var/lib/routerforge-server/software-update')
UPDATE_REPO='Fifth-Ace/routerforge-server'
UPDATE_FILES=('software_inventory.py','proxy_rpc.py')
UPDATE_RUNTIME=('manager.sh','bootstrap.sh','ui.sh','locale.sh','status.sh','monitor.py','proxy.py','managed_proxy.py','public_proxy.py','proxy_rpc.py','software_inventory.py','routerforge-monitor.service','monitor-control.sh','backup.py','management.py','routerforge-management.socket','routerforge-management@.service','routerforge-management-stream.socket','routerforge-management-stream@.service','routerforge-management-native.socket','routerforge-management-native@.service')
UPDATE_PHASES=('queued','download','backup','activating','verify','applied','failed','rolled_back','recovery_required')
UPDATE_TERMINAL=('applied','failed','rolled_back')
UPDATE_SHA=re.compile(r'[a-f0-9]{40}\Z')
UPDATE_TOKEN=re.compile(r'[a-f0-9]{64}\Z')
UPDATE_ID=re.compile(r'[a-f0-9]{32}\Z')

def update_blob(data):
    import hashlib
    return hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest()

def update_read(path,limit=512*1024):
    fd=os.open(str(path),os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        s=os.fstat(f.fileno())
        require(stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_nlink==1 and not s.st_mode&0o022 and s.st_size<=limit,'UPDATE_UNTRUSTED_FILE')
        b=f.read(limit+1);require(len(b)<=limit,'UPDATE_FILE_LIMIT');return b

def update_dir(path,private=True):
    for p in (path,*path.parents):
        st=p.lstat();require(stat.S_ISDIR(st.st_mode) and st.st_uid==0 and not st.st_mode&0o022,'UPDATE_UNTRUSTED_DIRECTORY')
    if private:require(not path.stat().st_mode&0o077,'UPDATE_STATE_NOT_PRIVATE')

def update_write(path,data,mode=0o600):
    import tempfile
    fd,tmp=tempfile.mkstemp(prefix='.rf-update-',dir=path.parent)
    try:
        with os.fdopen(fd,'wb') as f:
            os.fchmod(f.fileno(),mode);f.write(data);f.flush();os.fsync(f.fileno())
        os.replace(tmp,path)
        dfd=os.open(str(path.parent),os.O_RDONLY|os.O_DIRECTORY)
        try:os.fsync(dfd)
        finally:os.close(dfd)
    finally:
        if os.path.exists(tmp):os.unlink(tmp)

def update_json(path,data):
    update_write(path,json.dumps(data,sort_keys=True,separators=(',',':')).encode())

def update_state(root=UPDATE_ROOT):
    if not root.exists() and not root.is_symlink():return None
    update_dir(root)
    p=root/'state.json'
    if not p.exists() and not p.is_symlink():return None
    return update_validate_state(json.loads(update_read(p,65536)))

def update_validate_state(d):
    require(isinstance(d,dict) and isinstance(d.get('id'),str) and UPDATE_ID.fullmatch(d['id']) and d.get('phase') in UPDATE_PHASES and isinstance(d.get('base'),str) and UPDATE_SHA.fullmatch(d['base']) and isinstance(d.get('target'),str) and UPDATE_SHA.fullmatch(d['target']),'UPDATE_STATE_INVALID')
    return d

def update_time(value):
    import math
    return value if type(value) in (int,float) and 0<=value<253402300800 and math.isfinite(value) else None

def update_public(d):
    if d is None:return None
    result={k:d.get(k) for k in ('id','phase','base','target','changed','startedAt','updatedAt','error')}
    # Legacy workers did not record individual phase transitions. Never invent them.
    start,end=update_time(d.get('startedAt')),update_time(d.get('updatedAt'))
    result['recordedSeconds']=round(end-start,3) if start is not None and end is not None and end>=start else None
    events=d.get('events',[]);timeline=[]
    if isinstance(events,list) and len(events)<=16:
        for item in events:
            if not isinstance(item,dict) or item.get('phase') not in UPDATE_PHASES or update_time(item.get('at')) is None:
                timeline=[];break
            timeline.append({'phase':item['phase'],'at':item['at']})
    for i,item in enumerate(timeline):
        until=timeline[i+1]['at'] if i+1<len(timeline) else end
        item['recordedSeconds']=round(until-item['at'],3) if until is not None and until>=item['at'] else None
    result['timeline']=timeline
    result['verification']={'applied':'target_verified','rolled_back':'base_verified','failed':'not_applied','recovery_required':'unconfirmed'}.get(d['phase'],'pending')
    result['backupPrepared']=True if d.get('backupPrepared') is True else None
    return result

def update_phase(root,d,name,error=None):
    require(name in UPDATE_PHASES,'UPDATE_PHASE_INVALID')
    now=time.time();events=d.get('events',[])
    require(isinstance(events,list) and len(events)<16,'UPDATE_TIMELINE_LIMIT')
    d.update(phase=name,error=error,updatedAt=now,events=[*events,{'phase':name,'at':now}])
    update_json(root/'state.json',d)

def update_archive_previous(root,d):
    if d is None:return
    update_validate_state(d)
    require(d['phase'] in UPDATE_TERMINAL,'UPDATE_RECOVERY_OR_JOB_PENDING')
    job=root/('job-'+d['id']);update_dir(job)
    p=job/'result.json'
    if p.exists() or p.is_symlink():
        require(json.loads(update_read(p,65536))==d,'UPDATE_HISTORY_DRIFT')
    else:update_json(p,d)

UPDATE_STATUS_UNSET=object()

def update_history(root=UPDATE_ROOT,current=UPDATE_STATUS_UNSET):
    # Snapshots are written only under the existing update lock, immediately
    # before replacing the current job. Reads never create directories/files.
    if current is UPDATE_STATUS_UNSET:current=update_status(root)
    if not root.exists() and not root.is_symlink():return []
    update_dir(root)
    jobs=[p for p in root.iterdir() if p.name.startswith('job-')]
    require(len(jobs)<=16,'UPDATE_HISTORY_LIMIT')
    result=[]
    for job in jobs:
        ident=job.name[4:];require(UPDATE_ID.fullmatch(ident),'UPDATE_HISTORY_INVALID')
        if current and current['id']==ident:continue
        update_dir(job);p=job/'result.json'
        if not p.exists() and not p.is_symlink():continue
        d=update_validate_state(json.loads(update_read(p,65536)))
        require(d['id']==ident and d['phase'] in UPDATE_TERMINAL,'UPDATE_HISTORY_INVALID')
        result.append(update_public(d))
    if current:result.append(current)
    return sorted(result,key=lambda d:(update_time(d.get('startedAt')) or 0,d['id']),reverse=True)


def update_unit_inactive(ident):
    require(UPDATE_ID.fullmatch(ident),'UPDATE_JOB_MISMATCH')
    text,rc=run('systemctl',['--no-pager','show','--property=LoadState','--property=ActiveState','routerforge-software-update-'+ident+'.service'],time.monotonic()+5)
    if text is None:return False
    p=dict(line.split('=',1) for line in text.splitlines() if '=' in line)
    return (rc==0 and p.get('ActiveState') in ('inactive','failed')) or (rc in (0,1) and p.get('LoadState')=='not-found' and p.get('ActiveState')=='inactive')

def update_status(root=UPDATE_ROOT):
    d=update_state(root)
    if d is None:return None
    # An interrupted worker is not automatically retried. The private worker
    # remains available for explicitly requested console recovery.
    if d['phase'] not in (*UPDATE_TERMINAL,'recovery_required') and time.time()-d.get('updatedAt',0)>30:
        if update_unit_inactive(d['id']):
            d=dict(d,phase='recovery_required',error='UPDATE_WORKER_INTERRUPTED')
    return update_public(d)

def update_lock_file(path,wait=0):
    import fcntl
    from contextlib import contextmanager
    @contextmanager
    def locked():
        fd=os.open(str(path),os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
        try:
            s=os.fstat(fd);require(stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_nlink==1 and not s.st_mode&0o022,'UPDATE_UNSAFE_LOCK')
            deadline=time.monotonic()+wait
            while True:
                try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB);break
                except BlockingIOError:
                    if time.monotonic()>=deadline:raise SoftwareError('UPDATE_LOCK_BUSY') from None
                    time.sleep(.05)
            yield
        finally:os.close(fd)
    return locked()

def update_root(root=UPDATE_ROOT):
    require(os.name=='posix' and os.geteuid()==0,'ROOT_LINUX_REQUIRED')
    root.parent.mkdir(mode=0o750,exist_ok=True);update_dir(root.parent,False)
    root.mkdir(mode=0o700,exist_ok=True);update_dir(root)
    return root

def update_fetch(path,raw=False):
    # No user-controlled destinations. Raw files are pinned to an exact SHA.
    host='https://raw.githubusercontent.com/' if raw else 'https://api.github.com/repos/'
    args=['-q','--proto','=https','--tlsv1.2','--connect-timeout','3','--max-time','5','--max-filesize','524288','--fail','--silent','--show-error','-H','User-Agent: RouterForge-Server',host+UPDATE_REPO+'/'+path]
    data,rc=run('curl',args,time.monotonic()+6)
    require(rc==0 and data is not None,'UPDATE_GITHUB_UNAVAILABLE')
    if raw:return data.encode('utf-8') # blob gate rejects any decoding loss
    try:return json.loads(data)
    except (ValueError,TypeError):raise SoftwareError('UPDATE_GITHUB_RESPONSE_INVALID') from None

def update_tree(obj):
    require(isinstance(obj,dict) and obj.get('truncated') is False and isinstance(obj.get('tree'),list),'UPDATE_TREE_INVALID')
    tree={}
    for x in obj['tree']:
        p=x.get('path');sha=x.get('sha');mode=x.get('mode');typ=x.get('type')
        require(isinstance(p,str) and p not in tree and UPDATE_SHA.fullmatch(sha or ''),'UPDATE_TREE_INVALID')
        tree[p]=(typ,mode,sha)
    return tree

def update_layout(base_tree,target_tree):
    # Directory tree IDs naturally change; compare non-tree entries only.
    a={k:v for k,v in base_tree.items() if v[0]!='tree'};b={k:v for k,v in target_tree.items() if v[0]!='tree'}
    changed=sorted(k for k in set(a)|set(b) if a.get(k)!=b.get(k))
    for k in changed:
        if k.startswith(('docs/','tests/')) or k in ('README.md','README.en.md','CHANGELOG.md'):continue
        require(k in UPDATE_FILES and k in a and k in b and a[k][:2]==b[k][:2]==('blob','100644'),'UPDATE_MANUAL_INSTALL_REQUIRED')
    live=[k for k in UPDATE_FILES if k in changed]
    for k in (*UPDATE_RUNTIME,'install.sh'):
        require(k in a and k in b and a[k][0]==b[k][0]=='blob' and a[k][1]==b[k][1]=='100644','UPDATE_LAYOUT_UNSUPPORTED')
    # Docs-only forward revisions are allowed; all installed source stays identical.
    return live,{k:a[k][2] for k in UPDATE_RUNTIME},{k:b[k][2] for k in UPDATE_RUNTIME}

def update_verify_channel(app,channel):
    require(channel in ('dev','main'),'UPDATE_CHANNEL_UNSUPPORTED')
    update_dir(app,False)
    require(update_read(app/'channel',128)==(channel+'\n').encode(),'UPDATE_BASE_CHANGED')

def update_verify_installed(app,hashes,revision,channel='dev'):
    update_verify_channel(app,channel)
    require(update_read(app/'revision',128)==(revision+'\n').encode(),'UPDATE_BASE_CHANGED')
    for name in UPDATE_RUNTIME:
        require(update_blob(update_read(app/name))==hashes[name],'UPDATE_INSTALLED_SOURCE_DRIFT')

def update_plan(app=UPDATE_APP,fetch=update_fetch,clock=time.time):
    import hashlib
    v=local_rfs_version(app)
    require(v is not None and v.get('channel') in ('dev','main'),'UPDATE_CHANNEL_UNSUPPORTED')
    channel=v['channel']
    base=v['revision'];ref=fetch('git/ref/heads/'+channel);target=ref.get('object',{}).get('sha','')
    require(ref.get('object',{}).get('type')=='commit' and UPDATE_SHA.fullmatch(target),'UPDATE_HEAD_INVALID')
    require(base!=target,'UPDATE_ALREADY_CURRENT')
    cmp=fetch('compare/'+base+'...'+target+'?per_page=1')
    require(cmp.get('status')=='ahead' and cmp.get('behind_by')==0 and type(cmp.get('ahead_by')) is int and cmp['ahead_by']>0,'UPDATE_NOT_FORWARD')
    runs=fetch('actions/runs?head_sha='+target+'&branch='+channel+'&event=push&status=success&per_page=20')
    eligible=[r for r in runs.get('workflow_runs',[]) if r.get('head_sha')==target and r.get('head_branch')==channel and r.get('event')=='push' and r.get('workflow_id')==426009990 and r.get('status')=='completed' and r.get('conclusion')=='success' and type(r.get('id')) is int]
    require(len(eligible)==1,'UPDATE_EXACT_CI_NOT_ACCEPTED')
    changed,old,new=update_layout(update_tree(fetch('git/trees/'+base+'?recursive=1')),update_tree(fetch('git/trees/'+target+'?recursive=1')))
    update_verify_installed(app,old,base,channel)
    plan={'channel':channel,'base':base,'target':target,'changed':changed,'old':old,'new':new,'ciRunId':eligible[0]['id'],'expiresAt':(int(clock())//600+1)*600}
    plan['token']=hashlib.sha256(json.dumps(plan,sort_keys=True,separators=(',',':')).encode()).hexdigest()
    return plan

def update_plan_public(plan):
    return {k:plan[k] for k in ('base','target','changed','ciRunId','expiresAt','token')}

def update_allowed(root=UPDATE_ROOT):
    d=update_state(root)
    require(d is None or d['phase'] in UPDATE_TERMINAL,'UPDATE_RECOVERY_OR_JOB_PENDING')
    package_allowed(root)

def update_prepare_job(plan,root=UPDATE_ROOT,app=UPDATE_APP,launch=None):
    import uuid
    update_allowed(root)
    last=update_state(root);require(not last or last.get('planToken')!=plan['token'],'UPDATE_TOKEN_ALREADY_USED')
    require(len([p for p in root.iterdir() if p.name.startswith('job-')])<16,'UPDATE_HISTORY_LIMIT')
    update_archive_previous(root,last)
    ident=uuid.uuid4().hex;job=root/('job-'+ident);job.mkdir(mode=0o700);update_dir(job)
    update_json(job/'plan.json',plan)
    update_write(job/'worker.py',update_read(app/'software_inventory.py'),0o600)
    now=time.time()
    d={'id':ident,'phase':'queued','base':plan['base'],'target':plan['target'],'changed':plan['changed'],'startedAt':now,'updatedAt':now,'error':None,'planToken':plan['token'],'events':[{'phase':'queued','at':now}]}
    update_json(root/'state.json',d)
    # Once queued, an ambiguous launch is never retried. The worker may already
    # be running. Preserve state and let the caller inspect/recover.
    cmd=['/usr/bin/systemd-run','--quiet','--no-block','--unit=routerforge-software-update-'+ident,'--property=Type=exec','--property=RuntimeMaxSec=420','--property=TimeoutStopSec=10','--property=WorkingDirectory=/','/usr/bin/python3','-B',str(job/'worker.py'),'--rfs-update-worker',ident]
    try:
        if launch:launch(cmd)
        else:subprocess.run(cmd,check=True,timeout=12,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C'})
    except (OSError,subprocess.SubprocessError):raise SoftwareError('UPDATE_LAUNCH_OUTCOME_UNKNOWN') from None
    return update_public(d)

def update_bootstrap_lockdir(create=False):
    lockdir=Path('/var/lock/routerforge-server')
    if create and not lockdir.exists() and not lockdir.is_symlink():lockdir.mkdir(mode=0o700,exist_ok=True)
    require(not lockdir.is_symlink() and lockdir.is_dir(),'UPDATE_BOOTSTRAP_LOCK_MISSING')
    s=lockdir.stat();require(s.st_uid==0 and not s.st_mode&0o077,'UPDATE_BOOTSTRAP_LOCK_UNSAFE')
    return lockdir

def update_start(token,confirm,root=UPDATE_ROOT,app=UPDATE_APP):
    require(confirm is True and type(token) is str and UPDATE_TOKEN.fullmatch(token),'UPDATE_CONFIRMATION_REQUIRED')
    require(os.path.isfile('/usr/bin/systemd-run') and os.path.isdir('/run/systemd/system'),'UPDATE_SYSTEMD_REQUIRED')
    update_bootstrap_lockdir(create=True)
    update_root(root)
    import managed_proxy as mp
    # Publish queued state under the same lock used by proxy and service actions.
    # Lock order: update -> bootstrap -> proxy; workers wait briefly for launch handoff.
    m=mp.Manager()
    with update_lock_file(root/'lock'),update_lock_file(update_bootstrap_lockdir()/'bootstrap.lock'),m.lock():
        update_allowed(root);require(mp.read_file(m.journal,private=True) is None,'UPDATE_PROXY_RECOVERY_REQUIRED')
        last=last_operation(m);require(not last or last.get('state') not in ('pending','outcome_unknown','verification_failed'),'UPDATE_SERVICE_RECONCILIATION_REQUIRED')
        plan=update_plan(app)
        require(plan['token']==token,'UPDATE_PLAN_STALE')
        return update_prepare_job(plan,root,app)

def update_verify_rpc(app,revision):
    # Fresh process after source activation. No service is restarted.
    for req,key in (({'op':'software-inventory'},'inventory'),({'op':'list'},'profiles'),({'op':'software-update-status'},'update')):
        p=subprocess.run(['/bin/bash',str(app/'manager.sh'),'proxy','rpc'],input=json.dumps(req).encode(),stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=45,env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C','PYTHONDONTWRITEBYTECODE':'1'})
        require(p.returncode==0 and len(p.stdout)<=256*1024,'UPDATE_RPC_VERIFY_FAILED')
        d=json.loads(p.stdout);require(d.get('schemaVersion')==1 and d.get('ok') is True and key in d.get('data',{}),'UPDATE_RPC_VERIFY_FAILED')
        if key=='inventory':
            i=d['data'][key];require(i.get('updateEngineVersion')==1 and any(x.get('name')=='RouterForge Server' and x.get('revision')==revision for x in i['rows']),'UPDATE_RPC_REVISION_MISMATCH')


def update_restore(app,job,plan):
    # First prove the whole live set is either the exact old or exact new file.
    # Never overwrite concurrent/manual changes during recovery.
    channel=plan.get('channel','dev')  # Legacy jobs were DEV-only.
    update_verify_channel(app,channel)
    update_dir(job/'backup')
    for f in UPDATE_RUNTIME:
        if f not in plan['changed']:require(update_blob(update_read(app/f))==plan['old'][f],'UPDATE_EXTERNAL_DRIFT')
    for f in plan['changed']:
        require(update_blob(update_read(job/'backup'/f))==plan['old'][f],'UPDATE_BACKUP_DRIFT')
        require(update_blob(update_read(app/f)) in (plan['old'][f],plan['new'][f]),'UPDATE_EXTERNAL_DRIFT')
    oldrev=(plan['base']+'\n').encode();newrev=(plan['target']+'\n').encode()
    require(update_read(job/'backup'/'revision',128)==oldrev and update_read(app/'revision',128) in (oldrev,newrev),'UPDATE_REVISION_DRIFT')
    for f in plan['changed']:update_write(app/f,update_read(job/'backup'/f),0o644)
    update_write(app/'revision',oldrev,0o644)
    update_verify_installed(app,plan['old'],plan['base'],channel)

def update_transaction(plan,d,root=UPDATE_ROOT,app=UPDATE_APP,fetch=update_fetch,verify=update_verify_rpc):
    job=root/('job-'+d['id']);update_dir(job)
    def phase(name,error=None):
        update_phase(root,d,name,error)
    started=False
    channel=plan.get('channel','dev')
    try:
        update_verify_installed(app,plan['old'],plan['base'],channel)
        phase('download')
        staged=job/'source';staged.mkdir(mode=0o700)
        for f in plan['changed']:
            b=fetch(plan['target']+'/'+f,True);require(update_blob(b)==plan['new'][f],'UPDATE_SOURCE_DIGEST_MISMATCH');compile(b,f,'exec');update_write(staged/f,b)
        phase('backup');backup=job/'backup';backup.mkdir(mode=0o700)
        for f in (*plan['changed'],'revision'):update_write(backup/f,update_read(app/f))
        update_verify_installed(app,plan['old'],plan['base'],channel)
        for f in plan['changed']:require(update_blob(update_read(backup/f))==plan['old'][f],'UPDATE_BACKUP_DRIFT')
        require(update_read(backup/'revision',128)==(plan['base']+'\n').encode(),'UPDATE_BACKUP_DRIFT')
        d['backupPrepared']=True
        phase('activating');started=True
        for f in plan['changed']:
            b=update_read(staged/f);require(update_blob(b)==plan['new'][f] and update_blob(update_read(app/f))==plan['old'][f],'UPDATE_EXTERNAL_DRIFT')
            update_write(app/f,b,0o644)
        update_write(app/'revision',(plan['target']+'\n').encode(),0o644)
        phase('verify');update_verify_installed(app,plan['new'],plan['target'],channel);verify(app,plan['target'])
        phase('applied')
    except BaseException as e:
        code=str(e) if isinstance(e,SoftwareError) and re.fullmatch(r'UPDATE_[A-Z_]{1,80}',str(e)) else 'UPDATE_EXECUTION_FAILED'
        if started:
            try:update_restore(app,job,plan);verify(app,plan['base']);phase('rolled_back',code)
            except BaseException:phase('recovery_required','UPDATE_ROLLBACK_UNCONFIRMED')
        else:phase('failed',code)
    return update_public(d)

def update_worker(ident,recover=False):
    # The copied, root-private worker is independent of the files it replaces.
    # Existing bootstrap and reverse-proxy locks prevent concurrent changes.
    import sys
    require(os.name=='posix' and os.geteuid()==0 and UPDATE_ID.fullmatch(ident),'UPDATE_WORKER_INVALID')
    root=UPDATE_ROOT;app=UPDATE_APP;update_dir(root);job=root/('job-'+ident);update_dir(job)
    with update_lock_file(root/'lock',wait=20 if not recover else 0):
        d=update_state(root);require(d is not None and d['id']==ident and d['phase'] not in UPDATE_TERMINAL,'UPDATE_JOB_MISMATCH')
        plan=json.loads(update_read(job/'plan.json',65536));require(plan['base']==d['base'] and plan['target']==d['target'] and plan['changed']==d['changed'] and all(f in UPDATE_FILES for f in plan['changed']),'UPDATE_PLAN_INVALID')
        channel=plan.get('channel','dev')
        if recover:
            require(update_unit_inactive(ident),'UPDATE_WORKER_MAY_BE_ACTIVE')
        else:require(d['phase']=='queued','UPDATE_JOB_ALREADY_STARTED')
        # /var/lock is normally a system symlink; validate the owned leaf and
        # use its resolved directory, not arbitrary paths from the request.
        lockdir=update_bootstrap_lockdir()
        sys.path.insert(0,str(app));import managed_proxy as mp
        try:
            with update_lock_file(lockdir/'bootstrap.lock'),mp.Manager().lock():
                require(mp.read_file(mp.Manager().journal,private=True) is None,'UPDATE_PROXY_RECOVERY_REQUIRED')
                last=last_operation();require(not last or last.get('state') not in ('pending','outcome_unknown','verification_failed'),'UPDATE_SERVICE_RECONCILIATION_REQUIRED')
                update_verify_channel(app,channel)
                if recover:
                    if (job/'backup'/'revision').is_file():update_restore(app,job,plan)
                    else:update_verify_installed(app,plan['old'],plan['base'],channel)
                    update_verify_rpc(app,plan['base']);update_phase(root,d,'rolled_back','UPDATE_OPERATOR_RECOVERY')
                else:
                    # Also reject legacy/uncertain package jobs in the preserved worker.
                    package_allowed(root)
                    # Confirm pinned target is still the accepted forward head before writing.
                    fresh=update_plan(app)
                    require(fresh['channel']==channel and all(fresh[k]==plan[k] for k in ('base','target','changed','old','new','ciRunId')),'UPDATE_PLAN_STALE')
                    update_transaction(plan,d,root,app)
        except BaseException as e:
            if not recover and d['phase']=='queued':
                update_phase(root,d,'failed',str(e) if isinstance(e,SoftwareError) and re.fullmatch(r'UPDATE_[A-Z_]{1,80}',str(e)) else 'UPDATE_PRECHECK_FAILED')
            else:raise
    return 0 if (recover and d['phase']=='rolled_back') or d['phase']=='applied' else 1

# W4.7SA — final bounded package adapter. APT resolves and authenticates archives;
# dpkg installs exactly one selected package, never resolves extra dependencies.
# Package scripts are not reversible: recovery is explicit, never automatic.
# W4.10 DEV: explicitly confirmed, exact single-package upgrades.
# No bulk upgrades, dependency installation, removal or arbitrary commands.
PACKAGE_INSTALL_ENABLED=True
PACKAGE_UNITS={'nginx':'nginx.service','nginx-common':'nginx.service','nginx-core':'nginx.service','nginx-full':'nginx.service','caddy':'caddy.service','haproxy':'haproxy.service','restic':''}
PACKAGE_TERMINAL=('applied','failed','acknowledged')
PACKAGE_PHASES=('queued','download','backup','installing','verify','applied','failed','recovery_required','acknowledged')
PACKAGE_ACTIVE=('queued','download','backup','installing','verify')
BIN['dpkg-deb']='/usr/bin/dpkg-deb'
BIN['restic']='/usr/bin/restic'


def package_root(root=UPDATE_ROOT):return root/'apt'


def package_state(root=UPDATE_ROOT):
    p=package_root(root)
    if not p.exists() and not p.is_symlink():return None
    update_dir(p)
    f=p/'state.json'
    if not f.exists() and not f.is_symlink():return None
    d=json.loads(update_read(f,65536))
    require(isinstance(d,dict) and UPDATE_ID.fullmatch(d.get('id','')) and d.get('name') in PACKAGE_UNITS and d.get('phase') in PACKAGE_PHASES and VERSION.fullmatch(d.get('installed','')) and VERSION.fullmatch(d.get('candidate','')),'PACKAGE_STATE_INVALID')
    return d


def package_unit_inactive(ident):
    require(UPDATE_ID.fullmatch(ident),'PACKAGE_JOB_INVALID')
    text,rc=run('systemctl',['--no-pager','show','--property=LoadState','--property=ActiveState','routerforge-package-update-'+ident+'.service'],time.monotonic()+5)
    p=dict(line.split('=',1) for line in (text or '').splitlines() if '=' in line)
    return (rc==0 and p.get('ActiveState') in ('inactive','failed')) or (rc in (0,1) and p.get('LoadState')=='not-found' and p.get('ActiveState')=='inactive')


def package_public(d):
    if d is None:return None
    return {k:d.get(k) for k in ('id','name','installed','candidate','phase','startedAt','updatedAt','error','backupPrepared','observedVersion')}


def package_status(root=UPDATE_ROOT):
    d=package_state(root)
    if d and d['phase'] in PACKAGE_ACTIVE and time.time()-d.get('updatedAt',0)>30 and package_unit_inactive(d['id']):
        d=dict(d,phase='recovery_required',error='PACKAGE_WORKER_INTERRUPTED')
    return package_public(d)


def package_allowed(root=UPDATE_ROOT):
    d=package_state(root)
    require(d is None or d['phase'] in PACKAGE_TERMINAL,'PACKAGE_JOB_OR_RECOVERY_PENDING')


def package_installed(name,call=run,deadline=None):
    require(name in PACKAGE_UNITS,'PACKAGE_UNSUPPORTED')
    text=command_result(call,'dpkg-query',['-W','-f=${Package}\t${Version}\t${Architecture}\t${db:Status-Status}\n',name],deadline or time.monotonic()+5,'PACKAGE_NOT_INSTALLED')
    f=text.strip().split('\t');require(len(f)==4 and f[0]==name and VERSION.fullmatch(f[1]) and re.fullmatch('[a-z0-9][a-z0-9-]{0,31}',f[2]) and f[3]=='installed','PACKAGE_NOT_INSTALLED')
    return f[1],f[2]


def package_audit(call=run):
    text=command_result(call,'dpkg',['--audit'],time.monotonic()+5,'PACKAGE_DPKG_AUDIT_FAILED')
    require(not text.strip(),'PACKAGE_DPKG_NOT_CLEAN')


def package_service(name,call=run):
    if name=='restic':return 'inactive' # CLI package, no managed daemon
    text=command_result(call,'systemctl',['--no-pager','show','--property=LoadState','--property=ActiveState','--property=SubState','--property=Job',PACKAGE_UNITS[name]],time.monotonic()+5,'PACKAGE_SERVICE_UNKNOWN')
    p=dict(line.split('=',1) for line in text.splitlines() if '=' in line)
    require(p.get('LoadState')=='loaded' and p.get('ActiveState') in ('active','inactive') and p.get('Job','0') in ('','0') and (p['ActiveState']!='active' or p.get('SubState')=='running'),'PACKAGE_SERVICE_UNSTABLE')
    return p['ActiveState']


def package_plan(name,call=run,clock=time.time):
    import hashlib
    require(name in PACKAGE_UNITS,'PACKAGE_UNSUPPORTED')
    package_audit(call)
    version,arch=package_installed(name,call)
    selections=command_result(call,'dpkg',['--get-selections',name],time.monotonic()+5,'PACKAGE_SELECTION_UNKNOWN').strip().split()
    require(len(selections)==2 and selections[0] in (name,name+':'+arch) and selections[1]=='install','PACKAGE_HELD_OR_NOT_SELECTED')
    p=apt_plan(name,call)
    require(p['installed']==version and all(x['package'] in (name,name+':'+arch) for x in p['changes']) and sum(x['operation']=='Inst' for x in p['changes'])==1,'PACKAGE_MULTI_CHANGE_UNSUPPORTED')
    body={'name':name,'installed':version,'candidate':p['candidate'],'architecture':arch,'changes':p['changes'],'service':PACKAGE_UNITS[name],'serviceState':package_service(name,call),'expiresAt':(int(clock())//600+1)*600,'disruptive':True,'rollbackAutomatic':False}
    body['token']=hashlib.sha256(json.dumps(body,sort_keys=True,separators=(',',':')).encode()).hexdigest()
    return body


def package_start(name,token,confirm,root=UPDATE_ROOT,app=UPDATE_APP,planner=package_plan,launch=None):
    import uuid
    require(name in PACKAGE_UNITS and confirm is True and type(token) is str and UPDATE_TOKEN.fullmatch(token),'PACKAGE_CONFIRMATION_REQUIRED')
    require(PACKAGE_INSTALL_ENABLED,'PACKAGE_INSTALL_DISABLED_PREBETA')
    require(os.path.isfile('/usr/bin/systemd-run') and os.path.isdir('/run/systemd/system'),'UPDATE_SYSTEMD_REQUIRED')
    update_bootstrap_lockdir(create=True);update_root(root)
    with update_lock_file(root/'lock'):
        update_allowed(root);package_allowed(root)
        plan=planner(name);require(plan['token']==token,'PACKAGE_PLAN_STALE')
        p=package_root(root);p.mkdir(mode=0o700,exist_ok=True);update_dir(p)
        last=package_state(root);require(not last or last.get('planToken')!=token,'PACKAGE_TOKEN_ALREADY_USED')
        require(len(list(p.glob('job-*')))<16,'PACKAGE_HISTORY_LIMIT')
        ident=uuid.uuid4().hex;job=p/('job-'+ident);job.mkdir(mode=0o700);update_dir(job)
        update_json(job/'plan.json',plan);update_write(job/'worker.py',update_read(app/'software_inventory.py'),0o600)
        now=time.time();d={'id':ident,'name':name,'installed':plan['installed'],'candidate':plan['candidate'],'phase':'queued','startedAt':now,'updatedAt':now,'error':None,'planToken':token,'backupPrepared':False,'observedVersion':None}
        update_json(p/'state.json',d)
        cmd=['/usr/bin/systemd-run','--quiet','--no-block','--unit=routerforge-package-update-'+ident,'--property=Type=exec','--property=RuntimeMaxSec=900','--property=TimeoutStopSec=15','--property=WorkingDirectory=/','/usr/bin/python3','-B',str(job/'worker.py'),'--rfs-package-worker',ident]
        try:
            if launch:launch(cmd)
            else:subprocess.run(cmd,check=True,timeout=12,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C'})
        except (OSError,subprocess.SubprocessError):raise SoftwareError('PACKAGE_LAUNCH_OUTCOME_UNKNOWN') from None
        return package_public(d)


def package_download(name,arch,version,directory):
    # apt-get download verifies archive hashes against the configured APT indices.
    # The directory is private and empty; never execute downloaded scripts here.
    directory.mkdir(mode=0o700);update_dir(directory)
    args=['/usr/bin/apt-get','-o','APT::Get::AllowUnauthenticated=false','-o','Acquire::AllowInsecureRepositories=false','-o','Acquire::AllowDowngradeToInsecureRepositories=false','download',name+(':'+arch if arch!='all' else '')+'='+version]
    try:subprocess.run(args,cwd=directory,stdin=subprocess.DEVNULL,timeout=150,check=True,env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C','DEBIAN_FRONTEND':'noninteractive'})
    except (OSError,subprocess.SubprocessError):raise SoftwareError('PACKAGE_ARCHIVE_UNAVAILABLE') from None
    items=list(directory.iterdir());require(len(items)==1 and items[0].suffix=='.deb','PACKAGE_ARCHIVE_MISMATCH')
    f=items[0];s=f.lstat();require(stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_nlink==1 and not s.st_mode&0o022 and 0<s.st_size<=256*1024*1024,'PACKAGE_ARCHIVE_UNSAFE')
    for key,expected in (('Package',name),('Version',version),('Architecture',arch)):
        value=command_result(run,'dpkg-deb',['-f',str(f),key],time.monotonic()+5,'PACKAGE_ARCHIVE_INVALID').strip()
        require(value==expected,'PACKAGE_ARCHIVE_MISMATCH')
    return f


def package_archive_digest(path):
    import hashlib
    h=hashlib.sha256();fd=os.open(str(path),os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        st=os.fstat(f.fileno());require(stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_nlink==1 and not st.st_mode&0o022 and 0<st.st_size<=256*1024*1024,'PACKAGE_ARCHIVE_UNSAFE')
        for b in iter(lambda:f.read(1024*1024),b''):h.update(b)
    return h.hexdigest()

def package_backup_config(name,job,call=run):
    # Only dpkg-declared conffiles, bounded and root-private; no app databases.
    text=command_result(call,'dpkg-query',['-W','-f=${Conffiles}',name],time.monotonic()+5,'PACKAGE_CONFFILES_UNKNOWN')
    directory=job/'config';directory.mkdir(mode=0o700);manifest=[];total=0
    for line in text.splitlines():
        if not line.strip():continue
        m=re.fullmatch(r'\s+(/etc/[^\r\n]+?)\s+([a-f0-9]{32})(?:\s+obsolete)?\s*',line)
        require(m is not None and len(manifest)<128,'PACKAGE_CONFFILE_UNSUPPORTED')
        p=Path(m[1]);require(p.is_absolute() and '..' not in p.parts and '.' not in p.parts,'PACKAGE_CONFFILE_UNSUPPORTED')
        if not p.exists() and not p.is_symlink():manifest.append({'path':str(p),'missing':True});continue
        update_dir(p.parent,False);b=update_read(p,2*1024*1024);total+=len(b);require(total<=16*1024*1024,'PACKAGE_BACKUP_LIMIT')
        f=str(len(manifest))+'.bin';update_write(directory/f,b);manifest.append({'path':str(p),'file':f,'mode':stat.S_IMODE(p.stat().st_mode),'blob':update_blob(b)})
    update_json(directory/'manifest.json',manifest)
    for item in manifest:
        if not item.get('missing'):require(update_blob(update_read(directory/item['file'],2*1024*1024))==item['blob'],'PACKAGE_BACKUP_INVALID')


def package_verify(plan,expected,call=run):
    package_audit(call);version,arch=package_installed(plan['name'],call)
    require(version==expected and arch==plan['architecture'],'PACKAGE_VERSION_VERIFY_FAILED')
    require(package_service(plan['name'],call)==plan['serviceState'],'PACKAGE_SERVICE_VERIFY_FAILED')
    if plan['name']=='restic':command_result(call,'restic',['version'],time.monotonic()+5,'PACKAGE_RESTIC_VERSION_FAILED')
    if plan['name'].startswith('nginx'):command_result(call,'nginx',['-t','-q'],time.monotonic()+5,'PACKAGE_NGINX_CONFIG_FAILED')
    return version


def package_transaction(plan,d,root=UPDATE_ROOT,download=package_download,backup_config=package_backup_config,planner=package_plan,verify=package_verify,install=None):
    p=package_root(root);job=p/('job-'+d['id']);update_dir(job)
    def phase(value,error=None):
        d.update(phase=value,error=error,updatedAt=time.time());update_json(p/'state.json',d)
    applied=False
    try:
        fresh=planner(plan['name']);keys=('name','installed','candidate','architecture','changes','service','serviceState')
        require(all(fresh[k]==plan[k] for k in keys),'PACKAGE_PLAN_STALE')
        phase('download')
        if install is None:
            require(PACKAGE_INSTALL_ENABLED,'PACKAGE_INSTALL_DISABLED_PREBETA')
            import shutil
            require(shutil.disk_usage(job).free>=768*1024*1024,'PACKAGE_FREE_SPACE_LOW')
        old=download(plan['name'],plan['architecture'],plan['installed'],job/'old')
        new=download(plan['name'],plan['architecture'],plan['candidate'],job/'new')
        archives={'old':package_archive_digest(old),'new':package_archive_digest(new)}
        update_json(job/'archives.json',archives)
        phase('backup');backup_config(plan['name'],job)
        # Recheck the plan immediately before invoking dpkg; it installs exactly
        # the authenticated single archive, no other package resolution.
        fresh=planner(plan['name']);require(all(fresh[k]==plan[k] for k in keys),'PACKAGE_PLAN_STALE')
        require(package_archive_digest(old)==archives['old'] and package_archive_digest(new)==archives['new'],'PACKAGE_ARCHIVE_DRIFT')
        if install is None:package_verify(plan,plan['installed'])
        d['backupPrepared']=True;phase('installing');applied=True
        if install:install(new)
        else:subprocess.run(['/usr/bin/dpkg','--refuse-downgrade','--force-confold','--install',str(new)],stdin=subprocess.DEVNULL,timeout=600,check=True,env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C','DEBIAN_FRONTEND':'noninteractive','NEEDRESTART_MODE':'l'})
        phase('verify');d['observedVersion']=verify(plan,plan['candidate']);phase('applied')
    except BaseException as e:
        code=str(e) if isinstance(e,SoftwareError) and re.fullmatch(r'PACKAGE_[A-Z_]{1,80}',str(e)) else 'PACKAGE_EXECUTION_FAILED'
        phase('recovery_required' if applied else 'failed',code)
    return package_public(d)


def package_worker(ident):
    import sys
    require(os.name=='posix' and os.geteuid()==0 and UPDATE_ID.fullmatch(ident),'PACKAGE_JOB_INVALID')
    root=UPDATE_ROOT;p=package_root(root);update_dir(p);job=p/('job-'+ident);update_dir(job)
    with update_lock_file(root/'lock'):
        d=package_state(root);require(d and d['id']==ident and d['phase']=='queued','PACKAGE_JOB_MISMATCH')
        plan=json.loads(update_read(job/'plan.json',65536));require(plan['name']==d['name'] and plan['installed']==d['installed'] and plan['candidate']==d['candidate'],'PACKAGE_PLAN_INVALID')
        sys.path.insert(0,str(UPDATE_APP));import managed_proxy as mp
        try:
            with update_lock_file(update_bootstrap_lockdir()/'bootstrap.lock'),mp.Manager().lock():
                require(mp.read_file(mp.Manager().journal,private=True) is None,'PACKAGE_PROXY_RECOVERY_REQUIRED')
                last=last_operation();require(not last or last.get('state') not in ('pending','outcome_unknown','verification_failed'),'PACKAGE_SERVICE_RECONCILIATION_REQUIRED')
                previous=update_state(root);require(previous is None or previous['phase'] in UPDATE_TERMINAL,'PACKAGE_RFS_JOB_PENDING')
                require(PACKAGE_INSTALL_ENABLED,'PACKAGE_INSTALL_DISABLED_PREBETA')
                if plan['name']=='restic':
                    # No update while a backup, restore or repository operation is in flight.
                    from backup import Engine, runs, run_status, TERMINAL, Failure
                    e=Engine()
                    try:
                        with e.lock():
                            require(all(run_status(e,r['id'])['state'] in TERMINAL for r in runs(e)), 'PACKAGE_BACKUP_ENGINE_BUSY')
                            package_transaction(plan,d,root)
                    except Failure as exc:
                        raise SoftwareError('PACKAGE_BACKUP_ENGINE_BUSY') from exc
                else:
                    package_transaction(plan,d,root)
        except BaseException as e:
            if d['phase']!='queued':raise
            d.update(phase='failed',updatedAt=time.time(),error=str(e) if isinstance(e,SoftwareError) and re.fullmatch(r'PACKAGE_[A-Z_]{1,80}',str(e)) else 'PACKAGE_PRECHECK_FAILED');update_json(p/'state.json',d)
    return 0 if d['phase']=='applied' else 1


def package_reconcile(confirm,root=UPDATE_ROOT):
    import managed_proxy as mp
    require(confirm is True,'PACKAGE_CONFIRMATION_REQUIRED')
    with update_lock_file(root/'lock'),update_lock_file(update_bootstrap_lockdir()/'bootstrap.lock'),mp.Manager().lock():
        d=package_state(root);p=package_root(root);require(d is not None and package_status(root)['phase']=='recovery_required' and package_unit_inactive(d['id']),'PACKAGE_RECOVERY_NOT_READY')
        plan=json.loads(update_read(p/('job-'+d['id'])/'plan.json',65536));version,_=package_installed(d['name']);require(version in (d['installed'],d['candidate']),'PACKAGE_UNEXPECTED_VERSION')
        package_verify(plan,version);d.update(phase='acknowledged',updatedAt=time.time(),observedVersion=version,error=None);update_json(p/'state.json',d);return package_public(d)


def go_binary_metadata(path,deadline):
    # Native Go 1.18+ inline build-info reader. No execution of the application.
    # Module/version/revision are claims embedded by its builder, not signatures.
    magic=b'\xff Go buildinf:'
    fd=os.open(str(path),os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        st=os.fstat(f.fileno());require(stat.S_ISREG(st.st_mode) and st.st_uid==0 and not st.st_mode&0o022 and 0<st.st_size<=128*1024*1024,'ADAPTER_BINARY_UNTRUSTED')
        tail=b'';offset=0
        while time.monotonic()<deadline and offset<st.st_size:
            block=f.read(1024*1024)
            if not block:break
            data=tail+block;at=data.find(magic)
            while at>=0:
                pos=offset-len(tail)+at
                if pos%16==0:
                    f.seek(pos);b=f.read(64*1024)
                    if len(b)>=32 and b[15]&2:
                        def field(i):
                            length=0
                            for shift in range(0,35,7):
                                require(i<len(b),'ADAPTER_METADATA_INVALID');v=b[i];i+=1;length|=(v&127)<<shift
                                if not v&128:break
                            else:raise SoftwareError('ADAPTER_METADATA_INVALID')
                            require(length<=len(b)-i,'ADAPTER_METADATA_INVALID');return b[i:i+length],i+length
                        try:
                            _,i=field(32);raw,_=field(i);text=raw.decode('utf-8','replace')
                            # The Go linker wraps the module info with 16-byte sentinels.
                            lines=text.splitlines();mod=next((x.split('\t') for x in lines if x.startswith('mod\t')),None)
                            if mod and len(mod)>=3 and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_./~+\-]{0,159}',mod[1]):
                                rev=next((x.split('=',1)[1] for x in lines if x.startswith('build\tvcs.revision=') and '=' in x),None)
                                return {'module':mod[1],'version':mod[2] if VERSION.fullmatch(mod[2]) else None,'revision':rev if rev and re.fullmatch('[a-f0-9]{7,64}',rev) else None}
                        except (SoftwareError,ValueError):pass
                    f.seek(offset+len(block))
                at=data.find(magic,at+1)
            offset+=len(block);tail=data[-31:]
    return None


def adapter_metadata(row,call=run,deadline=None,probe=False):
    # Provenance only; image labels are not proof of an official upstream.
    info={'method':'apt' if row['packages'] else 'docker' if row['containers'] else 'rfs' if row.get('revision') else 'unconfirmed','versionSource':'dpkg' if row['packages'] else 'revision' if row.get('revision') else 'image_tag' if row['containers'] else 'unknown','components':[]}
    paths={'3x-ui':'/usr/local/x-ui/x-ui','LucX-UI':'/usr/local/lucx-ui/lucx-ui'}
    if probe and row['name'] in paths:
        try:
            meta=go_binary_metadata(Path(paths[row['name']]),deadline)
            if meta:
                info['components'].append({'name':row['name'],'source':'go_build_metadata',**meta});info['method']='binary';info['versionSource']='go_build_metadata'
        except (OSError,ValueError):pass
    if probe:
        for c in row['containers'][:3]:
            if time.monotonic()>=deadline:break
            text,rc=call('docker',['inspect','--type=container','--format','{{.Image}}',c['name']],deadline)
            image=(text or '').strip()
            if rc==0 and re.fullmatch('sha256:[a-f0-9]{64}',image):
                item={'name':c['name'],'version':None,'source':'docker_image_id','imageId':image}
                if time.monotonic()<deadline:
                    labels,lrc=call('docker',['image','inspect','--format','{{index .Config.Labels \"org.opencontainers.image.version\"}}\t{{index .Config.Labels \"org.opencontainers.image.revision\"}}',image],deadline)
                    f=(labels or '').rstrip('\r\n').split('\t')
                    if lrc==0 and len(f)==2:
                        if VERSION.fullmatch(f[0]):item['version']=f[0];item['source']='oci_label'
                        if re.fullmatch('[a-f0-9]{7,64}',f[1]):item['revision']=f[1]
                info['components'].append(item)
    return info

if __name__=='__main__':
    import sys
    if len(sys.argv)==3 and sys.argv[1]=='--rfs-package-worker':sys.exit(package_worker(sys.argv[2]))
    import sys
    if len(sys.argv)==3 and sys.argv[1] in ('--rfs-update-worker','--rfs-update-recover'):
        sys.exit(update_worker(sys.argv[2],recover=sys.argv[1]=='--rfs-update-recover'))
    raise SystemExit('UPDATE_WORKER_ARGUMENTS_INVALID')
