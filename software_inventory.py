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
 'Fail2ban':('fail2ban',), 'CrowdSec':('crowdsec',), 'Forgejo':('forgejo',), 'RouterForge Server':('routerforge-monitor','routerforge-server')}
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

def scan(call=None,online=False):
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
    if call is None and os.name=='posix' and os.geteuid()==0:
        try:operation=last_operation()
        except (ValueError,OSError) as exc:
            warnings.append('software_operation_state_unavailable')
            if nginx:
                for service in nginx['services']:service['actions']=[]
    ordered=sorted(rows.values(),key=lambda x:({'application':0,'container':1,'service':2}.get(x['kind'],3),x['name'].lower()))
    return {'schemaVersion':1,'mode':'read_only','scannedAt':datetime.now(timezone.utc).isoformat(),'rows':ordered[:MAX_ROWS],'truncated':len(ordered)>MAX_ROWS,'sources':sources,'warnings':sorted(set(warnings)),'updateSource':'local_apt_cache','mutationsSupported':False,'managementVersion':1,'lastOperation':operation}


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

def apt_plan(name,call=run):
    require(name in supported_packages(),'SOFTWARE_PACKAGE_UNSUPPORTED')
    deadline=time.monotonic()+15
    installed=command_result(call,'dpkg-query',['-W','-f=${Package}\t${Version}\t${db:Status-Status}\n',name],deadline,'SOFTWARE_PACKAGE_NOT_INSTALLED').strip().split('\t')
    require(len(installed)==3 and installed[0]==name and installed[2]=='installed' and VERSION.fullmatch(installed[1]),'SOFTWARE_PACKAGE_NOT_INSTALLED')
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
    require(any(x['operation']=='Inst' and x['package'].split(':')[0]==name for x in changes),'SOFTWARE_APT_PLAN_INVALID')
    return {'name':name,'installed':installed[1],'candidate':candidate,'changes':changes,'simulationOnly':True}
