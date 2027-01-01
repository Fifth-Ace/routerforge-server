"""Cold application migration from a trusted Ubuntu peer."""
import json
import ipaddress
import os
from pathlib import Path, PurePosixPath
import re
import shlex
import socket
import subprocess
import sys
import time
import uuid


def require(ok, message):
    if not ok:
        raise ValueError(message)


def move(stage, target, names, rollback=False):
    for name in names:
        a, b = stage / name, target / name
        if rollback:
            a, b = b, a
        if not os.path.lexists(a):
            require(b.is_dir() and not b.is_symlink(), name)
            continue
        require(a.is_dir() and not a.is_symlink() and not os.path.lexists(b), name)
        require(b.parent.resolve() == b.parent, name)
        a.rename(b)


def validate(names, units):
    require(names and units, 'Empty selection')
    for name in names:
        require(re.fullmatch(r'(?:(?:opt|srv|var/lib|var/www)/[A-Za-z0-9][\w.-]*|root/cert)', name)
                and name.split('/')[-1] not in ('routerforge-server','dpkg','apt','systemd','cloud'), name)
    for unit in units:
        require(re.fullmatch(r'[A-Za-z0-9][\w.@-]*\.(service|timer|socket)', unit)
                and not unit.startswith(('ssh','systemd','network','ufw','routerforge','dbus','cloud','getty')), unit)


def call(*args):
    return subprocess.check_output(args, text=True,stderr=subprocess.PIPE,errors='replace')



PLATFORM_ERROR='Ubuntu 24.04 x86_64 required'
SUPPORTED={'os':'ubuntu','versions':['24.04','26.04'],'arch':'x86_64'}


def platform_info(cmd):
    from backup import recovery_os,ubuntu_host
    try:release=recovery_os(cmd('cat','/etc/os-release'))
    except ValueError:release={}
    def field(value):
        return value if re.fullmatch(r'[A-Za-z0-9._+-]{1,100}',value) else None
    data=dict(os=field(release.get('ID','')),version=field(release.get('VERSION_ID','')),
              arch=field(cmd('uname','-m').strip()),kernel=field(cmd('uname','-r').strip()))
    data['compatible']=ubuntu_host(release,data['arch'])
    return data


def platform_pair(remote,local):
    return {'source':platform_info(remote),'destination':platform_info(local)}


def api_hosts(src,dst,remote,stage,platforms):
    import shutil
    def names(values):
        return sorted({v for v in values if isinstance(v,str) and re.fullmatch(r'[\w@. +:/-]{1,96}',v,re.ASCII)})[:60]
    result={}
    for side,data,cmd in [('source',src,remote),('destination',dst,call)]:
        def optional(script):
            try:return cmd('sh','-c',script).splitlines()
            except (OSError,ValueError,RuntimeError,subprocess.SubprocessError):return None
        mem=optional('cat /proc/meminfo')
        sizes={k:int(n)*1024 for k,n in re.findall(r'(?m)^(MemTotal|MemAvailable|SwapTotal|SwapFree):\s+(\d+)','\n'.join(mem or []))}
        users=optional('find /home/*/.config/systemd/user /root/.config/systemd/user /etc/systemd/user -name "*.service" -printf "%f\\n" 2>/dev/null || true')
        interfaces=optional('ls -1 /sys/class/net')
        containers=optional('docker ps -a --format "{{.Names}}"') if 'docker_store' in data else None
        software=data.get('software',{}).get('rows',[])
        apps=names(row.get('name') for row in software if row.get('kind')=='application')
        services=names(workloads(data.get('apps',[])))
        dbs=names(x for x in apps+services+(containers or []) if re.search('postgres|mariadb|mysql|redis|mongo|clickhouse',x,re.I))
        module_rows=dkms_inventory(data)
        result[side]=dict(platforms[side],ipv4=data.get('public_ipv4',[])[:12],ipv6=data.get('public_ipv6',[])[:12],
            memory=sizes,applications=apps,services=services,serviceCount=len(data['apps']),
            userUnits=names(users) if users is not None else None,databases=dbs,
            containers=names(containers) if containers is not None else None,
            volumes=names(data['docker_store']['volumes']) if 'docker_store' in data else None,
            packageCount=len(data.get('packages','').splitlines()),held=names(data.get('holds','').splitlines()),
            listenerCount=len(data.get('listeners','').splitlines()),modules=names(row.get('name') for row in module_rows),
            dkmsModules=[dict(name=row.get('name'),version=row.get('version'),registered=bool(row.get('registered')),
                              sourceKernel=row.get('source_kernel'),installedKernels=row.get('installed_kernels',[]),
                              autoinstall=bool(row.get('autoinstall')),packageOwner=bool(row.get('package_owner')))
                         for row in module_rows[:60]],
            interfaces=names(interfaces) if interfaces is not None else None,
            ufw=('Status: active' in data['ufw']) if data.get('ufw') else None,
            routeCount=len(data['routes'].splitlines()) if 'routes' in data else None,
            ruleCount=len(data['rules'].splitlines()) if 'rules' in data else None)
    # ``stage`` may live on a different mount and is not the destination's
    # available capacity.  Report the actual target filesystem here; detailed
    # migration accounting is refreshed separately once a job exists.
    result['destination']['free']=shutil.disk_usage(Path('/')).free
    return result


def refresh_inventory(job,src,dst,remote,stage):
    import software_inventory
    # Preserve the rollback baseline and the last usable presentation on probe failure.
    require(call('cat','/etc/machine-id')==dst['machine'],'Target identity changed')
    try:
        pair=platform_pair(remote,call)
        current=inspect_host(call,pair['destination'])
        current['software']=software_inventory.scan()
        hosts=api_hosts(src,current,remote,stage,pair)
    except (OSError,ValueError,RuntimeError,subprocess.SubprocessError):
        view_update(job,inventoryStale=True)
        return
    view_update(job,hosts=hosts,inventoryStale=False)


def view_update(job,**fields):
    import backup
    path=job/'presentation.json'
    data=api_read(path)
    data.update(fields)
    backup.atomic_json(path,data)


def disk_path_bytes(path):
    """Best-effort byte accounting for a local migration artifact."""
    path=Path(path)
    if not path.exists() or path.is_symlink():return 0
    try:
        value=call('du','-sx','-B1','--',str(path)).split()[0]
        return int(value)
    except (OSError,ValueError,RuntimeError,subprocess.SubprocessError):
        return 0


def disk_snapshot(path=Path('/')):
    import shutil
    try:
        usage=shutil.disk_usage(path)
        return dict(total=usage.total,used=usage.used,free=usage.free)
    except OSError:
        return dict(total=None,used=None,free=None)


def managed_swap_bytes():
    total=0
    try:text=Path('/proc/swaps').read_text(errors='replace')
    except OSError:return 0
    for line in text.splitlines()[1:]:
        fields=line.split()
        if len(fields)<5 or not fields[0].startswith('/var/lib/routerforge-server/swap/'):
            continue
        try:total+=int(fields[2])*1024
        except ValueError:continue
    return total


def disk_accounting(job,state=None,view=None):
    """Return live destination accounting without deleting anything.

    ``used`` is the complete destination filesystem usage.  The component
    fields are intentionally separate so the UI cannot present stage free
    space as if it were the host's available space.
    """
    state=state or {}
    view=view or api_read(Path(job)/'presentation.json')
    job=Path(job)
    root=disk_snapshot(Path('/'))
    stage=0 if state.get('spaceEfficient') else disk_path_bytes(job/'stage')
    rollback=sum(disk_path_bytes(job/name) for name in
                 (('direct-rollback',) if state.get('spaceEfficient') else
                  ('original','clone-rollback','activation-rollback','prior-stage')))
    rollback_estimate=int(state.get('directRollbackEstimate',0) or 0) if state.get('spaceEfficient') else 0
    job_total=disk_path_bytes(job)
    temporary=max(0,job_total-stage-rollback)
    baseline=(state.get('diskBaseline') or {}).get('used')
    if not isinstance(baseline,(int,float)):baseline=root.get('used') or 0
    incoming=view.get('planned',state.get('plannedBytes',0))
    if not isinstance(incoming,(int,float)):incoming=0
    published=0 if state.get('spaceEfficient') else (incoming if state.get('published') else 0)
    swap=managed_swap_bytes()
    current_used=root.get('used') or 0
    # Stage and rollback are already included in current_used.  The peak is
    # therefore the larger of measured usage and the conservative preflight
    # estimate for the next operation, never a hidden reservation.
    if state.get('spaceEfficient'):
        # Direct mode never reserves a second complete source tree.  The
        # incoming payload is streamed into the fenced destination and only
        # files overwritten by this operation are retained for rollback.
        estimated_peak=max(current_used,int(baseline)+int(incoming)+int(rollback)+rollback_estimate+int(temporary)+swap)
    else:
        estimated_peak=max(current_used,int(baseline)+int(stage)+int(rollback)+int(temporary)+swap,
                           int(baseline)+int(published)+int(rollback)+int(temporary)+swap)
    completed=state.get('phase')=='done'
    reclaimable=0 if state.get('cleanupAccepted') else stage+rollback
    # A completed migration no longer has a capacity reservation.  Keep the
    # measured component accounting and reclaimable artifacts, but do not
    # present the preflight peak/deficit as a current requirement.  This also
    # prevents baseline + incoming from being counted a second time after the
    # cutover has already been accepted.
    if completed:
        estimated_peak=current_used
        required_free=0
        deficit=0
    else:
        required_free=max(0,(incoming if state.get('spaceEfficient') else stage)+rollback+rollback_estimate+temporary+swap)
        deficit=max(0,estimated_peak-(root.get('total') or estimated_peak))
    return dict(measuredAt=time.time(),total=root.get('total'),used=current_used,free=root.get('free'),
                existing=int(baseline),incoming=int(incoming),staging=stage,
                published=int(published),rollback=rollback,temporary=temporary,
                managedSwap=swap,estimatedPeak=estimated_peak,
                requiredFree=required_free,
                reclaimable=reclaimable,cleanupReady=bool(
                    state.get('phase')=='done' and view.get('accepted') and view.get('reportReady')),
                rollbackEstimate=rollback_estimate,
                deficit=deficit)


def refresh_disk_accounting(job,state):
    view=api_read(Path(job)/'presentation.json')
    view_update(job,disk=disk_accounting(job,state,view))


def cleanup_migration_artifacts(job,state,progress=None):
    """Explicit, post-acceptance cleanup; rollback is retained beforehand.

    ``progress`` is intentionally a small callback instead of a second worker
    implementation.  The migration worker persists one snapshot before and
    after each artifact, so a refresh/reconnect can show the last confirmed
    boundary without running a recursive du loop.
    """
    import shutil
    job=Path(job)
    view=api_read(job/'presentation.json')
    require(state.get('phase')=='done' and view.get('accepted') and view.get('reportReady'),
            'MIGRATION_CLEANUP_NOT_READY')
    names=('stage','prior-stage','original','clone-rollback','activation-rollback','direct-rollback',
           'direct-manifest','direct-rollback-manifest','clone-dpkg','builds')
    candidates=[]
    for name in names:
        path=job/name
        if path.is_dir() and not path.is_symlink():
            candidates.append(dict(name=name,bytes=max(0,int(disk_path_bytes(path)))))
    total=sum(item['bytes'] for item in candidates)
    before=disk_snapshot(Path('/'))
    removed=[];removed_bytes=0

    def publish(stage,current='',remaining=None,error=None):
        if not progress:return
        left=remaining if remaining is not None else [x['name'] for x in candidates if x['name'] not in removed]
        payload=dict(op='cleanup',stage=stage,current=current,totalBytes=total,
                     removedBytes=removed_bytes,remainingArtifacts=left,
                     remainingBytes=max(0,total-removed_bytes),updatedAt=time.time())
        if error:payload['error']=str(error)
        progress(payload)

    publish('scanning')
    for item in candidates:
        name=item['name']; publish('removing',name)
        try:
            shutil.rmtree(job/name)
        except Exception as exc:
            publish('failed',name,error=exc)
            raise
        removed.append(name);removed_bytes+=item['bytes']
        publish('removed',name)
    publish('refreshing')
    state['cleanupAccepted']=True
    import backup
    backup.atomic_json(ROOT/'current.json',state)
    refresh_disk_accounting(job,state)
    after=disk_snapshot(Path('/'))
    measured=max(0,int(after.get('free') or 0)-int(before.get('free') or 0))
    cleanup=dict(verified=True,removed=removed,at=time.time(),
                 measuredBytes=measured,removedBytes=removed_bytes,
                 freeBefore=before.get('free'),freeAfter=after.get('free'))
    view_update(job,cleanup=cleanup)
    if progress:progress(dict(op='cleanup',stage='complete',current='',totalBytes=total,
                              removedBytes=removed_bytes,measuredBytes=measured,
                              freeBefore=before.get('free'),freeAfter=after.get('free'),
                              remainingArtifacts=[],remainingBytes=0,updatedAt=time.time(),
                              result='success'))
    return removed


def migration_history():
    """Return durable, user-visible migration history entries.

    Entries live beside the existing job directories.  Keeping the report and
    the presentation snapshot in the job directory means finalization never
    copies or mutates migration data just to build the history view.
    """
    value=api_read(ROOT/'history.json')
    rows=value.get('items',[]) if isinstance(value,dict) else []
    if not isinstance(rows,list):return []
    # H4F history entries were written before the technical/acceptance split.
    # When the finalized job is still the current checkpoint, its durable
    # jobEnded value lets us correct the displayed duration without touching
    # the job or deleting any report data.
    state=api_read(ROOT/'current.json')
    if state.get('finalized') and state.get('id') and state.get('jobEnded'):
        for index,row in enumerate(rows):
            if not isinstance(row,dict) or row.get('id')!=state['id'] or row.get('technicalDuration') is not None:continue
            started=row.get('startedAt') or state.get('jobStarted') or state['jobEnded']
            technical=max(0,state['jobEnded']-started)
            closed=row.get('endedAt') or state.get('finalizedAt') or state['jobEnded']
            rows[index]=dict(row,technicalEndedAt=state['jobEnded'],duration=round(technical,1),
                             technicalDuration=round(technical,1),acceptanceWaitSeconds=round(max(0,closed-state['jobEnded']),1))
    return rows


def record_migration_history(job,state,view,finalization,ended):
    import backup
    job=Path(job)
    report=(job/'report.txt').read_text(errors='replace') if (job/'report.txt').is_file() else ''
    started=state.get('jobStarted')
    technical_ended=state.get('jobEnded') or ended
    technical_duration=round(max(0,technical_ended-(started or technical_ended)),1)
    entry=dict(id=job.name,source=state.get('sourceName') or state.get('host',''),destination=state.get('destinationName') or state.get('destination') or socket.gethostname(),
               startedAt=started,technicalEndedAt=technical_ended,endedAt=ended,
               duration=technical_duration,technicalDuration=technical_duration,
               acceptanceWaitSeconds=round(max(0,ended-technical_ended),1),
               dataBytes=int(view.get('transferred',0) or 0),plannedBytes=int(view.get('planned',0) or 0),
               result='accepted',reportReady=bool(view.get('reportReady')),report=report,
               summary=dict(accepted=bool(view.get('accepted')),verification=view.get('verification'),
                            plannedBytes=int(view.get('planned',0) or 0),transferredBytes=int(view.get('transferred',0) or 0),
                            restoredCount=view.get('restoredCount',0),reviewCount=view.get('reviewCount',0),
                            cleanup=view.get('cleanup',{}),disk=view.get('disk',{})),
               finalization=finalization)
    rows=[entry]+[row for row in migration_history() if row.get('id')!=entry['id']]
    backup.atomic_json(ROOT/'history.json',dict(items=rows[:50]))
    return entry


def finalize_migration(req,status):
    """Close an accepted migration without performing another server action."""
    import backup
    ident=req.get('id')
    request_id=req.get('requestId','')
    require(isinstance(request_id,str) and (not request_id or API_ID.fullmatch(request_id)),'MIGRATION_INVALID')
    state=api_read(ROOT/'current.json')
    if state.get('finalized'):
        rows=migration_history()
        return dict(finalized=True,history=next((row for row in rows if row.get('id')==ident),rows[0] if rows else {}))
    require(ident and ident==status.get('id') and not status.get('active'),'MIGRATION_STALE')
    require(state.get('id')==ident and state.get('phase')=='done','MIGRATION_NOT_READY')
    job=ROOT/ident
    view=api_read(job/'presentation.json')
    require(view.get('accepted') and view.get('reportReady'),'MIGRATION_NOT_READY')
    applications=req.get('applicationsConfirmed') is True
    ssh=req.get('sshConfirmed') is True
    dns=req.get('dnsState','')
    cleanup=req.get('cleanupChoice','keep')
    require(applications and ssh,'MIGRATION_ACCEPTANCE_REQUIRED')
    require(dns in ('switched','not-required','deferred','manual'),'MIGRATION_DNS_CONFIRMATION_REQUIRED')
    require(cleanup in ('cleaned','keep'),'MIGRATION_CLEANUP_CHOICE_INVALID')
    for key in ('sourceName','destinationName'):
        value=req.get(key)
        require(value is None or isinstance(value,str) and len(value)<=256,'MIGRATION_INVALID')
    cleanup_done=bool(state.get('cleanupAccepted') or view.get('cleanup',{}).get('verified') or view.get('cleanupState')=='complete')
    if cleanup=='cleaned':require(cleanup_done,'MIGRATION_CLEANUP_NOT_READY')
    finalization=dict(applicationsConfirmed=applications,sshConfirmed=ssh,dnsState=dns,
                      cleanupChoice='cleaned' if cleanup_done else 'keep',at=time.time(),requestId=request_id)
    ended=finalization['at']
    with migration_lock(ROOT),recovery_target_lock(ROOT):
        # Re-read under both locks so a retried browser request cannot close a
        # different operation or race the existing cleanup worker.
        state=api_read(ROOT/'current.json')
        view=api_read(job/'presentation.json')
        if state.get('finalized'):
            rows=migration_history()
            return dict(finalized=True,history=next((row for row in rows if row.get('id')==ident),rows[0] if rows else {}))
        require(state.get('id')==ident and state.get('phase')=='done' and view.get('accepted') and view.get('reportReady'),'MIGRATION_STALE')
        if req.get('sourceName'):state['sourceName']=req['sourceName']
        if req.get('destinationName'):state['destinationName']=req['destinationName']
        entry=record_migration_history(job,state,view,finalization,ended)
        view_update(job,finalized=True,finalizedAt=ended,finalization=finalization)
        state.update(finalized=True,finalizedAt=ended,phase='cancelled',jobEnded=state.get('jobEnded',ended))
        backup.atomic_json(ROOT/'current.json',state)
        # The operation slot is now free.  Keep the old job directory and the
        # report; a new prepare/check will reuse the normal state machine.
        backup.atomic_json(ROOT/'api.json',{})
        backup.atomic_json(ROOT/'progress.json',{})
    return dict(finalized=True,history=entry)


def activity(job,operation,detail=''):
    # Structured events only. Command lines and raw environment never reach RPC.
    import backup
    path=job/'activity.json'
    events=api_read(path).get('events',[])
    events.append(dict(at=int(time.time()),operation=operation,detail=detail))
    backup.atomic_json(path,dict(events=events[-80:]))


def view_step(job,run,phase=None,outcome=None):
    """Persist measured intervals, excluding the wait for user input."""
    if phase:activity(job,phase)
    data=api_read(job/'presentation.json')
    steps=data.get('steps',[])
    now=time.time()
    if steps and 'ended' not in steps[-1]:
        last=steps[-1]
        if last['run']!=run:
            last.update(status='paused',ended=None)
        else:
            status=outcome or ('failed' if phase=='recovering' else 'cancelled' if phase=='cancelled' else 'success')
            last.update(status=status,ended=now)
            if status=='failed':data['failedStep']=last['phase']
    if phase and phase not in ('done','deferred','cancelled','returned','retry'):
        if not steps or steps[-1]['run']!=run:data.pop('failedStep',None)
        steps.append(dict(run=run,phase=phase,started=now,status='running'))
    data['steps']=steps[-100:]
    view_update(job,**data)


def view_result(state,task,view,active,reboot):
    phase=state.get('phase')
    error=task.get('error')
    actions=api_actions(state)
    hosts=view.get('hosts') or task.get('hosts') or {}
    incompatible=error in (PLATFORM_ERROR,'MIGRATION_PLATFORM') or any(h.get('compatible') is False for h in hosts.values())
    if active:return 'running',[]
    if incompatible and phase in ('inventory',None,'cancelled'):
        return 'failed',['check']+(['cancel'] if phase=='inventory' else [])
    if task.get('paused') or error=='MIGRATION_INTERRUPTED' or (reboot and error in (None,'MIGRATION_NOT_READY')):return 'paused',actions
    if error or task.get('cleanup'):
        partial=bool(task.get('cleanup') or state.get('published') or phase in ('done','start','resume-source','publish','recovering','retry','returned'))
        return ('partial' if partial else 'failed'),actions
    if task.get('op')=='check' and task.get('connected'):return 'connected',actions
    if phase=='cancelled':return 'cancelled',actions
    if phase=='deferred':return ('partial' if view.get('repairRequired') else 'deferred'),actions
    if phase=='ready':return 'ready',actions
    if phase=='returned':return 'returned',actions
    if phase=='done':
        return ('success' if view.get('accepted') and (state.get('source_live') or state.get('cutover') and state.get('sourceStopped')) and view.get('reportReady') else 'partial'),actions
    return ('paused' if phase else 'idle'),actions


def view_timing(view,active):
    now=time.time()
    rows=[]
    for step in view.get('steps',[]):
        status=step['status']
        end=step.get('ended')
        if status=='running':
            if active:end=now
            else:status='paused'
        rows.append(dict(phase=step['phase'],status=status,seconds=round(max(0,end-step['started']),1) if end else None))
    return rows


def inventory(cmd,platform=None):
    require((platform or platform_info(cmd))['compatible'],'Ubuntu 24.04 / 26.04 x86_64 required')
    data={key: cmd(*args.split()) for key,args in {
        'machine':'cat /etc/machine-id', 'kernel':'uname -r', 'packages':'dpkg-query -W',
        'users':'getent passwd', 'groups':'getent group', 'rules':'ip rule',
        'routes':'ip route show table all',
        'units':'systemctl list-units --type=service,timer,socket --state=active --plain --no-pager'
    }.items()}
    # Keep the historical IPv4 fields for older operations, but retain the
    # family-specific snapshots needed to restore IPv6 policy routing without
    # accidentally copying the host's main/default tables.
    for family in (4,6):
        flag='-'+str(family)
        data['rules'+str(family)] = cmd('ip',flag,'rule','show')
        data['routes'+str(family)] = cmd('ip',flag,'route','show','table','all')
    clean_host(data)
    return data


UNIT_DIR = Path('/etc/systemd/system')
ROOT = Path('/var/lib/routerforge-server/migration')
SYSTEM = re.compile(r'^(?:ssh|sshd|systemd|network|NetworkManager|ufw|routerforge-(?:monitor|management(?:-native|-stream)?)(?=[.@])|dbus|cloud|console|getty|serial-getty|polkit|rsyslog|snapd|apt|unattended-upgrades|accounts-daemon|irqbalance|multipathd|udisks2|ModemManager|qemu-guest-agent|waagent|google|amazon|user|init|lvm2|grub|fwupd|motd|dpkg|fstrim|logrotate|man-db|e2scrub|uuidd|apport|update-notifier|ua|esm|sysstat|rescue|emergency|mount|rpcbind|rpc|nfs|open-vm-tools|tuned|chrony|sssd|auditd|acpid|dhcpcd|netplan|nftables|iptables|console-setup|keyboard-setup|plymouth|setvtrgb|apparmor|kmod|procps|finalrd|ubuntu|wpa_supplicant|zfs)(?:[.@-]|$)')
UNIT = re.compile(r'[A-Za-z0-9][\w.@:-]*\.(service|timer|socket)')
EXCLUDE = ['.ssh','authorized_keys','routerforge-server','routerforge','lost+found',
           '90-rfs-*.conf','*.sock','*.pid','/var/lib/docker/overlay2/*/merged/***']


def rows(text):
    return [line.split(':') for line in text.splitlines() if line]


def packages(text):
    return dict(line.split('\t',1) for line in text.splitlines() if '\t' in line)


SQL_PATHS=('/etc/mysql','/etc/postgresql','/etc/postgresql-common','/var/lib/mysql','/var/lib/postgresql')
SQL_UNIT=re.compile(r'^(?:postgresql(?:@[^.]+)?|mysql|mariadb)\.service$')


def portable_paths(paths):
    import backup
    for name in workloads(paths):
        if any(name==p or name.startswith(p+'/') for p in SQL_PATHS):continue
        if name.startswith(('/etc/apt/trusted.gpg.d/','/etc/apt/keyrings/','/usr/share/keyrings/','/usr/lib/systemd/system/')):continue
        if name.startswith('/etc/systemd/system/') and SQL_UNIT.fullmatch(Path(name).name.removesuffix('.d')):continue
        if name.startswith(('/var/lib/mysql-','/var/lib/postgresql-','/etc/mysql-','/etc/postgresql-')):continue
        if name.startswith('/etc/apt/sources.list.d/') and not name.endswith(('.list','.sources')):continue
        backup.component_check(name not in ('/var/lib/mongodb','/var/lib/redis') and not name.startswith('/var/lib/mongodb/'),'SQL',name)
        yield name


def sql_catalog(src,cmd):
    import backup
    result=[]
    for kind,folder in [('postgresql','/var/lib/postgresql'),('mysql','/var/lib/mysql')]:
        if folder not in src['dirs']:continue
        pg=kind=='postgresql'
        package='postgresql' if pg else ('mariadb-server' if 'mariadb-server' in src['packages'] else 'mysql-server')
        try:
            if pg:
                clusters=cmd('pg_lsclusters','-h').splitlines()
                backup.component_check(len(clusters)==1 and clusters[0].split()[1:4]==['main','5432','online'],'SQL',kind)
                args=['runuser','-u','postgres','--','psql','-X','-w','-At','-d','postgres','-c']
                names=cmd(*args,"SELECT datname FROM pg_database WHERE NOT datistemplate AND datname <> 'postgres'").splitlines()
                backup.component_check(cmd(*args,"SELECT count(*) FROM pg_tables WHERE schemaname NOT IN ('pg_catalog','information_schema')").strip()=='0','SQL','postgres')
            else:
                names=cmd('mysql','--protocol=socket','-NBe','SHOW DATABASES').splitlines()
                names=[n for n in names if n not in ('mysql','sys','performance_schema','information_schema')]
            backup.component_check(names,'SQL',kind)
            for name in sorted(names):
                backup.component_check(backup.ENV_DB.fullmatch(name),'SQL',kind)
                result.append(dict(kind=kind,name=name,package=package,file=kind+'-'+name+'.dump'))
        except subprocess.CalledProcessError:
            backup.component_check(False,'SQL',kind)
    return result


def sql_snapshot(job,src,ssh,peer,probe):
    """Stream through the existing authenticated SSH connection. No remote files."""
    import backup
    folder=job/'logical'
    folder.mkdir(mode=0o700,exist_ok=True)
    for item in src.get('logical',[]):
        name=item['name']
        pg=item['kind']=='postgresql'
        command=backup.logical_dump_command(item['kind'],name,
            mysql='mariadb-dump' if item['package']=='mariadb-server' else 'mysqldump',remote=True)
        path=folder/item['file']
        temp=path.with_suffix('.partial')
        with temp.open('wb') as out:
            result=subprocess.run([*ssh,peer,shlex.join(command)],stdin=subprocess.DEVNULL,stdout=out,timeout=3600)
        backup.component_check(result.returncode==0 and temp.stat().st_size>0,'SQL',name)
        if pg:
            backup.component_check(subprocess.run(['pg_restore','--list',str(temp)],stdout=subprocess.DEVNULL).returncode==0,'SQL',name)
        if probe:temp.unlink()
        else:temp.replace(path)


def import_logical(job,src):
    import backup
    for item in src.get('logical',[]):
        marker=job/'logical'/(item['file']+'.json')
        if marker.exists():continue
        try:
            restored=backup.env_database_restore(job,item,{'_deploy_capture':{'base':'/logical'}})
        except (backup.Failure,subprocess.CalledProcessError):
            backup.component_check(False,'SQL',item['name'])
        backup.atomic_json(marker,restored)


def application_rootfs(folder,dirs,stores):
    return (folder in stores or folder.name in ('rootfs','overlay2','io.containerd.snapshotter.v1.overlayfs')
            or {'etc','usr'}<=set(dirs) and (folder/'etc/os-release').is_file())


def host_advisories(job,required,foreign):
    """Only direct systemd entry points are candidates. Never execute staged code."""
    warnings=[]
    libs=None
    stage=job/'stage'
    for name,owner in sorted(required.items()):
        if infrastructure(owner) or infrastructure(name):continue
        if not owner.endswith(' executable') or not name.startswith('/') or '..' in Path(name).parts:continue
        path=stage/name[1:]
        try:
            if (not path.is_file() or path.resolve()!=path or any(p in foreign for p in path.parents)
                    or '.so' in path.name or not path.stat().st_mode&0o111):continue
            with path.open('rb') as f:header=f.read(20)
            # Only little-endian ELF64 x86-64, System V or Linux OSABI.
            if (header[:6]!=b'\x7fELF\x02\x01' or header[7:8] not in (b'\0',b'\x03')
                    or header[18:20]!=b'>\0'):continue
            info=subprocess.run(['readelf','-WldV',str(path)],capture_output=True,timeout=10,
                                env={'LC_ALL':'C','PATH':'/usr/bin:/bin'})
            text=info.stdout.decode(errors='replace')
            # Static, foreign interpreters (including Android and FreeBSD),
            # shared objects and binaries using private search paths are opaque.
            if not re.search(r'Requesting program interpreter: /(?:usr/)?lib(?:64|/x86_64-linux-gnu)?/ld-linux-x86-64\.so\.2\]',text):continue
            if re.search(r'\((?:RUNPATH|RPATH)\)',text):continue
            if libs is None:
                libs=set(re.findall(r'(?m)^\s+(\S+) ',call('/sbin/ldconfig','-p')))
            label=owner.split()[0]
            for lib in re.findall(r'\(NEEDED\).*?\[([\w.+-]+)\]',text):
                if lib not in libs:warnings.append(label+' / '+lib)
            libc=tuple(map(int,os.confstr('CS_GNU_LIBC_VERSION').split()[-1].split('.')))
            for version in re.findall(r'Name: GLIBC_(\d+\.\d+)',text):
                if tuple(map(int,version.split('.')))>libc:warnings.append(label+' / GLIBC_'+version)
        except (OSError,ValueError,subprocess.SubprocessError):
            warnings.append(owner.split()[0]+' / readelf')
    return sorted(set(warnings))


def application_report(job,**updates):
    """Keep deployment readiness separate from acceptance after explicit activation."""
    import backup
    issues=api_read(job/'application-repairs.json')
    if not issues:
        legacy=workloads(api_read(job/'presentation.json').get('repairRequired',[]))
        if legacy:issues['legacy']=legacy
    issues.update({k:workloads(v) for k,v in updates.items()})
    backup.atomic_json(job/'application-repairs.json',issues)
    pending=sorted({item for values in issues.values() for item in values})
    view_update(job,repairRequired=pending)
    return pending


def portable_apps(job,paths,apply=False):
    import backup,sys
    required=api_read(job/'dependencies.json').get('required',{})
    foreign={job/'stage'/name[1:] for name,owner in required.items() if owner=='Docker root'}
    preserved={}
    repair=[]
    runtime='python%d.%d'%sys.version_info[:2]
    # The final pass can introduce new environments. Never rewrite a staged
    # interpreter, editable link, wheel or shebang, even on a legacy retry.
    for name in paths:
        if not name.startswith(('/opt/','/srv/','/home/','/root/','/var/www/','/usr/local/','/mnt/','/media/','/data/')):continue
        tree=job/'stage'/name[1:]
        backup.component_check(tree.parent.resolve()==tree.parent,'CHANGED',name)
        if tree.is_symlink() or any(p in foreign for p in tree.parents):continue
        for base,dirs,files in os.walk(tree,followlinks=False):
            folder=Path(base)
            dest='/'+str(folder.relative_to(job/'stage'))
            if application_rootfs(folder,dirs,foreign):
                foreign.add(folder)
                dirs.clear()
            elif 'pyvenv.cfg' in files:
                foreign.add(folder)
                dirs.clear()
                reason='UNVERIFIED'
                try:
                    backup.venv_lock(folder)
                except (backup.Failure,UnicodeError,ValueError) as error:
                    reason='COMPAT_VENV_LOCAL' if 'VENV_LOCAL' in str(error) else 'VENV'
                cfg=folder/'pyvenv.cfg'
                if cfg.is_file() and not cfg.is_symlink() and cfg.stat().st_size<=65536:
                    text=cfg.read_text(errors='replace')
                    match=re.search(r'(?m)^version\s*=\s*(3\.\d+)',text)
                    home=re.search(r'(?m)^home\s*=\s*(/[^\n]+)',text)
                    if match:
                        wanted='python'+match[1]
                        exe=folder/'bin/python'
                        if wanted!=runtime or not exe.is_file():
                            reason=wanted+' / '+reason
                        elif home and not (Path(home[1].strip())/wanted).is_file():
                            reason=wanted+' / '+reason
                preserved[dest]=reason
                if reason!='UNVERIFIED':repair.append(dest+' / '+reason)
            elif (dest.startswith(('/usr/local/lib/python','/usr/local/lib64/python')) and
                  folder.name in ('dist-packages','site-packages') and (dirs or files)):
                repair.append(dest+' / LOCAL')
                dirs.clear()
    backup.atomic_json(job/'preserved-venvs.json',preserved)
    warnings=host_advisories(job,required,foreign)
    warnings.extend(reason+' / '+name for name,reason in sorted(preserved.items()) if reason!='UNVERIFIED')
    view_update(job,abiWarnings=warnings,unverifiedEnvironments=sorted(preserved))
    application_report(job,python=repair)
    for warning in warnings:print('ABI / '+warning,flush=True)


def package_plan(src,dst,protected):
    installed = packages(dst['packages'])
    names = []
    alternatives = ({'inetutils-ping','iputils-ping'},{'inetutils-traceroute','traceroute'})
    from backup import APT_TOOL_REPLACEMENTS
    source=packages(src['packages'])
    for name in source:
        if src.get('portable'):
            import backup
            if name not in src['manual'] and not name.endswith('-dkms') and not name.startswith(('containerd.io','docker-','amneziawg','dnsutils')):continue
            if re.match(r'^(?:lib(?!reoffice)|gcc-\d|postgresql-\d|postgresql-client-\d|mysql-server-\d)',name):continue
            name=backup.target_package(name)
        if name in installed or protected(name):
            continue
        replacement=APT_TOOL_REPLACEMENTS.get(name)
        if replacement in installed or replacement in source:
            continue
        if any(name in pair and installed.keys() & pair for pair in alternatives):
            continue
        names.append(name)
    if src.get('portable'):
        names.extend(item['package'] for item in src['logical'])
        names.extend(['python3-venv','binutils'])
    return sorted(set(names))


# Names allocated by api_grant, api_issue, api_queue, resume_timer and the
# detached backup worker. Do not blanket-match rfs-* application units.
INTERNAL_UNIT=re.compile(r'(?<![\w.@:-])(?:rfs-(?:(?:source|expire|mig|migration)-[\w.@:-]+|backup-[0-9a-f]{32})'
                         r'|ssh(?:d)?(?:@[\w.:-]*)?|routerforge-(?:monitor|https-renew|management(?:-stream|-native)?(?:@[\w.:-]*)?)'
                         r'|routerforge-(?:software|package)-update-[0-9a-f]{32})\.(?:service|socket|timer)\b')
INTERNAL_PATH=re.compile(r'^(?:/?run/(?:routerforge-migration|rfs-source-[\w-]+)(?:/|$)|'
                         r'/?(?:etc|run)/systemd/system/[^/]+[.]d/90-rfs-[0-9a-f]{32}[.]conf$|'
                         r'/?(?:var/lib|opt|etc)/routerforge-server(?:/|$)|/?etc/nginx/conf.d/routerforge-api[.]conf$)')


def infrastructure(value):
    return isinstance(value,str) and bool(INTERNAL_UNIT.search(value) or INTERNAL_PATH.match(value))


def workloads(items):
    return [item for item in items if not infrastructure(item)]


def transport_endpoint(owners):
    return bool(owners) and all(x in ('sshd','sshd-session') or infrastructure(x) for x in owners)


def management_https():
    import https_api
    settings=https_api.read_state()
    return settings if settings and settings['enabled'] else None


def target_units(items):
    return [u for u in workloads(items) if u!='nginx.service' or not management_https()]


def reconcile_fences(state,https=False):
    ident=state['id']
    require(re.fullmatch('[a-f0-9]{32}',ident),'Invalid migration ID')
    changed=False
    for root in (UNIT_DIR,Path('/run/systemd/system')):
        for path in root.glob('*.d/90-rfs-'+ident+'.conf'):
            unit=path.parent.name[:-2]
            if not (infrastructure(unit) or https and unit=='nginx.service'):continue
            if path.is_symlink() or path.parent.resolve()!=path.parent or not path.is_file():continue
            if path.read_text().strip()!='[Unit]\nConditionPathExists=/run/rfs-'+ident:continue
            path.unlink(missing_ok=True)
            changed=True
    if changed:call('systemctl','daemon-reload')


def clean_host(host):
    runtime=host.get('runtime') or {}
    if 'ports' in runtime:
        runtime['ports']=[row for row in runtime['ports'] if not transport_endpoint(row[4])]
    for key in ('apps','masked','mounts','transient'):
        if key in host:host[key]=workloads(host[key])
    for key in ('units','active','enabled','definitions'):
        if isinstance(host.get(key),str):
            host[key]=''.join(line for line in host[key].splitlines(True) if not infrastructure(line))
    for row in host.get('software',{}).get('rows',[]):
        if 'services' in row:
            row['services']=[v for v in row['services'] if not infrastructure(v.get('name') if isinstance(v,dict) else v)]
    software=host.get('software',{})
    if 'rows' in software:software['rows']=[r for r in software['rows'] if not infrastructure(r.get('name'))]


def sanitize_operation(job,state,src,dst):
    import backup
    reconcile_fences(state,bool(management_https()))
    for key in ('units','enabled','guarded','paths','affected','plannedUnits'):
        if key in state:state[key]=workloads(state[key])
    for name,host in [('source',src),('target',dst)]:
        clean_host(host)
        backup.atomic_json(job/(name+'.json'),host)
    for name in ('manifest','repair-manifest'):
        path=job/name
        if path.is_file():
            lines=path.read_text().splitlines(True)
            cleaned=workloads(lines)
            if cleaned!=lines:
                tmp=job/(name+'.clean')
                tmp.write_text(''.join(cleaned))
                tmp.replace(path)
    path=job/'dependencies.json'
    if path.is_file():
        data=api_read(path)
        for key in ('roots','errors'):
            if key in data:data[key]=workloads(data[key])
        for key in ('entries','mandatory','required','optional','skipped'):
            if key in data:
                data[key]={k:v for k,v in data[key].items() if not infrastructure(k) and not infrastructure(v)}
        backup.atomic_json(path,data)
    path=job/'application-repairs.json'
    if path.is_file():
        backup.atomic_json(path,{k:workloads(v) for k,v in api_read(path).items()})
    path=job/'presentation.json'
    if path.is_file():
        view=api_read(path)
        for key in ('repairRequired','abiWarnings','restored','restoredApps'):
            if key in view:view[key]=workloads(view[key])
        for host in view.get('hosts',{}).values():
            for key in ('services','applications','userUnits'):
                if isinstance(host.get(key),list):
                    clean=workloads(host[key])
                    if key=='services':host['serviceCount']=host.get('serviceCount',len(host[key]))-len(host[key])+len(clean)
                    host[key]=clean
        backup.atomic_json(path,view)
    backup.atomic_json(job.parent/'current.json',state)


def source_plan(remote,units,src,job):
    """Refresh active services in one call. Missing units are not generic rc=5 successes."""
    units=workloads(units)
    if not units:return []
    listing=remote('systemctl','list-units','--all','--type=service,socket,timer','--plain','--no-legend','--no-pager')
    rows={parts[0]:parts[1:3] for line in listing.splitlines() if len(parts:=line.split())>=3}
    installed=set()
    if any(u not in rows and u not in src.get('transient',[]) for u in units):
        files=remote('systemctl','list-unit-files','--no-legend','--no-pager')
        installed={line.split()[0] for line in files.splitlines() if line.split()}
    active=[]
    missing=[]
    for unit in units:
        if unit not in rows and unit in installed:continue
        load,status=rows.get(unit,('not-found','inactive'))
        if load!='loaded' or status=='failed':
            if unit not in src.get('transient',[]):missing.append(unit)
        elif status in ('active','activating','reloading'):active.append(unit)
        elif status!='inactive':raise ValueError(unit+' '+status)
    application_report(job,sourceUnits=missing)
    return active


def app_units(text):
    return sorted({line.split()[0] for line in text.splitlines() if line.split()
                   and UNIT.fullmatch(line.split()[0]) and not infrastructure(line.split()[0]) and not SYSTEM.match(line.split()[0])})


def docker_store(cmd):
    return {key:sorted(set(cmd('docker',*args.split()).split())) for key,args in {
        'images':'image ls -aq --no-trunc','containers':'ps -aq --no-trunc',
        'volumes':'volume ls -q','networks':'network ls --format {{.Name}}'}.items()}


def docker_inventory(cmd):
    for delay in (0,1,2):
        time.sleep(delay)
        ids = cmd('docker','ps','-aq','--no-trunc').split()
        if not ids:
            return []
        require(all(re.fullmatch('[a-f0-9]{64}',i) for i in ids),'Container ID')
        try:
            rows = json.loads(cmd('docker','inspect','--type=container',*ids))
        except (RuntimeError,subprocess.CalledProcessError):
            if delay==2:
                raise
            continue
        if {r['Id'] for r in rows}==set(ids):
            return rows
    raise ValueError('Docker inventory changed')


def freeze_docker(src,job,cmd):
    import backup
    rows = docker_inventory(cmd)
    store = docker_store(cmd)
    require(set(store['containers'])=={r['Id'] for r in rows},'Docker inventory changed')
    # Inspect includes credentials. Keep recipes separate from reports, root-only.
    backup.atomic_json(job/'docker-private.json',rows)
    src['docker_store'] = store
    src['docker'] = [r['Id'] for r in rows if r['State']['Running']]
    src['docker_recipes'] = True


def compose_role(row):
    labels = row['Config'].get('Labels') or {}
    fields = tuple(labels.get('com.docker.compose.'+key) for key in ('project','service','container-number'))
    return fields if all(fields) else None


def docker_signature(row):
    cfg,host = row['Config'],row['HostConfig']
    mounts = sorted((m['Type'],m.get('Name') or m.get('Source'),m['Destination'],m.get('RW'))
                    for m in row.get('Mounts',[]))
    return (row['Image'],compose_role(row),cfg.get('Entrypoint'),cfg.get('Cmd'),
            sorted(cfg.get('Env') or []),cfg.get('User'),cfg.get('WorkingDir'),mounts,
            host.get('NetworkMode'),host.get('PortBindings') or {},host.get('RestartPolicy'),
            host.get('Privileged',False),sorted(host.get('CapAdd') or []),cfg.get('Healthcheck'))


def docker_body(row):
    import copy
    body = copy.deepcopy(row['Config'])
    host = body['HostConfig'] = copy.deepcopy(row['HostConfig'])
    if body.get('Hostname')==row['Id'][:12]:
        body.pop('Hostname')
    body['Image'] = row['Image']
    # Preserve anonymous volumes as well as explicitly named mounts.
    volumes = {m['Destination']:m for m in row.get('Mounts',[]) if m['Type']=='volume'}
    for mount in host.get('Mounts') or []:
        if mount.get('Target') in volumes:
            mount['Source'] = volumes.pop(mount['Target'])['Name']
    for bind in host.get('Binds') or []:
        parts = bind.split(':')
        if len(parts)>1:
            volumes.pop(parts[1],None)
    for path,mount in volumes.items():
        host['Binds'] = (host.get('Binds') or [])+[mount['Name']+':'+path+(':rw' if mount['RW'] else ':ro')]
    endpoints = {}
    for name,net in (row['NetworkSettings'].get('Networks') or {}).items():
        if name not in ('host','bridge','none'):
            endpoints[name] = {k:net[k] for k in ('Aliases','IPAMConfig','Links','DriverOpts') if net.get(k)}
    if endpoints:
        body['NetworkingConfig'] = {'EndpointsConfig':endpoints}
    return body


def create_container(cmd,row):
    import backup
    name = row['Name'].lstrip('/')
    body = docker_body(row)
    for mount in row.get('Mounts',[]):
        if mount['Type']=='volume':
            cmd('docker','volume','inspect','--format','{{.Name}}',mount['Name'])
        elif mount['Type']=='bind':
            cmd('test','-e',mount['Source'])
    if cmd is call:
        try:
            return backup.env_docker_create(name,body)
        except backup.Failure:
            raise ValueError('Docker create failed: '+name) from None
    return cmd.create_container(name,body)


def remote_create(ssh,peer,name,body):
    # Reuse the Recovery Engine client over SSH stdin. Never put env in argv.
    import backup,inspect
    code = ('import json,sys,socket,re,urllib.parse\nclass Failure(Exception): pass\n'
            'DEPLOY_NAME=re.compile('+repr(backup.DEPLOY_NAME.pattern)+')\n'
            'ENV_CONTAINER_ID=re.compile('+repr(backup.ENV_CONTAINER_ID.pattern)+')\n'
            +inspect.getsource(backup.need)+inspect.getsource(backup.env_docker_create)
            +'\nprint(env_docker_create(*json.load(sys.stdin)))')
    return subprocess.check_output([*ssh,peer,shlex.join(['python3','-I','-c',code])],
                                   input=json.dumps([name,body]),text=True).strip()


def legacy_docker(src,job,live):
    # Old operations stored only IDs. Recover identity from the cold copy,
    # then Software Inventory if ExecStop already removed the old container.
    by_id = {r['Id']:r for r in live}
    running = set(src['docker'])
    items = {c['name']:c for app in src.get('software',{}).get('rows',[]) for c in app.get('containers',[])}
    result = []
    used = set()
    for ident in sorted(set(src.get('docker_store',{}).get('containers',[]))|running):
        require(re.fullmatch('[a-f0-9]{64}',ident),'Container ID')
        row = by_id.get(ident)
        if not row:
            root = (src.get('mounts') or ['/var/lib/docker'])[0]
            path = job/'stage'/root.lstrip('/')/'containers'/ident/'config.v2.json'
            candidates = []
            if path.is_file() and path.resolve().is_relative_to((job/'stage').resolve()):
                old = json.loads(path.read_text())
                candidates = [r for r in live if r['Name']==old['Name'] and r['Image']==old['Image']]
            elif items:
                for r in live:
                    item = items.get(r['Name'].lstrip('/'))
                    if (item and item['image']==r['Config']['Image'] and
                            (item['state']=='running')==(ident in running) and r['Id'] not in used
                            and r['Id'] not in src.get('docker_store',{}).get('containers',[])):
                        candidates.append(r)
            require(len(candidates)==1,'Cannot identify legacy Docker container '+ident[:12])
            row = candidates[0]
        require(row['Id'] not in used,'Ambiguous legacy Docker identity')
        used.add(row['Id'])
        result.append(dict(row,State={'Running':ident in running}))
    return result


def reconcile_docker(cmd,src,job,apply=True):
    # Discover again after controllers and after every lifecycle change.
    # Health polling follows the logical service even if it is replaced.
    deadline = time.monotonic()+120
    while True:
        live = docker_inventory(cmd)
        waiting = reconcile_inventory(cmd,src,job,apply,live)
        if not waiting:
            return
        require(time.monotonic()<deadline,'Docker not ready: '+', '.join(waiting))
        time.sleep(3)
        apply = False


def reconcile_inventory(cmd,src,job,apply,live):
    if src.get('docker_recipes'):
        expected = json.loads((job/'docker-private.json').read_text())
        require({r['Id'] for r in expected}==set(src['docker_store']['containers']),'Docker snapshot mismatch')
    else:
        expected = legacy_docker(src,job,live)
    errors,used,waiting = [],set(),[]
    for old in sorted(expected,key=lambda r:r['State']['Running']):
        name = old['Name'].lstrip('/')
        try:
            matches = [r for r in live if r['Name']==old['Name']]
            if not matches and compose_role(old):
                matches = [r for r in live if compose_role(r)==compose_role(old)]
            require(len(matches)<=1,'ambiguous service')
            if matches:
                row = matches[0]
                require(docker_signature(row)==docker_signature(old),'configuration or image differs')
                ident,active = row['Id'],row['State']['Running']
            else:
                require(apply,'missing')
                ident,active = create_container(cmd,old),False
            require(ident not in used and re.fullmatch('[a-f0-9]{64}',ident),'ambiguous identity')
            used.add(ident)
            wanted = old['State']['Running']
            if active!=wanted:
                require(apply,'unexpected running state')
                cmd('docker','start' if wanted else 'stop',ident)
                waiting.append(name)
            elif not matches:
                waiting.append(name)
            elif wanted:
                state = row['State']
                health = (state.get('Health') or {}).get('Status')
                verdict = container_health(active,health,state.get('Paused'),state.get('Restarting'))
                if verdict=='waiting':
                    waiting.append(name)
                else:
                    require(verdict=='ready','not healthy')
        except (ValueError,RuntimeError,subprocess.CalledProcessError,OSError) as exc:
            errors.append(name+': '+(str(exc) if isinstance(exc,ValueError) else 'Docker operation failed'))
    require(not errors,'Docker: '+'; '.join(errors))
    return waiting


def verify_store(src):
    if 'docker_store' in src:
        actual = docker_store(call)
        for key,expected in src['docker_store'].items():
            if key=='containers':  # verified by role and configuration after startup
                continue
            missing = set(expected)-set(actual[key])
            require(not missing,'Docker '+key+' missing: '+', '.join(sorted(missing)))


def inventory_payload():
    import software_inventory
    source = Path(software_inventory.__file__).read_text(encoding='utf-8')
    # Load as a module, never enter the CLI worker dispatch at the end of the file.
    return ("__name__ = 'rfs_inventory_probe'\n"+source+
            "\nprint(json.dumps(scan(standalone=True),ensure_ascii=True))\n")


def remote_inventory(ssh,peer):
    payload = inventory_payload()
    return json.loads(retry(lambda:subprocess.check_output(
        [*ssh,peer,'python3 -I -S -B -'],input=payload.encode('utf-8'))))



FIREWALL_FILES = ('/etc/ufw','/etc/default/ufw')
from backup import network_links, public_addresses, container_health


def up_interfaces(cmd):
    rows = json.loads(cmd('ip','-j','link','show'))
    return {name for name,_,flags,_ in network_links(rows) if name and 'UP' in flags}


VPN_NAME = re.compile(r'^(?:awg|tun|tap|wg)[\w.-]*$')
# LucX native AWG uses an application-managed outbound interface rather than
# an awg-quick *.conf. Its name is stable evidence of an auto-bound listener;
# other interfaces without an explicit policy remain unknown/protected.
NATIVE_AWG_OUTBOUND = re.compile(r'^awgo(?:-[0-9]+)?$')


def vpn_interfaces(cmd):
    """Return VPN-like links without consulting process ownership.

    WireGuard/AmneziaWG sockets are kernel-owned and therefore commonly have
    no PID in ``ss``.  Link identity is the stable part of the evidence.
    """
    try:
        rows=json.loads(cmd('ip','-j','-d','link','show'))
    except (OSError,ValueError,RuntimeError,subprocess.SubprocessError):
        return set()
    return {name for name,kind,_,_ in network_links(rows)
            if name and (kind in ('tun','tap','wireguard','amneziawg') or VPN_NAME.fullmatch(name))}


def vpn_port_metadata(cmd,vpn,src=None):
    """Map VPN listen ports without reading private keys or peer dumps.

    ``wg/awg show all dump`` is deliberately not used here: its interface
    columns differ between implementations and the fourth/fifth field is not
    a portable listen-port field (it may be the fwmark). The specialised
    ``show all listen-port`` operation is the only live port source. A
    missing *.conf is not treated as dynamic; only an explicit config without
    ListenPort or the known LucX native ``awgo-*`` outbound is auto-bound.
    """
    vpn=set(vpn or ())
    result={}
    if not vpn:return result
    probe=r'''
for root in /etc/wireguard /etc/amnezia /etc/amneziawg; do
  for file in "$root"/*.conf; do
    test -f "$file" || continue
    name=${file##*/}; name=${name%.conf}
    port=$(sed -n -E 's/^[[:space:]]*[Ll]isten[Pp]ort[[:space:]]*=[[:space:]]*([0-9]+).*/\1/p' "$file" | head -n1)
    if test -n "$port"; then printf '%s\t%s\tfixed\n' "$name" "$port"; else printf '%s\t0\tdynamic\n' "$name"; fi
  done
done
'''
    try:
        for line in cmd('sh','-c',probe).splitlines():
            fields=line.split('\t')
            if len(fields)!=3 or fields[0] not in vpn or not re.fullmatch(r'\d{1,5}',fields[1]):
                continue
            port=int(fields[1])
            if not 0<=port<=65535:continue
            result[fields[0]]=dict(port=port,kind=fields[2])
    except (OSError,ValueError,RuntimeError,subprocess.SubprocessError):
        pass
    # Read only the specialised listen-port projection. Some installations
    # expose only one of these commands, and a failed probe is not a reason to
    # reject an otherwise valid inventory. Never fall back to ``dump``.
    current={}
    for tool in ('awg','wg'):
        try:text=cmd(tool,'show','all','listen-port')
        except (OSError,ValueError,RuntimeError,subprocess.SubprocessError):continue
        for line in text.splitlines():
            fields=line.split()
            if len(fields)!=2 or fields[0] not in vpn:continue
            try:port=int(fields[1])
            except ValueError:continue
            if not 1<=port<=65535:continue
            current[fields[0]]=port
    for name,port in current.items():
        row=result.setdefault(name,dict(kind='unknown'))
        row['current']=port
        if row.get('kind')=='fixed' and row.get('port'):continue
        if row.get('kind')=='dynamic' or NATIVE_AWG_OUTBOUND.fullmatch(name):
            row['kind']='dynamic'
            row['port']=port
        else:
            # A live port with no declared policy is protected evidence, not
            # an invitation to accept an arbitrary replacement.
            row['port']=port
    return result


def classify_vpn_ports(cmd,ports,vpn=None,src=None):
    """Attach non-secret interface/policy metadata to live UDP endpoints."""
    vpn=set(vpn if vpn is not None else vpn_interfaces(cmd))
    metadata=vpn_port_metadata(cmd,vpn,src)
    result=[]
    for family,proto,address,port,owners in ports:
        row=dict(family=family,proto=proto,address=address,port=port,
                 owners=list(owners),interface='',kind='unknown')
        if proto=='udp':
            matches=[(name,meta) for name,meta in metadata.items()
                     if meta.get('current',meta.get('port'))==port]
            if len(matches)==1:
                name,meta=matches[0]
                row['interface']=name
                row['kind']='fixed' if meta.get('kind')=='fixed' else 'dynamic'
            elif owners and not all(x in ('sshd','sshd-session') or infrastructure(x) for x in owners):
                row['kind']='fixed'
        elif owners:
            row['kind']='fixed'
        result.append(row)
    return result


def dns_report(src,dst):
    lines = []
    for family,key in [('A','public_ipv4'),('AAAA','public_ipv6')]:
        old,new = src.get(key,[]),dst.get(key,[])
        if old and new:
            lines.append(f'DNS {family}: '+', '.join(old)+' -> '+', '.join(new))
    return '\n'.join(lines) or 'DNS: no public endpoint pair detected'


def awg_tools(cmd):
    # Explicit tools used by VPN controllers are not necessarily owned by dpkg.
    text = cmd('sh','-c',r'''
for name in awg awg-quick; do
 for file in /usr/local/bin/$name /usr/bin/$name; do
  if test -f "$file" && test -x "$file"; then echo "$file"; break; fi
 done
done''')
    return [p for p in text.splitlines() if re.fullmatch(r'/usr/(?:local/)?bin/awg(?:-quick)?',p)]



DKMS_IDENT = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._+~_-]{0,100}$')
DKMS_SOURCE = re.compile(r'^/usr/src/[A-Za-z0-9][A-Za-z0-9._+~_-]{0,100}$')

# dkms.conf is shell syntax and must never be sourced during inventory.  This
# reads only declarative fields needed to restore a module, and also records
# the package owner when one exists.  It therefore works for a custom module
# whose registration in /var/lib/dkms has disappeared.
DKMS_SOURCE_PROBE = r'''
import glob,json,os,re,subprocess
ident=re.compile(r'^[A-Za-z0-9][A-Za-z0-9._+~_-]{0,100}$')
out=[]
for conf in sorted(glob.glob('/usr/src/*/dkms.conf')):
    if not os.path.isfile(conf) or os.path.islink(conf):
        continue
    folder=os.path.dirname(conf)
    if not re.fullmatch(r'/usr/src/[A-Za-z0-9][A-Za-z0-9._+~_-]{0,100}',folder):
        continue
    try: text=open(conf,encoding='utf-8',errors='replace').read(1024*1024)
    except OSError: continue
    def field(name):
        m=re.search(r'(?m)^\s*'+re.escape(name)+r'\s*=\s*["\']?([^"\'\\s#]+)',text)
        return m.group(1) if m else ''
    name,version=field('PACKAGE_NAME'),field('PACKAGE_VERSION')
    if not ident.fullmatch(name or '') or not ident.fullmatch(version or ''):
        continue
    auto=field('AUTOINSTALL').lower() in ('yes','true','1')
    modules=[]
    for m in re.finditer(r'(?m)^\s*BUILT_MODULE_NAME(?:\[[^]]+\])?\s*=\s*["\']?([^"\'\\s#]+)',text):
        if ident.fullmatch(m.group(1)): modules.append(m.group(1))
    owner=''
    try:
        probe=subprocess.run(['dpkg-query','-S',conf],capture_output=True,text=True,timeout=5)
        if probe.returncode==0: owner=probe.stdout.split(':',1)[0].strip()
    except (OSError,subprocess.SubprocessError): pass
    out.append(dict(name=name,version=version,source=folder,config=conf,
                    autoinstall=auto,built_modules=sorted(set(modules)),
                    package_owner=owner))
print(json.dumps(out,separators=(',',':')))
'''


def probe_dkms_sources(cmd):
    try:
        raw=cmd('python3','-I','-S','-c',DKMS_SOURCE_PROBE)
        data=json.loads(raw or '[]')
    except (OSError,ValueError,RuntimeError,subprocess.SubprocessError):
        return []
    if not isinstance(data,list):return []
    result=[]
    for row in data:
        if not isinstance(row,dict):continue
        name,version,source=row.get('name'),row.get('version'),row.get('source')
        if not (isinstance(name,str) and DKMS_IDENT.fullmatch(name) and
                isinstance(version,str) and DKMS_IDENT.fullmatch(version) and
                isinstance(source,str) and DKMS_SOURCE.fullmatch(source)):
            continue
        owner=row.get('package_owner','')
        result.append(dict(name=name,version=version,source=source,
                           config=source+'/dkms.conf',autoinstall=bool(row.get('autoinstall')),
                           built_modules=[x for x in row.get('built_modules',[])
                                          if isinstance(x,str) and DKMS_IDENT.fullmatch(x)],
                           package_owner=owner if isinstance(owner,str) else ''))
    return result


def parse_loaded_modules(text):
    return sorted({row.split()[0] for row in (text or '').splitlines()
                   if row.split() and DKMS_IDENT.fullmatch(row.split()[0])})


def parse_dkms_status(text):
    """Return status records without treating a directory name as evidence."""
    result=[]
    pattern=re.compile(r'^\s*([A-Za-z0-9][A-Za-z0-9._+~_-]*)(?:/|,\s*)'
                       r'([A-Za-z0-9][A-Za-z0-9._+~_-]*),\s*([^,]+),\s*([^:]+):\s*([A-Za-z]+)')
    for line in (text or '').splitlines():
        match=pattern.match(line)
        if not match:continue
        name,version,kernel,arch,state=match.groups()
        result.append(dict(name=name,version=version,kernel=kernel.strip(),
                           arch=arch.strip(),state=state.lower()))
    return result


def dkms_inventory(src):
    """Merge declarative source metadata and dkms status into safe records."""
    records=[]
    raw=src.get('dkms_modules',[])
    if isinstance(raw,str):
        try:raw=json.loads(raw)
        except ValueError:raw=[]
    if isinstance(raw,list):
        for row in raw:
            if not isinstance(row,dict):continue
            name,version,source=row.get('name'),row.get('version'),row.get('source','')
            if not (isinstance(name,str) and DKMS_IDENT.fullmatch(name) and
                    isinstance(version,str) and DKMS_IDENT.fullmatch(version)):
                continue
            if source and (not isinstance(source,str) or not DKMS_SOURCE.fullmatch(source)):continue
            records.append(dict(name=name,version=version,source=source,
                                config=row.get('config') or (source+'/dkms.conf' if source else ''),
                                autoinstall=bool(row.get('autoinstall')),
                                built_modules=list(row.get('built_modules') or []),
                                package_owner=row.get('package_owner','') or '',
                                registered=bool(row.get('registered',False)),kernels={}))
    by_key={(r['name'],r['version']):r for r in records}
    for status in parse_dkms_status(src.get('dkms','')):
        key=(status['name'],status['version'])
        row=by_key.get(key)
        if row is None:
            row=dict(name=status['name'],version=status['version'],source='',config='',
                     autoinstall=False,built_modules=[],package_owner='',registered=True,kernels={})
            records.append(row);by_key[key]=row
        row['registered']=True
        row.setdefault('kernels',{})[status['kernel']]=status['state']
        row.setdefault('arch',status['arch'])
    for row in records:
        row['installed_kernels']=sorted(k for k,v in row.get('kernels',{}).items() if v=='installed')
        row['built_kernels']=sorted(k for k,v in row.get('kernels',{}).items() if v in ('built','installed'))
        row['source_kernel']=src.get('kernel','')
        row['required']=False
    return records


def dkms_requirements(src,kernel=None):
    """Select module versions with evidence, never lexical ordering."""
    records=dkms_inventory(src)
    if not records:
        return [dict(name=name,version=version,source='/usr/src/'+name+'-'+version,
                     registered=True,required=True,source_kernel=src.get('kernel',''),
                     target_kernel=kernel or '') for name,version in working_dkms(src).items()]
    source_kernel=src.get('kernel','').strip()
    loaded=set(src.get('dkms_loaded',[]) or [])
    selected=[]
    for name in sorted({r['name'] for r in records}):
        group=[r for r in records if r['name']==name]
        installed=[r for r in group if source_kernel and r.get('kernels',{}).get(source_kernel)=='installed']
        installed_any=[r for r in group if any(state=='installed' for state in r.get('kernels',{}).values())]
        package=[r for r in group if r.get('package_owner')]
        loaded_rows=[r for r in group if name in loaded or name.replace('-','_') in loaded]
        auto=[r for r in group if r.get('autoinstall')]
        candidates=installed or installed_any or package or loaded_rows or auto or group
        if len(candidates)!=1:
            raise ValueError('DEPLOY_DKMS_VERSION_AMBIGUOUS '+name)
        row=dict(candidates[0])
        row['required']=bool(installed or installed_any or package or loaded_rows or auto)
        row['source_kernel']=source_kernel
        row['target_kernel']=kernel or ''
        selected.append(row)
    return selected


def ssh_reachable(remote,addresses,ports):
    # Only the destination's locally observed sshd endpoints. No authentication.
    if not addresses or not ports:
        return []
    probe = r"""
import json,socket,sys
ok=[]
for host,port in json.loads(sys.argv[1]):
    try:
        with socket.create_connection((host,port),timeout=3) as sock:
            if sock.recv(255).startswith(b'SSH-'):
                ok.append([host,port])
    except OSError:
        pass
print(json.dumps(ok))
"""
    return json.loads(remote('python3','-I','-c',probe,json.dumps([[a,p] for a in addresses for p in ports])))


def ensure_access(remote,dst):
    for address,port in dst.get('verified_ssh',[]):
        require(ssh_reachable(remote,[address],[port]),f'SSH unavailable: {address}:{port}')


def ssh_before_rules(text,ports):
    # Exceptions precede source-specific DROP/REJECT rules and survive ufw reload.
    output = []
    inserted = False
    in_filter = False
    for line in text.splitlines(keepends=True):
        if line.startswith('*'):
            in_filter = line.strip()=='*filter'
        if in_filter and not inserted and (line.startswith('-A ') or line.strip()=='COMMIT'):
            chain = next((x.split()[0][1:] for x in output
                          if x.startswith((':ufw-before-input ',':ufw6-before-input '))),None)
            require(chain,'Missing UFW input chain')
            for port in ports:
                output.append(f'-A {chain} -p tcp --dport {int(port)} -j ACCEPT\n')
            inserted = True
        output.append(line)
    require(inserted,'Missing UFW filter table')
    return ''.join(output)


def awg_libraries(cmd,tools):
    packages_needed = set()
    for path in tools:
        if path.endswith('/awg'):
            output = cmd('sh','-c',r'''
ldd "$1" 2>/dev/null | awk '$2=="=>" && $3~/^\// {print $3}' |
while read -r lib; do
 dpkg-query -S "$(readlink -f "$lib")" 2>/dev/null || dpkg-query -S "$lib" 2>/dev/null || true
done''','rfs',path)
            for row in output.splitlines():
                pkg = row.partition(': ')[0]
                if re.fullmatch(r'lib[a-z0-9+.-]+(?::amd64)?',pkg):
                    packages_needed.add(pkg)
    return sorted(packages_needed)



def prepare_tools(job,src):
    import backup
    import shutil
    tools = src.get('awg_tools',[])
    if not tools:
        return
    absent = [name for name in src.get('awg_libraries',[]) if
              subprocess.run(['dpkg-query','-W','-f=${db:Status-Abbrev}',name],
                             text=True,capture_output=True).stdout.strip()!='ii']
    if absent:
        backup.deploy_command(['apt-get','--no-remove','-y','install',*absent],timeout=600)
    for name in tools:
        source = job/'stage'/name[1:]
        require(source.is_file() and not source.is_symlink() and os.access(source,os.X_OK),
                'Missing executable: '+name)
        if name.endswith('-quick'):
            call('bash','-n',str(source))
        dest = Path(name)
        if not dest.is_file() or not os.access(dest,os.X_OK):
            checkpoint(job,dest)
            call('install','-m','0755','--',str(source),name)
    if any(x.endswith('-quick') for x in tools):
        dependencies = {'ip':'iproute2','bash':'bash','flock':'util-linux','resolvconf':'resolvconf',
                        'sysctl':'procps','nft':'nftables','iptables':'iptables'}
        scripts = '\n'.join((job/'stage'/x[1:]).read_text(errors='replace') for x in tools if x.endswith('-quick'))
        missing = [pkg for exe,pkg in dependencies.items() if not shutil.which(exe)
                   and re.search(r'\b'+exe+r'\b',scripts) and pkg in packages(src['packages'])]
        if missing:
            backup.deploy_command(['apt-get','--no-remove','-y','install',*missing],timeout=600)
    if any(x.endswith('/awg') for x in tools):
        call('awg','--version')


def rule_dump(cmd,family):
    binary = 'ip6tables' if family==6 else 'iptables'
    dump = cmd('sh','-c',f'if command -v {binary}-save >/dev/null; then {binary}-save -t filter; fi')
    if re.search(r'(?m)^\*',dump):
        table = re.search(r'(?ms)^\*filter\s*\n(.*?)(?:^COMMIT\b|\Z)',dump)
        dump = table[1] if table else ''
    # Query the active frontend too when save did not expose a hook. Never
    # infer live rules from /etc/ufw files or from a previous operation.
    chains,rules = anti_rules(dump)
    if not any(row[1] not in chains for row in rules):
        listing = cmd('sh','-c',f'if command -v {binary} >/dev/null; then {binary} -w 5 -t filter -S; fi')
        other,rows = anti_rules(listing)
        if not dump.strip() or any(row[1] not in other for row in rows):
            return listing
    return dump


def anti_rules(text):
    marker = re.compile(r'anti[-_. ]?scan|rkn[-_. ]?guard',re.I)
    declared,rows = set(),[]
    for line in text.splitlines():
        line = re.sub(r'^\[\d+:\d+\]\s*','',line.strip())
        if line.startswith(':'):
            declared.add(line.split()[0][1:])
        elif line.startswith('-N '):
            declared.add(line.split()[1])
        elif line.startswith('-A '):
            row = shlex.split(line)
            if len(row)<3:
                continue
            args = dict(zip(row[2:],row[3:]))
            jump = args.get('-j') or args.get('-g') or ''
            tagged = any(marker.search(args.get(key,'')) for key in ('--match-set','--comment'))
            rows.append((row,jump,tagged))
    # A custom chain can have a short name and identify itself only via
    # its ipset or a tagged jump from ufw[6]-before-input.
    owned = {name for name in declared if marker.search(name)}
    for row,jump,tagged in rows:
        if tagged:
            name = jump if row[1] in ('INPUT','ufw-before-input','ufw6-before-input') else row[1]
            if name in declared and not name.startswith('ufw') and name not in ('INPUT','OUTPUT','FORWARD'):
                owned.add(name)
    return sorted(owned),[row for row,jump,tagged in rows if
                          row[1] in owned or jump in owned or tagged or marker.search(jump)]


def firewall_snapshot(cmd):
    status = cmd('sh','-c','if command -v ufw >/dev/null; then LC_ALL=C ufw status verbose; fi')
    state = cmd('sh','-c','systemctl is-enabled ufw.service 2>/dev/null || true').strip()
    result = {'active':'Status: active' in status,'state':state,'families':{}}
    for family in (4,6):
        dump = rule_dump(cmd,family)
        chains,rules = anti_rules(dump)
        hooked = bool(re.search(r'^(?:\[\d+:\d+\]\s+)?-A INPUT .*?-j ufw6?-',dump,re.M))
        result['families'][str(family)] = dict(chains=chains,rules=rules,ufw=hooked,
            drop=bool(re.search(r'^(?::INPUT|-P INPUT) (DROP|REJECT)\b',dump,re.M)))
        result['active'] |= hooked
    return result


def live_ports(cmd,family,autobound=False):
    entries = []
    filters = ['autobound'] if autobound else []
    for line in cmd('ss','-H','-'+str(family),'-lntup',*filters).splitlines():
        fields = line.split()
        if len(fields)<5 or fields[0] not in ('tcp','udp'):
            continue
        address,_,port = fields[4].rpartition(':')
        if not port.isdigit():
            continue
        owners = re.findall(r'\("([^"]+)",pid=',line)
        entries.append((fields[0],address.strip('[]').split('%')[0],int(port),owners))
    return entries


def external_bind(address):
    if address=='*':
        return True
    try:
        ip = ipaddress.ip_address(address.strip('[]').split('%')[0])
    except ValueError:
        return False
    return not (getattr(ip,'ipv4_mapped',None) or ip).is_loopback


def ssh_listeners(cmd):
    # sshd children also own forwarding sockets. Only daemon ports and
    # externally bound ssh.socket endpoints are candidates for UFW.
    declared = set(cmd('sh','-c',"sshd -T | sed -n 's/^port //p'").split())
    ports = set()
    for family in (4,6):
        for proto,addr,port,owners in live_ports(cmd,family):
            if proto=='tcp' and 'sshd' in owners and external_bind(addr) and str(port) in declared:
                ports.add(port)
    sockets = cmd('sh','-c','systemctl list-sockets --no-legend --no-pager | grep -w ssh.socket || true')
    for addr,port in re.findall(r'(?m)^\s*(\S+):(\d+)\s+ssh[.]socket\b',sockets):
        if external_bind(addr):
            ports.add(int(port))
    return sorted(ports)


def runtime_snapshot(cmd,src):
    links = json.loads(cmd('ip','-j','-d','link','show'))
    vpn = sorted(name for name,kind,_,_ in network_links(links) if name and (
        kind in ('tun','tap','wireguard','amneziawg') or VPN_NAME.fullmatch(name)))
    result = dict(vpn=vpn,ports=[],tables=[],routing=[],port_bindings=[],
                  firewall=firewall_snapshot(cmd),fixed_bindings=True)
    for family in (4,6):
        flag = '-'+str(family)
        routes = cmd('ip',flag,'route','show','table','all')
        rules = cmd('ip',flag,'rule','show')
        for line in routes.splitlines():
            dev = re.search(r'\bdev (\S+)',line)
            table = re.search(r'\btable ([\w.-]+)',line)
            if dev and dev[1] in vpn and table and table[1] not in ('local','default','main','255','254','253'):
                result['tables'].append([family,table[1],dev[1],bool(re.search(r'\blookup '+re.escape(table[1])+r'\b',rules))])
        # Capture the complete application table and its selectors.  The
        # output of ``ip route show table N`` intentionally omits ``table N``;
        # network() adds it back when replaying the route on the destination.
        for table in sorted({row[1] for row in result['tables'] if row[0]==family}):
            table_rows=cmd('ip',flag,'route','show','table',table).splitlines()
            table_rules=[line for line in rules.splitlines()
                         if re.search(r'\b(?:lookup|table) '+re.escape(table)+r'\b',line)]
            for dev in sorted({row[2] for row in result['tables'] if row[0]==family and row[1]==table}):
                result['routing'].append(dict(family=family,table=table,dev=dev,
                                              routes=table_rows,rules=table_rules))
        # INET_DIAG_BC_AUTO checks SOCK_BINDPORT_LOCK, not a high-port cutoff.
        automatic = live_ports(cmd,family,True)
        for proto,address,port,owners in live_ports(cmd,family):
            if proto=='udp' and owners and (proto,address,port,owners) in automatic:
                continue
            if transport_endpoint(owners) or any(x in ('sshd','sshd-session','systemd','systemd-resolve','systemd-network','chronyd') for x in owners):
                continue
            if address not in ('*','0.0.0.0','::',*src.get('public_ipv4',[]),*src.get('public_ipv6',[])):
                continue
            if proto=='udp' and not owners and not vpn:
                continue
            result['ports'].append([family,proto,address,port,owners])
    result['port_bindings']=classify_vpn_ports(cmd,result['ports'],vpn,src)
    return result



def ufw_required(src):
    return src.get('runtime',{}).get('firewall',{}).get('active',False)


def check_firewall(expected,current):
    errors = []
    if expected['active'] and (not current['active'] or current['state']!='enabled'):
        errors.append('UFW disabled or masked')
    for family,baseline in expected['families'].items():
        now = current['families'][family]
        if (baseline['ufw'] and not now['ufw']) or (baseline['drop'] and baseline['ufw'] and not now['drop']):
            errors.append('IPv'+family+' UFW INPUT')
        if not set(baseline['chains']).issubset(now['chains']) or any(row not in now['rules'] for row in baseline['rules']):
            errors.append('IPv'+family+' AntiScan chains/hooks')
    return errors


def restore_hooks(job,expected,cmd=None):
    cmd = cmd or call
    if job is not None:
        import backup
        journal = job/'hooks.json'
        undo = json.loads(journal.read_text()) if journal.exists() else []
    for family,baseline in expected['families'].items():
        if not baseline['rules'] and not baseline['chains']:
            continue
        tool = 'ip6tables' if family=='6' else 'iptables'
        chains,rows = anti_rules(rule_dump(cmd,int(family)))
        def apply(args,inverse):
            cmd(tool,'-w','10',*args)
            if job is not None:
                undo.append([tool,'-w','10',*inverse])
                backup.atomic_json(journal,undo)
        for chain in baseline['chains']:
            if chain not in chains:
                apply(['-N',chain],['-X',chain])
        # Fill custom chains before installing any jumps from built-in chains.
        for rule in baseline['rules']:
            if rule[1] in baseline['chains'] and rule not in rows:
                apply(rule,['-D',*rule[1:]])
        for rule in reversed(baseline['rules']):
            if rule[1] not in baseline['chains'] and rule not in rows:
                apply(['-I',rule[1],'1',*rule[2:]],['-D',*rule[1:]])


def management_ports(ports):
    settings=management_https()
    return sorted(set(ports)|({settings['port']} if settings else set()))


def ufw_addresses(text,src,dst):
    mapping=address_map(src,dst)
    if len(dst.get('public_ipv6',[]))==1:
        mapping.update(dict.fromkeys(src.get('public_ipv6',[]),dst['public_ipv6'][0]))
    # Preserve subnet ACLs, comments and rule order. Rewrite only host tokens
    # (including the tuples used by the UFW command-line client).
    def replace(match):
        host,mask=match.groups()
        if mask and mask!=('/128' if ':' in host else '/32'):return match[0]
        return mapping.get(host,host)+(mask or '')
    return ''.join(re.sub(r'(?<!\S)([0-9a-fA-F:.]+)(/\d+)?(?=\s|$)',replace,line)
        if line.startswith(('-A ','### tuple ### ')) else line for line in text.splitlines(True))


def protect_ufw(ports):
    for file in ('before.rules','before6.rules'):
        rules=Path('/etc/ufw')/file
        if rules.is_file() and not rules.is_symlink():
            rules.write_text(ssh_before_rules(rules.read_text(),ports))


def firewall_restore(job):
    path=UNIT_DIR/'ufw.service.d'/('90-rfs-ipset-'+job.name+'.conf')
    if path.is_file():
        path.unlink()
        call('systemctl','daemon-reload')
    marker = job/'ufw-previous.json'
    hooks = job/'hooks.json'
    if hooks.exists():
        for args in reversed(json.loads(hooks.read_text())):
            subprocess.run(args,check=False,stderr=subprocess.DEVNULL)
        hooks.unlink()
    if not marker.exists():
        return
    previous = json.loads(marker.read_text())
    if not previous['active']:
        call('ufw','--force','disable')
    for name in FIREWALL_FILES:
        copy_tree(job/'ufw-original'/name[1:],Path(name),exact=True)
    if previous['active']:
        if management_https():protect_ufw(management_ports(ssh_listeners(call)))
        call('ufw','--force','enable')
        call('ufw','reload')
    if previous['state']!='enabled':
        call('systemctl','disable','ufw.service')
    if previous['state']=='masked':
        call('systemctl','mask','ufw.service')
    marker.unlink()


def restore_antiscan(job,units,ufw):
    # A successful oneshot may already be inactive in the source snapshot.
    # The transferred rules, not ActiveState, declare the set dependency.
    rules=job/'stage/etc/ufw'
    sets=set()
    if ufw:
        for path in rules.glob('*.rules'):
            for line in path.read_text().splitlines():
                sets.update(re.findall(r'--match-set\s+([^\s]+)',line.partition('#')[0]))
    config=Path('/etc/ipset.conf')
    if not sets and not any('antiscan' in u.lower() for u in units):return
    if not config.is_file() or not (job/'stage/etc/ipset.conf').is_file():
        require(not sets,'Missing AntiScan ipset.conf: '+', '.join(sorted(sets)))
        return
    call('ipset','restore','-exist','-f',str(config))
    if not sets:return
    missing=sets-set(call('ipset','list','-name').splitlines())
    require(not missing,'Missing AntiScan sets: '+', '.join(sorted(missing)))
    # UFW starts in early boot. Ordering it after an ordinary application
    # unit can form a network-pre cycle. Run the same restore in its job.
    folder=UNIT_DIR/'ufw.service.d'
    folder.mkdir(exist_ok=True)
    name='90-rfs-ipset-'+job.name+'.conf'
    path=folder/name
    require(folder.resolve()==folder and not path.is_symlink(),'Invalid UFW drop-in')
    path.write_text('[Service]\nExecStartPre=/usr/sbin/ipset restore -exist -f /etc/ipset.conf\n')
    call('systemctl','daemon-reload')


def activate_firewall(job,src,dst,units):
    restore_antiscan(job,units,ufw_required(src))
    configure_firewall(job,src,dst)
    if settings:=management_https():
        import https_api
        https_api.local_health(settings)


def configure_firewall(job,src,dst,rules_only=False):
    import backup
    if not ufw_required(src):
        return
    ports = ssh_listeners(call)
    dst['live_ssh'] = ports
    require(ports,'Cannot determine active target SSH ports')
    marker = job/'ufw-previous.json'
    if not marker.exists():
        previous = firewall_snapshot(call)
        for name in FIREWALL_FILES:
            copy_tree(Path(name),job/'ufw-original'/name[1:])
        backup.atomic_json(marker,previous)
    if rules_only:
        for part in ('before','after','user'):
            for suffix in ('.rules','6.rules'):
                name=part+suffix
                copy_tree(job/'stage/etc/ufw'/name,Path('/etc/ufw')/name)
    else:
        for name in FIREWALL_FILES:
            copy_tree(job/'stage'/name[1:],Path(name))
    # Read the actual source even if the destination had the same mtime and
    # size. Do not have 'ufw prepend' reserialize imported custom rules.
    imported={}
    for file in ('user.rules','user6.rules','before.rules','before6.rules','after.rules','after6.rules'):
        source=job/'stage/etc/ufw'/file
        if not source.is_file() or source.is_symlink():continue
        rules=Path('/etc/ufw')/file
        require(not rules.is_symlink(),'Invalid UFW file '+file)
        text=ufw_addresses(source.read_text(),src,dst)
        rules.write_text(text)
        if file.startswith('user'):imported[file]=text
    protect_ufw(management_ports(ports))
    config = Path('/etc/ufw/ufw.conf')
    config.write_text(re.sub(r'(?m)^ENABLED=.*$','ENABLED=no',config.read_text()))
    enable_ufw(ports,config,imported=True)
    for name,text in imported.items():
        require((Path('/etc/ufw')/name).read_text()==text,'UFW rewrote '+name)
        tool='ip6tables' if name=='user6.rules' else 'iptables'
        if tool=='ip6tables' and not src['runtime']['firewall'].get('families',{}).get('6',{}).get('ufw',True):continue
        for line in text.splitlines():
            if line.startswith('-A '):
                call(tool,'-w','10','-C',*shlex.split(line)[1:])


def enable_ufw(ports,config,imported=False):
    call('systemctl','unmask','ufw.service')
    call('systemctl','daemon-reload')
    call('systemctl','enable','ufw.service')
    # Write SSH exceptions into both persistent rulesets before enabling filtering.
    for port in ([] if imported else ports):
        call('ufw','--force','prepend','allow',str(port)+'/tcp')
    call('ufw','--force','enable')
    call('systemctl','start','ufw.service')
    call('ufw','reload')
    require('ENABLED=yes' in config.read_text(),'UFW not persistent')
    require('Status: active' in call('env','LC_ALL=C','ufw','status','verbose'),'UFW inactive')
    require(set(ports)<=set(ssh_listeners(call)),'SSH listener lost')


def _binding_for(bindings,row):
    family,proto,address,port,owners=row
    return next((item for item in bindings
                 if item.get('family')==family and item.get('proto')==proto
                 and item.get('address')==address and item.get('port')==port),None)


def _dynamic_binding_present(cmd,expected,current,meta):
    """Prove a changed listen port belongs to the same auto-bound interface."""
    interface=meta.get('interface','') if meta else ''
    if not interface:return False
    current_vpn=vpn_interfaces(cmd)
    if interface not in current_vpn:return False
    # live_ports() is family-scoped and returns four fields; restore the
    # family captured by the expected binding before applying interface
    # classification.
    current_meta=classify_vpn_ports(cmd,[(expected[0],*row) for row in current],current_vpn)
    for row in current_meta:
        if (row.get('proto')=='udp' and row.get('interface')==interface and
                row.get('kind')=='dynamic' and row.get('family')==expected[0] and
                row.get('address') in (expected[2],'*','0.0.0.0','::')):
            return True
    return False


def runtime_errors(src,dst,cmd=None):
    cmd = cmd or call
    expected = src['runtime']
    mapping = address_map(src,dst)
    errors = check_firewall(expected['firewall'],firewall_snapshot(cmd))
    if not set(dst['live_ssh'])<=set(ssh_listeners(cmd)):
        errors.append('SSH ports')
    actual = up_interfaces(cmd)
    for dev in expected['vpn']:
        if dev not in actual:
            errors.append('VPN '+dev)
    for family,table,dev,policy in expected['tables']:
        flag = '-'+str(family)
        routes = cmd('ip',flag,'route','show','table','all')
        rules = cmd('ip',flag,'rule','show')
        if not any(('dev '+dev+' ') in line+' ' and ('table '+table+' ') in line+' ' for line in routes.splitlines()):
            errors.append('route '+table+'/'+dev)
        if policy and not re.search(r'\blookup '+re.escape(table)+r'\b',rules):
            errors.append('policy '+table)
    endpoints = {f:[row for row in live_ports(cmd,f) if not transport_endpoint(row[3])] for f in (4,6)}
    # Do not globally discard ownerless UDP endpoints.  A kernel-owned VPN
    # listener is valid evidence; only a per-interface dynamic binding may
    # move to another port.
    bindings=expected.get('port_bindings',[])
    if expected.get('fixed_bindings') and not bindings:
        for family,rows in endpoints.items():
            automatic = live_ports(cmd,family,True)
            endpoints[family] = [row for row in rows if row[0]!='udp' or not row[3] or row not in automatic]
    # Legacy snapshots did not record auto-bind. Only accept a replacement
    # once, from the same owner and bind address, on the original machine.
    replacements = {}
    if not expected.get('fixed_bindings') and src.get('machine') and src['machine']==dst.get('machine'):
        for family in (4,6):
            replacements[family] = [row for row in live_ports(cmd,family,True) if row in endpoints[family]
                and row[0]=='udp' and row[3] and not any(
                    f==family and p=='udp' and n==row[2] for f,p,_,n,_ in expected['ports'])]
    for family,proto,addr,port,owners in expected['ports']:
        if transport_endpoint(owners):continue
        target = mapping.get(addr,addr)
        if family==6 and addr in src.get('public_ipv6',[]) and len(dst.get('public_ipv6',[]))==1:
            target = dst['public_ipv6'][0]
        if not any(p==proto and n==port and a in (target,'*','0.0.0.0','::')
                   for p,a,n,_ in endpoints[family]):
            meta=_binding_for(bindings,(family,proto,addr,port,owners))
            if meta and meta.get('kind')=='dynamic' and _dynamic_binding_present(
                    cmd,(family,proto,addr,port,owners),endpoints[family],meta):
                continue
            if proto=='udp' and owners and replacements.get(family):
                row = next((r for r in replacements[family] if r[1]==addr and set(r[3])==set(owners)),None)
                if row:
                    limits = cmd('cat','/proc/sys/net/ipv4/ip_local_port_range').split()
                    if len(limits)==2 and int(limits[0])<=port<=int(limits[1]):
                        replacements[family].remove(row)
                        print('Legacy UDP auto-bind candidate',port,'->',row[2],flush=True)
                        continue
            errors.append(f'IPv{family} {proto}/{port}')
    return errors


def start_applications(job,src,units):
    try:
        control(call,units,False,job.name)
    except (ValueError,subprocess.CalledProcessError):
        failed = [u for u in units if u in ('x-ui.service','lucx-ui.service') or u.startswith('awg-quick@')]
        failed = [u for u in failed if call('systemctl','show','--value','-p','ActiveState',u).strip()=='failed']
        if not failed or not src.get('awg_tools'):
            raise
        prepare_tools(job,src)
        call('systemctl','reset-failed',*failed)
        control(call,units,False,job.name)


def classify_applications(units):
    """Only a confirmed application exit or an unmet condition is reviewable."""
    import backup
    issues=[]
    for unit in units:
        require(UNIT.fullmatch(unit) and not SYSTEM.match(unit) and not infrastructure(unit),'Invalid service')
        props=call('systemctl','show','-p',backup.SYSTEMD_START_PROPERTIES+',LoadState',unit)
        data=backup.systemd_properties(props)
        if backup.systemd_unit_ready(unit,data):continue
        require(data.get('LoadState')=='loaded' and unit.endswith('.service') and
                not unit.startswith(('docker.','containerd.','ipset','antiscan','wg-','awg-','openvpn','mysql','mariadb','postgresql')),
                'Required service unavailable: '+unit)
        if data.get('ActiveState')=='inactive' and data.get('ConditionResult')=='no':
            print('INFO',unit,'skipped by systemd condition',flush=True)
            continue
        require(data.get('ActiveState')=='failed' and data.get('Result')=='exit-code' and
                data.get('ExecMainStatus','').isdigit() and 0<int(data['ExecMainStatus'])<200,
                'Service startup unconfirmed: '+unit)
        issues.append(unit)
    return issues


def reviewed_start(job,src,units):
    try:
        start_applications(job,src,units)
        return []
    except (ValueError,subprocess.CalledProcessError) as error:
        if isinstance(error,subprocess.CalledProcessError) and list(error.cmd)[:2]!=['systemctl','start']:raise
        if isinstance(error,ValueError) and not any(str(error)==u+' failed' or str(error)==u+' inactive' for u in units):raise
        issues=classify_applications(units)
        if not issues and isinstance(error,subprocess.CalledProcessError):raise
        return issues


def listener_diagnostics(src,cmd,errors):
    owners=sorted({name for f,p,_,n,names in src.get('runtime',{}).get('ports',[])
                   if f'IPv{f} {p}/{n}' in errors for name in names})
    details=['owners='+','.join(owners)] if owners else []
    # Report only service names, state and error categories, never environment
    # values or arbitrary journal messages.
    script=r'''
import pathlib,pwd,subprocess,re
def run(*a):
    return subprocess.run(a,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True,errors='replace',timeout=6).stdout
for marker in pathlib.Path('/var/lib/systemd/linger').glob('*'):
    try:u=pwd.getpwnam(marker.name)
    except KeyError:continue
    uid=str(u.pw_uid)
    prefix=['runuser','-u',u.pw_name,'--','env','XDG_RUNTIME_DIR=/run/user/'+uid,'systemctl','--user']
    listing=run(*prefix,'list-units','--all','--type=service','--plain','--no-legend','--no-pager')
    if not listing:print(u.pw_name,'user manager unavailable')
    for line in listing.splitlines():
        fields=line.split()
        if len(fields)<4 or ('hermes' not in fields[0].lower() and fields[2]!='failed'):continue
        unit=fields[0]
        status=run(*prefix,'show',unit,'-p','Result,ExecMainStatus,NRestarts').splitlines()
        log=run('journalctl','-b','--since=-3min','-n','60','-o','cat','_UID='+uid,'_SYSTEMD_USER_UNIT='+unit).lower()
        reason=next((key for key,pattern in [('environment',r'modulenotfounderror|importerror|environment file|failed at step exec|no such file'),
            ('configuration',r'invalid config|configuration error|parse error|validationerror|yamlerror'),
            ('bind',r'address already in use|cannot assign requested address'),
            ('permissions',r'permission denied')] if re.search(pattern,log)),None)
        print(u.pw_name,unit,fields[2],fields[3],*status,reason or '')
'''
    try:details.extend(cmd('python3','-I','-c',script).strip().splitlines())
    except (OSError,subprocess.CalledProcessError):details.append('user service diagnostics unavailable')
    return '; '.join(details)[:480]


def wait_listeners(src,cmd,check,errors):
    initial=time.monotonic()
    for _ in range(24):
        if not errors or not all(re.fullmatch(r'IPv[46] (tcp|udp)/\d+',e) for e in errors):break
        remaining=120-(time.monotonic()-initial)
        if remaining<=0:break
        time.sleep(min(5,remaining))
        errors=check()
        if not errors:
            print('Listeners ready after',round(time.monotonic()-initial,1),'s',flush=True)
            return []
    if any(re.match(r'IPv[46] (tcp|udp)/',e) for e in errors):
        reason='listener readiness timeout' if time.monotonic()-initial>=119 else 'listener diagnostics'
        errors.append(reason+' / '+listener_diagnostics(src,cmd,errors))
    return errors


def check_runtime(job,src,dst,units):
    if 'runtime' not in src:
        return
    for attempt in range(3):
        errors = runtime_errors(src,dst)
        if not errors:
            return
        if attempt==1:
            if any('AntiScan' in e for e in errors):
                for unit in units:
                    if 'antiscan-ipset-restore' in unit.lower():
                        call('systemctl','restart',unit)
                restore_hooks(job,src['runtime']['firewall'])
            if any(e.startswith(('VPN ','policy ','route ')) for e in errors):
                prepare_tools(job,src)
                for unit in units:
                    if unit in ('x-ui.service','lucx-ui.service') or unit.startswith('awg-quick@'):
                        call('systemctl','restart',unit)
                        control(call,[unit],False,job.name)
                network(job,src,dst)
        time.sleep(5)
    errors = wait_listeners(src,call,lambda:runtime_errors(src,dst),runtime_errors(src,dst))
    require(not errors,'Runtime missing: '+', '.join(errors))



def ipv4_addresses(cmd):
    return public_addresses(json.loads(cmd('ip','-j','-d','-4','address','show','scope','global')),4)


def address_map(src,dst):
    primary = [re.search(r'\bsrc (\S+)',host.get('route','')) for host in (src,dst)]
    mapping = {}
    if all(primary):
        mapping[primary[0][1]] = primary[1][1]
    public = dst.get('public_ipv4',[])
    if len(public)==1:
        mapping.update(dict.fromkeys(src.get('public_ipv4',[]),public[0]))
    return mapping


def listeners(cmd):
    result = set()
    for line in cmd('ss','-H','-4','-lntup').splitlines():
        fields = line.split()
        if len(fields)<5 or fields[0] not in ('tcp','udp'):
            continue
        address,_,port = fields[4].rpartition(':')
        if port.isdigit():
            result.add((fields[0],address.split('%')[0],int(port),'"sshd"' in line))
    return result


def binding_conflicts(mapping,source,target):
    projected = {}
    for proto,ip,port,ssh in source:
        if ssh or ip not in mapping:
            continue
        projected.setdefault((proto,mapping[ip],port),set()).add(ip)
    conflicts = []
    for (proto,ip,port),origins in sorted(projected.items()):
        occupied = any(p==proto and n==port and addr in (ip,'0.0.0.0','*')
                       for p,addr,n,_ in target)
        if len(origins)>1 or occupied:
            conflicts.append(f"{proto} {','.join(sorted(origins))} -> {ip}:{port}"+
                             (' (target occupied)' if occupied else ''))
    return conflicts


def binding_files(stage,paths):
    for name in paths:
        if name.startswith(('/var/lib/','/home/','/root/cert')):
            continue
        base = stage/name[1:]
        if base.is_symlink() or base.parent.resolve()!=base.parent:
            continue
        for path in base.rglob('*') if base.is_dir() else [base]:
            if path.suffix not in ('.conf','.cfg','.ini','.socket','.toml','.yaml','.yml','.env','.json',''):
                continue
            if path.is_symlink() or not path.is_file() or path.stat().st_size>4*1024*1024:
                continue
            if any(x.lower() in ('log','logs','history','.git','archive','backups') for x in path.parts):
                continue
            raw = path.read_bytes()
            if b'\0' in raw:
                continue
            try:
                yield raw.decode()
            except UnicodeError:
                continue


def configured_listeners(text):
    pattern = r"""(?im)^\s*["']?(listen|bind|listenstream|listendatagram|listen_address|bind_address)["']?(?:\s*[:=]\s*|[ \t]+)["']?([\d.]+):(\d{1,5})\b([^\n#]*)"""
    for key,ip,port,options in re.findall(pattern,text):
        proto = 'udp' if key.lower()=='listendatagram' or re.search(r'\budp\b',options,re.I) else 'tcp'
        yield proto,ip,int(port),False


def check_bindings(src,dst,remote,job,paths):
    mapping = address_map(src,dst)
    if not mapping:
        return
    active = listeners(remote)
    if src.get('runtime',{}).get('fixed_bindings'):
        auto = {(a,n) for p,a,n,o in live_ports(remote,4,True) if p=='udp' and o}
        active = {r for r in active if r[0]!='udp' or r[1:3] not in auto}
    candidates = set(active)
    for config in binding_files(job/'stage',paths):
        for proto,ip,port,_ in configured_listeners(config):
            if not any(addr==ip and n==port for _,addr,n,_ in active):
                candidates.add((proto,ip,port,False))
    conflicts = binding_conflicts(mapping,candidates,listeners(call))
    report = job/'ipv4-bindings.txt'
    report.write_text('\n'.join([f'{ip} -> {new}' for ip,new in mapping.items()]+conflicts)+'\n')
    print('IPv4:',mapping,flush=True)
    require(not conflicts,'IPv4 binding conflict: '+'; '.join(conflicts[:8])+' / '+str(report))


def inspect_host(cmd,platform=None):
    data = inventory(cmd,platform)
    data['public_ipv4'] = ipv4_addresses(cmd)
    data['public_ipv6'] = public_addresses(json.loads(cmd('ip','-j','-d','-6','address','show','scope','global')),6)
    data['awg_tools'] = awg_tools(cmd)
    data['packages'] = cmd('dpkg-query','-W',r'-f=${db:Status-Abbrev}${binary:Package}\t${Version}\n')
    data['packages'] = '\n'.join(x[3:] for x in data['packages'].splitlines() if x.startswith('ii '))
    masked = cmd('systemctl','list-unit-files','--state=masked','--no-legend','--no-pager')
    data['masked'] = [row.split()[0] for row in masked.splitlines() if row.split()]
    data['enabled'] = cmd('systemctl','list-unit-files','--state=enabled','--no-legend','--no-pager')
    data['active'] = cmd('systemctl','list-units','--state=running,listening,waiting','--type=service,socket,timer',
                         '--plain','--no-legend','--no-pager')
    data['route'] = cmd('sh','-c','ip -4 route get 1.1.1.1 || true')
    data['ufw'] = cmd('sh','-c','if command -v ufw >/dev/null; then LC_ALL=C ufw status verbose; fi')
    data['holds'] = cmd('apt-mark','showhold')
    data['listeners'] = cmd('ss','-Hlnptu')
    data['storage'] = cmd('df','-lPT')
    data['memory'] = cmd('cat','/proc/meminfo')
    data['dkms'] = cmd('sh','-c','if command -v dkms >/dev/null; then dkms status; fi')
    # Keep DKMS source metadata separate from the human-readable status.  The
    # latter is legitimately empty for a custom module which has not yet been
    # registered on this kernel (the incident that motivated this path).
    data['dkms_modules'] = probe_dkms_sources(cmd)
    data['dkms_sources'] = cmd('sh','-c',
        "find /usr/src -mindepth 2 -maxdepth 2 -type f -name dkms.conf -printf '%h\\n' 2>/dev/null | sort -u || true").splitlines()
    data['dkms_loaded'] = parse_loaded_modules(cmd('sh','-c','cat /proc/modules 2>/dev/null || true'))
    data['dkms_headers'] = cmd('sh','-c',
        "for p in /lib/modules/*/build/Makefile; do test -f \"$p\" && dirname \"$(dirname \"$p\")\" | sed 's#^/lib/modules/##'; done 2>/dev/null | sort -u || true").splitlines()
    data['dkms_boot_kernel'] = cmd('sh','-c',
        "for p in /vmlinuz /boot/vmlinuz; do test -L \"$p\" && readlink -f \"$p\"; done 2>/dev/null | sed -n 's#^.*/vmlinuz-##p' | head -n1")
    data['dkms_current_kernel'] = data['kernel'].strip()
    data['dkms_next_boot_kernel'] = data['dkms_boot_kernel'].strip() or data['dkms_current_kernel']
    data['docker'] = cmd('sh','-c','if systemctl is-active --quiet docker; then docker ps -q --no-trunc; fi').split()
    if 'docker.service' in app_units(data['active']):
        data['docker_store'] = docker_store(cmd)
    data['dirs'] = cmd('find','/etc','/var/lib','-maxdepth','1','-type','d').splitlines()
    data['ssh_ports'] = cmd('sh','-c',"sshd -T | sed -n 's/^port //p'")
    data['sources'] = cmd('sh','-c','cat /etc/apt/sources.list /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources 2>/dev/null || true')
    data['legacy'] = cmd('sh','-c','cat /etc/apt/sources.list 2>/dev/null || true')
    for key,command in [('sets','ipset list -name'),('forward','iptables -S FORWARD'),
                        ('nft','nft list tables')]:
        data[key] = cmd('sh','-c',command+' 2>/dev/null || true')
    data['nat'] = cmd('sh','-c','if command -v iptables-save >/dev/null; then iptables-save -t nat; fi')
    data['transient']=app_units(cmd('systemctl','list-unit-files','--state=transient','--no-legend','--no-pager'))
    clean_host(data)
    data['apps'] = app_units(data['active'])
    data['apps'].extend(u for u in app_units(data['units']) if u not in data['apps'] and
                        u.startswith(('awg-quick@','wg-quick@','openvpn@','openvpn-client@','AntiScan','antiscan')))
    data['mounts'],refs,_,_ = dependency_inputs(cmd,data['apps'])
    data['definitions'] = '\n'.join(refs)
    return data



# Re-read live dependency evidence on resume. Legacy snapshots flattened Docker
# mounts from every container and cannot distinguish active from retired binds.
def dependency_inputs(remote,units):
    units=workloads(units)
    required,optional = {},{}
    mounts = []
    definitions = ''
    if units:
        definitions = remote('systemctl','show','-p',
            'Id,FragmentPath,DropInPaths,ExecStart,EnvironmentFiles,WorkingDirectory,StateDirectory,ConfigurationDirectory,ReadWritePaths',
            *units)
        for block in definitions.split('\n\n'):
            props = {}
            for line in block.splitlines():
                key,sep,value = line.partition('=')
                if sep:
                    props[key] = (props.get(key,'')+' '+value).strip()
            owner = props.get('Id','systemd')
            for path,ignore in re.findall(r'(-?/[^\s]+)(?:\s+\(ignore_errors=(yes|no)\))?',
                                          props.get('EnvironmentFiles','')):
                table = optional if ignore=='yes' or path.startswith('-') else required
                table[path.lstrip('-')] = owner+' EnvironmentFile'
            for key in ('FragmentPath','DropInPaths','WorkingDirectory'):
                for path in props.get(key,'').split():
                    if path.startswith('/') and path!='/':
                        required[path] = owner+' '+key
            for path in re.findall(r'(?:^|\s)(?:--config(?:-file)?|-c)(?:=|\s+)(/[\w./@+-]+)',props.get('ExecStart','')):
                required[path] = owner+' ExecStart'
            for path in re.findall(r'\bpath=(/[\w./@+-]+)',props.get('ExecStart','')):
                required[path] = owner+' executable'
    if remote('sh','-c','if systemctl is-active --quiet docker; then echo running; fi').strip()=='running':
        root = remote('docker','info','--format','{{.DockerRootDir}}').strip()
        require(root.startswith('/') and root!='/','Invalid Docker root')
        mounts.append(root)
        required[root] = 'Docker root'
        listing = remote('sh','-ec',
            """ids=$(docker ps -aq --no-trunc); printf '%s\\n' "$ids" | xargs -r docker inspect --format '{{.Name}} {{.State.Running}} {{json .Mounts}}'""")
        for line in listing.splitlines():
            name,running,items = line.split(' ',2)
            for item in json.loads(items):
                path = item.get('Source','')
                if item.get('Type') not in ('bind','volume') or not path.startswith('/'):
                    continue
                mounts.append(path)
                (required if running=='true' else optional)[path] = 'Docker '+name
    refs = re.findall(r'(?<![\w.])/(?:etc|opt|srv|usr/local|root|var/lib|var/www|usr/lib/systemd/system)/[\w+./@-]+',definitions)
    for name in required:
        optional.pop(name,None)
    for table in (required,optional):
        for path in list(table):
            if infrastructure(path):del table[path]
    return workloads(dict.fromkeys(mounts)),workloads(refs),required,optional


# One remote interpreter per batch. Only metadata crosses SSH, never file contents.
PATH_PROBE = r"""
import json,os,stat,sys
out = {}
for path in sys.argv[1:]:
    try:
        info = os.stat(path)
        if os.path.islink(path):
            result = ['link',os.readlink(path),os.path.realpath(path)]
        elif stat.S_ISDIR(info.st_mode):
            result = ['dir']
        elif stat.S_ISREG(info.st_mode):
            result = ['file',info.st_size]
        else:
            result = ['special']
    except (FileNotFoundError,NotADirectoryError):
        result = ['broken' if os.path.islink(path) else 'missing']
    except OSError as exc:
        result = ['error',exc.errno]
    out[path] = result
print(json.dumps(out))
"""


def probe_paths(remote,paths):
    paths = sorted(set(paths))
    result = {}
    for i in range(0,len(paths),100):
        batch = paths[i:i+100]
        data = json.loads(remote('python3','-I','-S','-c',PATH_PROBE,*batch))
        require(data.keys()==set(batch),'Incomplete SSH manifest response')
        result.update(data)
    return result


def covered(path,roots):
    return path in roots or any(str(parent) in roots for parent in PurePosixPath(path).parents)


def stage_gaps(stage,entries,check_size=True):
    gaps = []
    for name,meta in entries.items():
        path = stage/name[1:]
        if path.parent.resolve()!=path.parent:
            gaps.append(name)
            continue
        if meta[0]=='link':
            ok = path.is_symlink() and os.readlink(path)==meta[1]
        elif meta[0]=='dir':
            ok = not path.is_symlink() and path.is_dir()
        else:
            ok = not path.is_symlink() and path.is_file() and (not check_size or path.stat().st_size==meta[1])
        if not ok:
            gaps.append(name)
    return gaps


def refresh_manifest(src,dst,remote,job,repair,save):
    mounts,refs,required,optional = dependency_inputs(remote,src['apps'])
    for path in extra_paths(src):
        required[path] = 'Network runtime'
    old = set(src.get('mounts',[])) | set(src.get('definitions','').splitlines())
    if src.get('docker_store') and not mounts:
        raise ValueError('Docker is unavailable on source. Cannot verify active mounts.')
    src['mounts'] = mounts
    src['definitions'] = '\n'.join(refs)
    roots = discover(src,dst,remote)
    if mounts:
        require(covered(mounts[0],set(roots)),'Unsupported Docker root: '+mounts[0])
    evidence = set(roots) | set(required) | set(optional) | set(refs)
    evidence = {p for p in evidence if p.startswith('/') and '..' not in PurePosixPath(p).parts}
    status = probe_paths(remote,evidence)
    # A symlink in staging must not be resolved against the target's live root.
    # Include its application-owned referent in the same transfer.
    linked = {meta[2]:name for name,meta in status.items() if meta[0]=='link' and
              meta[2].startswith(('/opt/','/srv/','/etc/','/usr/local/','/root/cert/','/var/www/','/var/lib/'))}
    if linked:
        for path,link in linked.items():
            if link in required:
                required[path] = required[link]+' via '+link
        src['definitions'] += '\n'+'\n'.join(linked)
        roots = discover(src,dst,remote)
        status.update(probe_paths(remote,(set(roots)|set(linked))-status.keys()))
    skipped = {p:'stale' for p in old-evidence if p.startswith('/')}
    errors = []
    for name,meta in status.items():
        kind = meta[0]
        if name.endswith(('.pid','.sock')) and name not in required:
            skipped[name] = 'runtime'
            continue
        if kind in ('missing','broken','error','special'):
            if name in required and kind!='special':
                errors.append(f'{required[name]}: {name} ({kind})')
            skipped[name] = ('optional ' if name in optional else '')+kind
    roots = [p for p in roots if p not in skipped]
    rootset = set(roots)
    entries = {p:meta for p,meta in status.items() if p not in skipped and covered(p,rootset)}
    for path in required:
        if path not in entries and path not in skipped and path.startswith(('/opt/','/srv/','/var/www/','/root/cert/')):
            errors.append('Required path outside transfer: '+path)
    # A nested required file remains mandatory even if rsync sends its parent tree.
    mandatory = {name:meta for name,meta in entries.items() if name in required or
                 name in ('/var/lib/docker','/var/lib/containerd','/var/lib/mysql','/var/lib/postgresql')}
    report = dict(roots=roots,entries=entries,mandatory=mandatory,required=required,
                  optional=optional,skipped=skipped,errors=errors)
    save(job/'dependencies.json',report)
    require(not errors,'Missing mandatory source dependencies: '+'; '.join(errors[:10]))
    stage = job/'stage'
    gaps = stage_gaps(stage,entries)
    if gaps:
        print('Repair staging:',len(gaps),flush=True)
        repair([p for p in gaps if not any(str(parent) in gaps for parent in PurePosixPath(p).parents)])
        gaps = stage_gaps(stage,entries)
    require(not gaps,'Staging incomplete: '+', '.join(gaps[:10]))
    src['mounts'] = [p for p in mounts if p in entries]
    save(job/'source.json',src)
    return roots



def extra_paths(src):
    paths = [p for p in src.get('awg_tools',[]) if re.fullmatch(r'/usr/(?:local/)?bin/awg(?:-quick)?',p)]
    if ufw_required(src):
        paths.extend(FIREWALL_FILES)
    return paths


def discover(src,dst,remote,protected=None):
    if protected is None:
        from backup import protected_package
        protected = protected_package
    missing = [] if src.get('portable') else package_plan(src,dst,protected)
    files = remote('sh','-c',r"""
find /opt /srv /usr/local /var/www /home /etc/apt/keyrings /etc/apt/sources.list.d /etc/apt/trusted.gpg.d /etc/cron.d /var/spool/cron/crontabs -mindepth 1 -maxdepth 1 -print 2>/dev/null
find /etc/systemd/system -maxdepth 1 \( -name '*.service' -o -name '*.timer' -o -name '*.socket' -o -name '*.d' \) -print
for x in /etc/ipset.conf /root/cert /root/.acme.sh /root/.profile /root/.bash_profile /root/.bash_login /root/.bashrc /root/.bash_aliases /root/.zprofile /root/.zshrc /root/bin /root/.local/bin /etc/letsencrypt /etc/ssl/private /etc/docker /etc/containerd /var/lib/docker /var/lib/containerd /etc/amnezia /etc/wireguard /etc/fail2ban /etc/nginx /etc/mysql /etc/postgresql /var/lib/mysql /var/lib/postgresql /var/lib/redis /var/lib/mongodb /var/lib/letsencrypt /etc/iproute2/rt_tables.d; do
  if test -e "$x"; then echo "$x"; fi
done
true""").splitlines()
    files.extend(src['mounts'])
    files.extend(re.findall(r'(?m)^(/(?:etc|usr/lib)/systemd/system/[^/\s]+\.d)/',
                            src.get('definitions','').replace('=','\n').replace(' ','\n')))
    files.extend(re.findall(r'(?:signed-by=|Signed-By:\s*)(/[^\s\]]+)',src.get('sources','')))
    files.extend(remote('sh','-c',r'''find /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly -type f 2>/dev/null |
while IFS= read -r p; do dpkg-query -S "$p" >/dev/null 2>&1 || echo "$p"; done
if test -f /etc/crontab; then echo /etc/crontab; fi''').splitlines())
    # Copy only the source trees selected from inventory evidence.  This is
    # important on hosts which retain several historical /usr/src trees: the
    # destination must not silently inherit an arbitrary old module.
    for row in dkms_requirements(src):
        source=row.get('source') or '/usr/src/'+row['name']+'-'+row['version']
        if DKMS_SOURCE.fullmatch(source):files.append(source)
    for i in range(0,len(missing),100):
        files.extend(remote('sh','-c',
            'dpkg-query -L "$@" | while IFS= read -r p; do if test -f "$p"; then echo "$p"; fi; done',
            'rfs',*missing[i:i+100]).splitlines())
    files.extend(re.findall(r'(?<![\w.])/(?:etc|opt|srv|usr/local|root|var/lib|var/www|usr/lib/systemd/system)/[\w+./@-]+',src.get('definitions','')))
    files.extend(remote('sh','-c',r'''find /usr/share/keyrings -maxdepth 1 -type f ! -name 'ubuntu*'
find /var/lib -mindepth 1 -maxdepth 1 -type d
find /etc -maxdepth 1 -type d
true''').splitlines())
    common = set(dst.get('dirs',[]))
    files = [x for x in files if x not in common or x in src['mounts'] or x in (
        '/etc/ssl/private','/etc/docker','/etc/nginx','/etc/letsencrypt','/etc/fail2ban',
        '/var/lib/docker','/var/lib/containerd','/etc/postgresql','/etc/mysql','/var/lib/mysql','/var/lib/postgresql')]
    safe = []
    for path in sorted(set(files),key=lambda x:(len(x),x)):
        if infrastructure(path):continue
        p = PurePosixPath(path)
        if '..' in p.parts or not re.fullmatch(r'/[\w+./@:-]+',path) or str(p)!=path:
            continue
        if path.startswith(('/etc/systemd/system/','/usr/lib/systemd/system/')):
            unit = p.name.removesuffix('.d')
            if not UNIT.fullmatch(unit) or SYSTEM.match(unit):
                continue
        elif path in src['mounts'] and re.match(r'^/(?:mnt|data|media)/.',path):
            pass
        elif not re.match(r'^/(?:opt|srv|home|var/www|usr/local|usr/src|var/lib|root|etc|usr/share/keyrings|var/spool/cron/crontabs)/.',path):
            continue
        if re.match(r'^/(?:etc/(?:ssh|netplan|cloud|network|ufw|apt(?!/(?:keyrings/|sources.list.d/|trusted.gpg.d/))|apt/sources.list.d/ubuntu|systemd/(?!system/)|passwd|shadow|group|gshadow|machine-id|fstab|hosts|hostname|resolv|sudo|pam|grub|default$|security|init.d$|profile.d$|ssl$|cron.d$|sysctl.d$|modules-load.d$|os-release|apparmor|dbus|polkit|kernel|udev|skel|nsswitch|logrotate.d$)|root/\.ssh|var/lib/(?:apt|dpkg|systemd|cloud|snapd|misc|dbus|dkms|ubuntu|initramfs)|(?:opt|var/lib)/routerforge|usr/share/keyrings/ubuntu)',path):
            continue
        if path.startswith(('/etc/default/grub','/etc/default/ssh','/etc/default/ufw','/etc/default/network',
                            '/etc/init.d/ssh','/etc/sysctl.d/','/etc/iptables/','/etc/nftables','/etc/modprobe.d/',
                            '/etc/rc.local','/etc/crypttab','/etc/securetty','/etc/fail2ban/action.d/routerforge')):
            continue
        if path in ('/etc/ssl/private/ssl-cert-snakeoil.key','/etc/ssh','/etc/ssl/certs','/etc/ssl/openssl.cnf') or p.name.startswith('90-rfs-'):
            continue
        if any(path.startswith(parent+'/') for parent in safe):
            continue
        safe.append(path)
    for path in extra_paths(src):
        if not covered(path,set(safe)):
            safe.append(path)
    return list(portable_paths(safe)) if src.get('portable') else safe



def retry(action, transient=(255,)):
    for attempt in range(3):
        try:
            return action()
        except subprocess.CalledProcessError as error:
            if error.returncode not in transient or attempt==2:
                raise RuntimeError(f'Transport/command failed (rc={error.returncode})') from error
            print(f'Connection interrupted. Retry {attempt+1}/2',flush=True)
            time.sleep(2**(attempt+1))


WEB_CACHE = 'opt/mtproxyl/.web-public-ip'


def adapt_cache(text,mapping):
    # MTProxyL web_public_ip_cached: epoch domain|custom|check|servers|bind ip.
    # Preserve the timestamp, domain and separators; never extend cache lifetime.
    match = re.fullmatch(r'(\s*)(?:(\d+\s+)(\S+)([ \t]+))?([\d.]+)(\s*)',text)
    if not match:
        return text
    key = match[3]
    prefix = match[1]
    if key:
        fields = key.split('|')
        if len(fields)!=5:
            return text
        for index in (1,3,4):
            fields[index] = ','.join(mapping.get(x,x) for x in fields[index].split(','))
        prefix += match[2]+'|'.join(fields)+match[4]
    return prefix+mapping.get(match[5],match[5])+match[6]


def adapt(path,old,new,issues=None,mapping=None,review_only=False):
    if path.is_symlink() or not path.is_file() or path.stat().st_size>4*1024*1024:
        return
    if any(x.lower() in ('log','logs','history','.git','archive','backups') for x in path.parts):
        return
    if path.suffix not in ('','.conf','.cfg','.ini','.service','.socket','.sh','.json','.yaml','.yml','.env',
                           '.rules','.network','.toml','.local','.list') and path.name!='.env':
        return
    raw = path.read_bytes()
    if b'\0' in raw:
        return
    try:
        text = raw.decode()
    except UnicodeError:
        return
    if not review_only and path.parent.name=='mtproxyl' and path.name=='.web-public-ip':
        changed = adapt_cache(text,mapping or {})
        if changed!=text:
            path.write_bytes(changed.encode())
        return
    out = []
    fields = {
        'src':r'listen|listenstream|listendatagram|bind|local_address|listen_address|bind_address|external_ip|public_ip',
        'dev':r'interface|bind_interface|outbound_interface|wan_iface'}
    if path.parent.name=='mtproxyl' and path.name=='nft-rules.conf':
        fields['src'] += r'|(?:define\s+|export\s+)?ZAPRET2_FILTER_IP'
    tokens = []
    for key,names in fields.items():
        a,b = (re.search(r'\b'+key+r' (\S+)',r) for r in (old,new))
        changes = mapping if key=='src' and mapping is not None else (
            {a[1]:b[1]} if a and b else {})
        prefix = r'^\s*["\x27]?(?:'+names+r')["\x27]?(?:\s*[:=]\s*|\s+)["\x27]?'
        if key=='dev':
            prefix += r'|^\s*(?:ip\s+(?:-\d\s+)?(?:link|route|addr)\b[^;#]*?\bdev|(?:PostUp|PostDown)\s*=\s*iptables\b[^;#]*?\s-[io])\s+'
        for previous,current in changes.items():
            if previous==current:
                continue
            token = r'(?<![\w.-])'+re.escape(previous)+r'(?![\w.-])'
            tokens.append((re.compile(token),re.compile('('+prefix+')'+token,re.I),current))
    for number,line in enumerate(text.splitlines(True),1):
        active = line.split('#',1)[0]
        if not active.strip() or active.lstrip().startswith((';','//')):
            out.append(line)
            continue
        if not review_only and path.parent.name=='mtproxyl' and path.name=='nft-rules.conf' and mapping:
            assignment = re.fullmatch(r'(\s*(?:define\s+|export\s+)?ZAPRET2_FILTER_IP\s*=\s*["\x27]?\{?\s*)([\d., \t]+?)(\s*\}?["\x27]?;?\s*(?:#[^\n]*)?\n?)',line)
            if assignment:
                addresses = [x.strip() for x in assignment[2].split(',')]
                if all(x in mapping for x in addresses):
                    line = assignment[1]+', '.join(dict.fromkeys(mapping[x] for x in addresses))+assignment[3]
                    out.append(line)
                    continue
        for token,field,value in tokens:
            if not token.search(active):
                continue
            if not review_only and not re.search(r'(?i)secret|token|password|private.?key|client|peer|credential|://',active):
                line = field.sub(lambda m:m[1]+value,line,count=1)
            if issues is not None and token.search(line.split('#',1)[0]):
                issues.add((str(path),number))
        out.append(line)
    if ''.join(out)!=text:
        path.write_bytes(''.join(out).encode())
    return any(token.search(text) for token,_,_ in tokens)


def cache_status(path,mapping):
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size>4096:
            return 'absent'
        fields = path.read_text().split()
    except (OSError,UnicodeError):
        return 'unreadable'
    if fields and fields[-1] in mapping.values():
        return 'destination'
    if fields and fields[-1] in mapping:
        return 'source'
    return 'unknown'


def review_live(job,src,dst,root=Path('/')):
    # Re-check the deployed files, including changes made by startup scripts.
    # Only paths and line numbers leave this function.
    manifest = job/'review-files.json'
    names = set(json.loads(manifest.read_text())) if manifest.exists() else set()
    review = job/'review.json'
    if review.exists():
        names.update(path for path,_ in json.loads(review.read_text()))
    if (job/'stage'/WEB_CACHE).is_file():
        names.add(WEB_CACHE)
    issues = set()
    mapping = address_map(src,dst)
    for name in sorted(names):
        path = root/name
        if not path.is_relative_to(root) or '..' in path.parts or path.parent.resolve()!=path.parent:
            continue
        try:
            adapt(path,src.get('route',''),dst.get('route',''),issues,mapping,review_only=True)
        except OSError:
            print('Review unavailable:',name,flush=True)
    return [(str(Path(path).relative_to(root)),line) for path,line in sorted(issues)]


def resources(stage,paths):
    import shutil
    mem = dict(re.findall(r'(?m)^(MemAvailable|SwapFree):\s+(\d+)',Path('/proc/meminfo').read_text()))
    ram,swap = (int(mem[k])//1024 for k in ('MemAvailable','SwapFree'))
    print(f'RAM {ram} MiB + swap {swap} MiB available',flush=True)
    require(ram+swap>=128,'Insufficient available memory for migration')
    # Stage and rollback copies may be on a different filesystem from live data.
    needed = {}
    journal = stage.parent/'original.json'
    checkpointed = json.loads(journal.read_text()) if journal.exists() else {}
    def reserve(parent,size):
        while not parent.exists():
            parent = parent.parent
        dev = parent.stat().st_dev
        folder,total = needed.get(dev,(parent,0))
        needed[dev] = folder,total+size
    def size(path):
        return int(call('du','-sx','-B1','--',str(path)).split()[0])
    for name in paths:
        staged = stage/name[1:]
        live = Path(name)
        if not exists(staged) or name.startswith(('/etc/apt/','/usr/share/keyrings/','/usr/src/')):
            continue
        require(live.parent.resolve()==live.parent and staged.parent.resolve()==staged.parent,name)
        reserve(live.parent,size(staged))
        if name not in checkpointed and exists(live):
            reserve(stage,size(live))
    for folder,total in needed.values():
        free = shutil.disk_usage(folder).free
        print(f'{folder}: free {free//2**20} MiB, copy + rollback {total//2**20} MiB')
        require(free>total+256*2**20,'Insufficient free space on '+str(folder))


def open_sqlite(remote):
    import backup
    return backup.sqlite_open_paths(remote)


def clone_sqlite(job,active,paths=('/',)):
    import backup
    stage=job/'stage'
    warnings=[]
    failed=[]
    verified=0
    roots={PurePosixPath(name) for name in paths}
    roots={path for path in roots if roots.isdisjoint(path.parents)}
    excluded={PurePosixPath(name) for name in (*CLONE_HOST,*(api_read(job/'clone-excludes.json') or ()))
              if name.startswith('/')}
    def included(path):
        logical=PurePosixPath(path)
        lineage=(logical,*logical.parents)
        return not roots.isdisjoint(lineage) and excluded.isdisjoint(lineage)
    def scan_error(exc):
        raise exc
    prior=api_read(job/'source.json')
    addresses=[ip for ip in prior.get('public_ipv4',[])+prior.get('public_ipv6',[]) if isinstance(ip,str)]
    pending={name for name in active if included(name)}
    for root in sorted(roots):
        folder=stage.joinpath(*root.parts[1:])
        if folder.resolve()!=folder or not folder.exists():continue
        tree=os.walk(folder,onerror=scan_error) if folder.is_dir() else [(folder.parent,[],[folder.name])]
        for base,dirs,files in tree:
            directory=Path(base)
            dirs[:]=[d for d in dirs if included('/'+(directory/d).relative_to(stage).as_posix())]
            for name in files:
                path=directory/name
                if path.suffix.lower() not in backup.SQLITE_SUFFIXES:continue
                rel='/'+path.relative_to(stage).as_posix()
                if path.is_symlink() or not path.is_file() or not included(rel):continue
                was_active=rel in pending
                pending.discard(rel)
                with path.open('rb') as stream:
                    header_ok=stream.read(len(backup.SQLITE_HEADER))==backup.SQLITE_HEADER
                if not header_ok:
                    if was_active:failed.append(rel+' / invalid SQLite header')
                    continue
                if addresses:
                    with path.open('rb') as db:
                        tail=b''
                        while block:=db.read(1024*1024):
                            data=tail+block
                            matches=[ip for ip in addresses if ip.encode() in data]
                            if matches:
                                warnings.append(rel+' / IP: '+', '.join(matches))
                                break
                            tail=data[-64:]
                problem=backup.sqlite_snapshot_check(path,job)
                if problem:
                    (failed if was_active else warnings).append(rel+' / '+problem)
                else:verified+=1
    failed.extend(name+' / missing staged database' for name in sorted(pending))
    backup.atomic_json(job/'sqlite-check.json',dict(verified=verified,warnings=warnings,activeErrors=failed))
    view_update(job,sqlite=verified,sqliteWarnings=warnings[:100],sqliteWarningCount=len(warnings))
    return ['SQLite / '+item for item in failed]


def drop_expired_error(view):
    old=view.get('rollbackError') or {}
    if re.search(r'\brfs-(?:source|expire|mig|migration)-[\w.-]+\.(?:service|timer)\b',old.get('detail','')):
        view.pop('rollbackError',None)


def full_report(job):
    """The full tree supersedes selective repair advice. Preserve current unit findings."""
    import backup
    issues=api_read(job/'application-repairs.json')
    keep={key:workloads(issues.get(key,[])) for key in ('units','sourceUnits')}
    backup.atomic_json(job/'application-repairs.json',keep)
    view=api_read(job/'presentation.json')
    for key in ('abiWarnings','unverifiedEnvironments','apt','logicalDatabases','sqliteWarnings','sqliteWarningCount'):
        view.pop(key,None)
    drop_expired_error(view)
    view['repairRequired']=sorted(set(keep['units']+keep['sourceUnits']))
    backup.atomic_json(job/'presentation.json',view)


def publish_retry(job,s):
    if not (s.get('fullRoot') and s.get('phase')=='retry' and s.get('source_live')
            and not s.get('fenced') and not s.get('sourceStopped') and s.get('paths')==['/']):
        return False
    if 'publishPending' in s:return s['publishPending']
    # Previous versions have no checkpoint flag. Use the last actual cutover,
    # never an error from an older attempt that happened to stay in the view.
    error=api_read(job/'presentation.json').get('originalError') or {}
    if error.get('phase')!='publish' or not s.get('source_recovered'):return False
    log=job/'operation.log'
    if not log.is_file():return False
    phases=[]
    for line in log.read_text(errors='replace').splitlines():
        fields=line.split()
        if len(fields)==2 and fields[-1] in API_PHASES and fields[-1] not in ('retry','recovering'):
            if not phases or phases[-1]!=fields[-1]:phases.append(fields[-1])
    return phases[-3:]==['final','resume-source','publish']


def resume_timer(ident,enable):
    # The timer never supplies confirmation or credentials. A live UI holds the lock.
    name = 'rfs-migration-'+ident
    timer,service = (UNIT_DIR/(name+suffix) for suffix in ('.timer','.service'))
    if enable:
        service.write_text('[Unit]\nAfter=network-online.target\nWants=network-online.target\n'
                           '[Service]\nType=oneshot\nTimeoutStartSec=infinity\n'
                           'StandardError=null\nExecStart=/usr/bin/python3 -B /opt/routerforge-server/migration.py --resume '+ident+'\n')
        timer.write_text('[Timer]\nOnActiveSec=60s\nOnUnitInactiveSec=90s\nAccuracySec=5s\n'
                         '[Install]\nWantedBy=timers.target\n')
        call('systemctl','daemon-reload')
        call('systemctl','enable','--now',timer.name)
    elif timer.exists():
        call('systemctl','disable','--now',timer.name)
        timer.unlink()
        service.unlink(missing_ok=True)
        call('systemctl','daemon-reload')



def remove_guards(cmd,ident,remove=True):
    require(re.fullmatch('[a-f0-9]{32}',ident),'Invalid migration ID')
    name = '90-rfs-'+ident+'.conf'
    # Do not follow links or remove another operation's conditions.
    find = ('find','/etc/systemd/system','/run/systemd/system','-mindepth','2','-maxdepth','2',
            '-path','*.d/'+name)
    if remove:
        try:
            cmd(*find,'-delete')
        finally:
            cmd('systemctl','daemon-reload')
    require(not cmd(*find,'-print','-quit').strip(),'Source guards remain: '+name)


def docker_ready(cmd):
    for delay in (0,1,2,4,8,10):
        time.sleep(delay)
        if cmd('sh','-c','if timeout 5 docker info >/dev/null 2>&1; then echo ready; fi').strip()=='ready':
            return
    raise ValueError('Docker API unavailable')


def _target_vpn_baseline(state):
    target=api_read(ROOT/state['id']/'target.json') if state.get('id') else {}
    value=target.get('vpn_baseline')
    # Missing metadata on an old operation is different from a measured empty
    # baseline. Never infer ownership of every current VPN link for legacy
    # state, but do handle a valid target with no pre-existing VPN links.
    return set(value) if isinstance(value,list) else None


def cleanup_created_vpn(state,src):
    """Remove only VPN links first observed during this migration attempt."""
    expected=set((src.get('runtime') or {}).get('vpn',[]))
    baseline=_target_vpn_baseline(state)
    if baseline is None:
        return
    try:current=vpn_interfaces(call)
    except Exception:return
    created=set(state.get('targetVpnCreated',[]))
    if not created:
        created=(current-baseline)&expected
        if created:
            state['targetVpnCreated']=sorted(created)
            import backup
            backup.atomic_json(ROOT/'current.json',state)
    failures=[]
    for dev in sorted(created-baseline):
        if not VPN_NAME.fullmatch(dev) or dev not in current:continue
        try:call('ip','link','del','dev',dev)
        except (OSError,ValueError,RuntimeError,subprocess.SubprocessError):failures.append(dev)
    if failures:raise ValueError('VPN rollback incomplete: '+', '.join(failures))


def stop_destination(s,src):
    if s.get('fullRoot'):clone_user_services(ROOT/s['id'],False)
    if management_https():
        import https_api
        https_api.isolate(ROOT/s['id'])
    units = target_units(sorted(set(s['units'])|set(s.get('enabled',[]))))
    loaded = [u for u in units if call('systemctl','show','-p','LoadState','--value',u).strip()=='loaded']
    # Stop activation sources first so that the shutdown cannot enqueue new writers.
    triggers = [u for u in loaded if u.endswith(('.timer','.socket')) and u!='docker.socket']
    if triggers:
        control(call,triggers,True,s['id'])
        for trigger in triggers:
            for service in call('systemctl','show','--value','-p','Triggers',trigger).split():
                if (service.endswith('.service') and UNIT.fullmatch(service) and
                        not SYSTEM.match(service) and target_units([service]) and service not in units):
                    call('systemctl','stop',service)
                    units.append(service)
    docker = src.get('docker') or 'docker.service' in loaded
    if docker and call(
            'systemctl','show','--value','-p','ActiveState','docker').strip()=='active':
        docker_ready(call)
        stop_containers(call)
    control(call,[u for u in loaded if u not in triggers],True,s['id'])
    # A stopped awg-quick service can leave a kernel-owned interface behind
    # when activation was interrupted between link creation and ExecStop.
    # Remove only links absent from the destination baseline and belonging to
    # the source VPN set; unrelated VPN, SSH and host routes remain untouched.
    cleanup_created_vpn(s,src)
    if docker:
        require(not call('sh','-c',"ps -eo args= | grep '[c]ontainerd-shim.*-namespace moby ' || true").strip(),
                'Docker containers may still be running on target')
    for unit in units:
        state = call('systemctl','show','--value','-p','ActiveState',unit).strip()
        require(state in ('inactive','failed'),'Target still running: '+unit)
    return loaded


def unit_status(cmd,unit,allow_condition_skip=False):
    import backup
    props = cmd('systemctl','show','-p',backup.SYSTEMD_START_PROPERTIES+',NRestarts',unit)
    data = backup.systemd_properties(props)
    if allow_condition_skip and data.get('ActiveState')=='inactive' and data.get('ConditionResult')=='no':
        print('INFO',unit,'skipped by systemd condition',flush=True)
        return None
    require(data.get('ConditionResult')!='no',unit+' skipped by systemd condition')
    require(backup.systemd_unit_ready(unit,data),unit+' '+data.get('ActiveState','unavailable'))
    return data.get('NRestarts','0')


def source_checks(src,remote):
    if 'runtime' in src:
        ports = src.get('live_ssh',[])
        if src.get('ssh_ports'):
            ports = [p for p in ports if str(p) in src['ssh_ports'].split()]
        return runtime_errors(src,dict(src,live_ssh=ports),remote)
    # Older completed operations predate per-listener snapshots.
    errors = []
    current = firewall_snapshot(remote)
    for family,info in current['families'].items():
        ports = live_ports(remote,int(family))
        hooks = [row for row in info['rules'] if row[1] not in info['chains']]
        print('IPv'+family,'listeners:',len(ports),'AntiScan chains:',len(info['chains']),
              'rules:',len(info['rules']),'active hooks:',len(hooks) or 'not identified',flush=True)
    if 'Status: active' in src.get('ufw','') and not current['active']:
        errors.append('UFW inactive')
    devices = set(re.findall(r'\bdev ((?:awg|tun|wg|tap)\d+)\b',src.get('routes','')))
    if devices:
        for dev in devices-up_interfaces(remote):
            errors.append('VPN '+dev)
    for table in set(re.findall(r'\blookup (\d+)\b',src.get('rules',''))):
        if not re.search(r'\blookup '+table+r'\b',remote('ip','rule')):
            errors.append('policy '+table)
    print('Legacy operation: no original listener or AntiScan hook snapshot.',flush=True)
    return errors


def restore_source(s,src,remote,start=True):
    require(remote('cat','/etc/machine-id')==s['machine'],'Source changed')
    units = workloads(s['units'])
    affected=set(workloads(s.get('affected',units)))
    remove_guards(remote,s['id'],start or s.get('phase')=='recovering')
    failures = {}
    def attempt(label,action):
        try:
            return action()
        except (ValueError,RuntimeError,subprocess.CalledProcessError,OSError) as exc:
            detail = str(exc) if isinstance(exc,(ValueError,RuntimeError)) else type(exc).__name__
            failures[label] = detail
            print('FAIL',label,detail,flush=True)
    def launch(unit):
        require(UNIT.fullmatch(unit) and not SYSTEM.match(unit),unit)
        if start and unit in affected:
            status=remote('systemctl','show','--value','-p','ActiveState',unit).strip()
            if status!='active':remote('systemctl','start',unit)

    timers = [u for u in units if u.endswith('.timer')]
    groups = startup_groups([u for u in units if u not in timers])
    docker = src.get('docker',[])
    require(all(re.fullmatch('[a-f0-9]{64}',item) for item in docker),'Container ID')
    services = [u for group in groups for u in group]
    infrastructure = [u for u in services if u.startswith(('docker.','containerd.','ipset')) or 'antiscan' in u.lower()]
    for unit in infrastructure:
        attempt(unit,lambda:launch(unit))
    if docker or 'docker_store' in src or 'docker.service' in units:
        attempt('Docker API',lambda:docker_ready(remote))
    for unit in services:
        if unit not in infrastructure:
            attempt(unit,lambda:launch(unit))
    has_docker = bool(docker or 'docker_store' in src)
    if has_docker and 'Docker API' not in failures and start:
        attempt('Docker',lambda:reconcile_docker(remote,src,ROOT/s['id']))
    for unit in timers:
        attempt(unit,lambda:launch(unit))

    if s.get('frozenUsers') or s.get('stoppedUsers'):attempt('User services',lambda:thaw_users(remote,s))
    previous = {}
    for delay in ((2,5,10) if start else (0,)):
        time.sleep(delay)
        for unit in units:
            if unit in failures:
                continue
            status = attempt(unit,lambda:unit_status(remote,unit,allow_condition_skip=unit not in infrastructure))
            if status and unit.endswith('.service'):
                if delay==10 and previous.get(unit)!=status:
                    failures[unit] = 'restart count still increasing'
                previous[unit] = status
    if has_docker and 'Docker API' not in failures:
        failures.pop('Docker',None)
        attempt('Docker',lambda:reconcile_docker(remote,src,ROOT/s['id'],False))
    if start and 'runtime' in src:
        attempt('AntiScan',lambda:restore_hooks(None,src['runtime']['firewall'],remote))
    errors = attempt('runtime',lambda:source_checks(src,remote)) or []
    if errors and start:
        time.sleep(5)
        errors = attempt('runtime',lambda:source_checks(src,remote)) or []
    if errors and 'runtime' in src:
        errors=attempt('listeners',lambda:wait_listeners(src,remote,lambda:source_checks(src,remote),errors)) or []
    errors.extend(f'{name}: {detail}' for name,detail in failures.items())
    require(not errors,'Source recovery incomplete: '+'; '.join(errors))



def recover_source(s,src,remote,phase):
    # Activation consent is scoped to one publish attempt.
    s.pop('releasing',None)
    if s.pop('switching',False):s.update(publishPending=False,defer=True)
    # Keep the destination fenced until the next explicit cutover.
    phase('recovering')
    stop_destination(s,src)
    # Undo only route/rule operations recorded by this migration.  The
    # journal is empty for legacy operations, so recovery remains compatible
    # with older migration IDs.
    network_error=None
    try:
        network(ROOT/s['id'],src,{},True)
    except (OSError,ValueError,RuntimeError,subprocess.CalledProcessError) as error:
        network_error=error
    if 'runtime' in src:
        try:
            firewall_restore(ROOT/s['id'])
        except (OSError,ValueError,subprocess.CalledProcessError) as error:
            print('Target firewall rollback incomplete:',type(error).__name__,flush=True)
    if network_error is not None:
        raise ValueError('Network rollback incomplete: '+str(network_error)) from network_error
    restore_source(s,src,remote,start=not s.get('source_live'))
    s.update(fenced=False,docker_frozen=False,sourceStopped=False,quiescing=False,source_recovered=True,source_live=True)
    job=ROOT/s['id']
    if s.get('fullRoot') and (job/'presentation.json').is_file():
        import backup
        view=api_read(job/'presentation.json')
        if (view.get('rollbackError') or {}).get('phase')=='recovering':
            view.pop('rollbackError')
            backup.atomic_json(job/'presentation.json',view)
    phase('retry')
    print('Source restored. Target fenced. Staging retained. Target packages and system changes remain.')



def identities(src,run=call):
    groups = {r[0]:int(r[2]) for r in rows(run('getent','group'))}
    users = {r[0]:int(r[2]) for r in rows(run('getent','passwd'))}
    gid,uid = {},{}
    for name,_,number,members in rows(src['groups']):
        n = int(number)
        if name not in groups:
            args = ['-g',number] if n not in groups.values() else (['-r'] if n<1000 else [])
            run('groupadd',*args,'--',name)
            groups[name] = int(run('getent','group',name).split(':')[2])
        gid[n] = groups[name]
    for name,_,number,group,_,home,shell in rows(src['users']):
        n = int(number)
        if name not in users:
            args = ['-u',number] if n not in users.values() else (['-r'] if n<1000 else [])
            run('useradd','-M','-N','-g',str(gid[int(group)]),'-d',home,'-s',shell,*args,'--',name)
            users[name] = int(run('getent','passwd',name).split(':')[2])
            for group_name,_,_,members in rows(src['groups']):
                if name in members.split(','):
                    run('usermod','-aG',group_name,name)
        uid[n] = users[name]
    result = []
    for kind,table in [('user',uid),('group',gid)]:
        mapping = ','.join(f'{a}:{b}' for a,b in table.items() if a!=b)
        if mapping:
            result.append('--'+kind+'map='+mapping)
    return result


def exists(p):
    return os.path.lexists(p)


def mapped_acl(raw, maps):
    # Linux POSIX ACL xattrs use a LE version header and tag, permissions, ID tuples.
    import struct
    require(raw[:4]==b'\x02\0\0\0','Unsupported ACL format')
    entries = [(tag,perm,maps.get(tag,{}).get(ident,ident))
               for tag,perm,ident in struct.iter_unpack('<HHI',raw[4:])]
    entries.sort(key=lambda row:(row[0],row[2]))
    return raw[:4]+b''.join(struct.pack('<HHI',*row) for row in entries)


def restore_acl(src,dst,mapping,held=False):
    if not mapping:
        return
    import errno
    maps = {}
    for arg in mapping:
        kind,items = arg.split('=',1)
        maps[{'--usermap':2,'--groupmap':8}[kind]] = dict(
            tuple(map(int,pair.split(':'))) for pair in items.split(','))

    def apply(path):
        if held and delayed_path('/'+str(path.relative_to(src))):return
        if path.is_symlink():
            return
        target = dst/path.relative_to(src)
        for key in ('system.posix_acl_access','system.posix_acl_default'):
            try:
                raw = os.getxattr(path,key,follow_symlinks=False)
            except OSError as exc:
                if exc.errno in (errno.ENODATA,errno.ENOTSUP):
                    continue
                raise
            updated = mapped_acl(raw,maps)
            if updated!=raw:
                os.setxattr(target,key,updated,follow_symlinks=False)
    apply(src)
    if src.is_dir() and not src.is_symlink():
        for base,dirs,files in os.walk(src):
            dirs[:] = [d for d in dirs if d not in ('.ssh','.gnupg')]
            for name in dirs+files:
                apply(Path(base)/name)


def copy_tree(src,dst,mapping=(),exact=False):
    require(not dst.is_symlink() and dst.parent.resolve()==dst.parent,str(dst))
    dst.parent.mkdir(parents=True,exist_ok=True)
    directory = src.is_dir() and not src.is_symlink()
    args = ['rsync','-aHAXS','--numeric-ids',*mapping]
    if directory:
        dst.mkdir(exist_ok=True)
        if exact:
            args.extend(['--delete','--checksum'])
        args.extend(['--exclude=.ssh','--exclude=90-rfs-*.conf'])
        if dst==Path('/etc/nginx'):
            args.append('--exclude=/conf.d/routerforge-api.conf')
        if dst==Path('/usr/local/bin'):
            args.extend(['--exclude=rfs','--exclude=vps-manager','--exclude=/python','--exclude=/python3'])
    call(*args,'--',str(src)+('/' if directory else ''),str(dst)+('/' if directory else ''))
    restore_acl(src,dst,mapping)


def checkpoint(job,path):
    import backup
    journal = job/'original.json'
    entries = json.loads(journal.read_text()) if journal.exists() else {}
    if str(path) in entries:
        return
    if exists(path):
        copy_tree(path,job/'original'/path.relative_to('/'))
    entries[str(path)] = exists(path)
    backup.atomic_json(journal,entries)


def restore_files(job):
    import shutil
    journal = job/'original.json'
    if not journal.exists():
        return
    for name,had in reversed(list(json.loads(journal.read_text()).items())):
        if infrastructure(name):continue
        path = Path(name)
        require(path.parent.resolve()==path.parent,name)
        if path.is_symlink():
            path.unlink()
        if had:
            copy_tree(job/'original'/path.relative_to('/'),path,exact=True)
        elif path.is_dir():
            shutil.rmtree(path)
        elif exists(path):
            path.unlink()


APT_EXPORT = r"""
import base64,json,pathlib,re,subprocess
apt=pathlib.Path('/etc/apt')
files=[apt/'sources.list',apt/'preferences',apt/'trusted.gpg']
for folder in ('sources.list.d','preferences.d','keyrings','trusted.gpg.d','/usr/share/keyrings'):
    files.extend((apt/folder).glob('*'))
files={str(p):base64.b64encode(p.read_bytes()).decode() for p in files
       if p.is_file() and not p.is_symlink()}
meta={}
for row in subprocess.check_output(['dpkg-query','-W',r'-f=${Package}\t${binary:Summary}\t${Depends}\n'],text=True).splitlines():
    fields=row.split('\t')
    if len(fields)!=3 or not re.search(r'(?i)\btransitional\b',fields[1]):continue
    targets=[p.strip().split()[0] for p in fields[2].split(',') if p.strip()]
    if '|' not in fields[2] and all(re.fullmatch('[a-z0-9][a-z0-9+.-]*',p) for p in targets):
        meta[fields[0]]=targets
runtimes=[]
for path in ('/usr/bin/python3.12','/usr/local/bin/python3.12','/opt/python3.12/bin/python3.12'):
    p=pathlib.Path(path)
    if not p.is_file():continue
    owner=subprocess.run(['dpkg-query','-S',str(p.resolve())],capture_output=True,text=True).stdout.partition(':')[0]
    deps=''
    if owner:
        deps=subprocess.run(['dpkg-query','-W',r'-f=${Depends}',owner],capture_output=True,text=True).stdout
    elif pathlib.Path('/usr/bin/readelf').exists():
        info=subprocess.run(['/usr/bin/readelf','-Wd',path],capture_output=True,text=True,errors='replace')
        deps=', '.join(re.findall(r'\(NEEDED\).*?\[(.*?)\]',info.stdout))
    runtimes.append(dict(path=path,real=str(p.resolve()),owner=owner or 'local',dependencies=deps))
print(json.dumps(dict(files=files,transitional=meta,python312=runtimes)))
"""


def apt_records(path,body):
    # Return individual entries, including release-upgrade backups.
    enabled=path.name=='sources.list' or path.suffix in ('.list','.sources')
    if '.sources' in path.name and path.name!='sources.list':
        for part in re.split(r'\n\s*\n',body):
            fields={k.lower():v.strip() for k,v in re.findall(r'(?m)^([\w-]+):\s*([^\n]+)',part)}
            for url in fields.get('uris','').split():
                for suite in fields.get('suites','').split():
                    if 'deb' in fields.get('types','').split():
                        yield enabled and fields.get('enabled','yes').lower()!='no',url,suite,fields.get('components',''),fields.get('signed-by',''),fields.get('architectures','')
    else:
        for line in body.splitlines():
            match=re.match(r'^\s*(#\s*)?deb\s+(?:\[([^]]+)\]\s+)?(\S+)\s+(\S+)\s*(.*)',line)
            if not match:continue
            disabled,opts,url,suite,components=match.groups()
            options=dict(re.findall(r'([\w-]+)=([^\s]+)',opts or ''))
            yield enabled and not disabled,url,suite,components.partition('#')[0].strip(),options.get('signed-by',''),options.get('arch','').replace(',',' ')


def apt_environment(job,remote,codename,report,root=Path('/')):
    import base64,hashlib
    apt=root/'etc/apt'
    saved=apt/'rfs-saved'/job.name
    saved.mkdir(mode=0o700,parents=True,exist_ok=True)
    records=[]
    def write(path,data,mode):
        if exists(path):
            if saved in path.parents and path.is_file() and not path.is_symlink() and path.read_bytes()!=data:
                path.write_bytes(data)
            return
        path.parent.mkdir(parents=True,exist_ok=True)
        checkpoint(job,path)
        with path.open('xb') as f:
            os.fchmod(f.fileno(),mode)
            f.write(data)
    snapshot=json.loads(remote('python3','-c',APT_EXPORT))
    import backup
    backup.atomic_json(job/'apt-transitional.json',snapshot.get('transitional',{}))
    backup.atomic_json(job/'python312.json',snapshot.get('python312',[]))
    for name,value in sorted(snapshot.get('files',snapshot).items()):
        path=Path(name)
        require(path.parent.as_posix() in ('/etc/apt','/etc/apt/keyrings','/etc/apt/trusted.gpg.d','/usr/share/keyrings','/etc/apt/preferences.d','/etc/apt/sources.list.d'),'APT path')
        data=base64.b64decode(value,validate=True)
        write(saved/name[1:],data,0o600)
        if path.parent.name=='sources.list.d' or name=='/etc/apt/sources.list':
            records.extend((row,path.name) for row in apt_records(path,data.decode(errors='replace')))
        if name=='/etc/apt/preferences' or path.parent.name=='preferences.d' and re.fullmatch(r'[\w-]+(?:\.pref)?',path.name):
            # Keep system release pins in the saved copy only.
            pins=[p for p in re.split(r'\n\s*\n',data.decode(errors='replace')) if
                  re.search(r'(?im)^Pin:\s*(?:origin\s+|release\s+.*o=)',p) and not re.search(r'(?i)ubuntu\.com|o=Ubuntu\b',p)]
            if pins and not exists(root/name[1:]):
                write(apt/'preferences.d'/('rfs-'+path.name+'.pref'),('\n\n'.join(pins)+'\n').encode(),0o644)
    known=set()
    for path in [apt/'sources.list',*(apt/'sources.list.d').glob('*')]:
        if path.is_file() and (path.name=='sources.list' or path.suffix in ('.sources','.list')):
            known.update(url.rstrip('/') for active,url,*_ in apt_records(path,path.read_text(errors='replace')) if active)
    pending=[]
    for (active,url,suite,components,key,arch),label in sorted(records,key=lambda item:not item[0][0]):
        url=url.rstrip('/')
        if url in known or re.search(r'(?i)://(?:[\w.-]+\.)?(?:archive|security|ports|esm)\.ubuntu\.com/',url):continue
        if key.endswith('/ubuntu-archive-keyring.gpg') or not key and url.endswith(('/ubuntu','/ubuntu-ports')):continue
        if suite in ('noble','resolute','jammy','focal'):suite=codename
        if not (re.fullmatch(r'https://[\w.-]+(?:/[\w./+-]*)?',url) and
                suite in (codename,'stable','any-version','all','/') and
                re.fullmatch(r'[\w .+-]*',components+arch) and
                re.fullmatch(r'/(?:etc/apt/(?:keyrings|trusted.gpg.d)|usr/share/keyrings)/[\w.-]+\.(?:asc|gpg)',key)):
            if active:report['warnings'].append(label)
            continue
        source=saved/key[1:]
        target=root/key[1:]
        if source.is_file():
            data=source.read_bytes()
            if key.startswith('/etc/apt/trusted.gpg.d/') or exists(target) and target.read_bytes()!=data:
                key='/etc/apt/keyrings/rfs-'+hashlib.sha256(data).hexdigest()[:16]+Path(key).suffix
                target=root/key[1:]
            write(target,data,0o644)
        if not target.is_file():
            report['warnings'].append(label)
            continue
        body=f'Types: deb\nURIs: {url}\nSuites: {suite}\nSigned-By: {key}\n'
        if components:body+='Components: '+components+'\n'
        if arch:body+='Architectures: '+arch+'\n'
        dest=apt/'sources.list.d'/('rfs-'+hashlib.sha256(body.encode()).hexdigest()[:16]+'.sources')
        if active:
            write(dest,body.encode(),0o644)
            known.add(url)
        else:pending.append((url,dest,body))
    def enable(missing):
        changed=False
        for url,dest,body in pending:
            if url in known:continue
            vendor=url.split('/')[2].split('.')
            if not any(n=='containerd.io' and 'docker' in vendor or
                       any(v not in ('download','packages','repo','apt','com','org','net','www') and len(v)>2 and n.startswith(v) for v in vendor)
                       for n in missing):continue
            write(dest,body.encode(),0o644)
            known.add(url)
            changed=True
        return changed
    return enable


def apt_resolve(names,installed,query,transitional=None):
    transitional=transitional or {}
    aliases={'dnsutils':'bind9-dnsutils','libgl1-mesa-glx':'libgl1','apt-transport-https':'apt',
             'netcat':'netcat-openbsd','pkg-config':'pkgconf'}
    available=set(installed)
    def candidates(items):
        items=sorted(set(items)-available)
        for i in range(0,len(items),100):
            text=query('policy',*items[i:i+100])
            for name,version in re.findall(r'(?m)^(\S+):\n\s+Installed: \S+\n\s+Candidate: (\S+)',text):
                if version!='(none)':available.add(name)
    candidates([*names,*(aliases[n] for n in names if n in aliases),*(p for n in names for p in transitional.get(n,[]))])
    providers={}
    unknown=sorted(set(names)-available)
    for i in range(0,len(unknown),100):
        for part in re.split(r'(?m)^Package: ',query('showpkg',*unknown[i:i+100]))[1:]:
            pkg=part.splitlines()[0]
            choices=[line.split()[0] for line in part.partition('Reverse Provides:')[2].splitlines() if line.strip()]
            providers[pkg]=set(choices)
    candidates([p for choices in providers.values() for p in choices])
    resolved=set()
    replacements=[]
    missing=[]
    warnings=[]
    for n in sorted(set(names)):
        choices=providers.get(n,set()) & available
        preferred=choices & set(installed) or choices
        if n=='dnsutils' and aliases[n] in available:choice=aliases[n]
        elif n in available:choice=n
        elif aliases.get(n) in available:choice=aliases[n]
        elif len(preferred)==1:choice=next(iter(preferred))
        elif n in transitional and n not in ('containerd.io','dnsutils') and set(transitional[n])<=available:
            if transitional[n]:
                replacements.append(n+' → '+', '.join(transitional[n]))
                resolved.update(transitional[n])
            else:warnings.append(n)
            continue
        elif not re.fullmatch(r'(?:linux-tools-common|ubuntu-minimal|ubuntu-standard|update-manager-core|manpages-dev|python3-distutils|debsums|command-not-found-data)',n):
            missing.append(n)
            continue
        else:
            warnings.append(n)
            continue
        if n!=choice:replacements.append(n+' → '+choice)
        resolved.add(choice)
    return sorted(resolved),replacements,missing,warnings


def prepare_apt(job,src,dst,remote):
    report=dict(phase='repositories',warnings=[])
    view_update(job,apt=report)
    import backup
    release=dst.get('release') or backup.recovery_os(Path('/etc/os-release').read_text())
    codename=release.get('VERSION_CODENAME') or backup.UBUNTU_RELEASES[release['VERSION_ID']]
    activate=apt_environment(job,remote,codename,report)
    install_packages(job,src,dst,report,activate)


def native_package(name):
    # All supported destinations are amd64. Preserve foreign multiarch names.
    return name.removesuffix(':amd64')


def time_provider_replacement(old,installing):
    provided=call('dpkg-query','-W','-f=${Provides}',old)
    if 'time-daemon' not in provided.replace(',',' ').split():return None
    for name in sorted(installing):
        data=call('apt-cache','show','--no-all-versions',name)
        fields=dict(line.split(': ',1) for line in data.splitlines() if ': ' in line and not line.startswith(' '))
        if all('time-daemon' in fields.get(k,'').replace(',',' ').split() for k in ('Provides','Conflicts')):
            return name
    return None


def replacement_flags(preview,owned):
    import backup
    flags=backup.APT_RECOVERY_FLAGS
    require(not any(row.startswith('Purg ') for row in preview.splitlines()),'Unexpected package purge')
    removed={native_package(row.split()[1]) for row in preview.splitlines() if row.startswith('Remv ')}
    if not removed:return flags
    installing={native_package(row.split()[1]) for row in preview.splitlines() if row.startswith('Inst ')}
    for old in removed:
        replacement=backup.APT_TOOL_REPLACEMENTS.get(old) or {'dnsutils':'bind9-dnsutils','libgl1-mesa-glx':'libgl1'}.get(old)
        if old.startswith('lib') and old+'t64' in installing:replacement=old+'t64'
        if not replacement and (old=='systemd-timesyncd' or not backup.protected_package(old)):
            replacement=time_provider_replacement(old,installing)
        require(replacement in installing and old not in owned and (old=='systemd-timesyncd' or not backup.protected_package(old)),
                'Unexpected package removal: '+old)
        priority=call('dpkg-query','-W',r'-f=${db:Status-Abbrev}${Essential} ${Protected} ${Priority}',old)
        require(priority.startswith('ii ') and not set(priority.split()) & {'yes','required','important'},'Protected package: '+old)
    return [arg for arg in flags if arg!='--no-remove']


def simulate_packages(run,names,critical,owned=(),installed=()):
    import backup
    def preview(batch):
        if not batch:return ''
        flags=backup.APT_RECOVERY_FLAGS
        removed=backup.apt_tool_removals(batch,installed)
        if removed:
            plan=run([*[x for x in flags if x!='--no-remove'],'-s','install',*batch,
                      *(old+'-' for old in sorted(removed))],timeout=240)
            replacement_flags(plan,owned)
            return plan
        try:return run([*flags,'-s','install',*batch],timeout=240)
        except backup.Failure as error:
            if not re.search('without removing|removal is disabled|Packages need to be removed',str(error),re.I):raise
            plan=run([*[x for x in flags if x!='--no-remove'],'-s','install',*batch],timeout=240)
            replacement_flags(plan,owned)
            return plan
    def attempt(batch):
        try:return preview(batch)
        except backup.Failure as error:
            if not re.search(r'Depends:|Conflicts:|Breaks:|held broken packages|unmet dependencies|not installable',str(error),re.I):raise
            return None
    full=attempt(names)
    if full is not None:return names,[],full
    # Only split a failed dependency simulation. Actual installs, OS changes
    # and errors affecting the required set are never downgraded.
    selected=[n for n in names if n in critical]
    preview(selected)
    skipped=[]
    def include(batch):
        if not batch:return
        if attempt(selected+batch) is not None:
            selected.extend(batch)
        elif len(batch)==1:skipped.extend(batch)
        else:
            mid=len(batch)//2
            include(batch[:mid])
            include(batch[mid:])
    include([n for n in names if n not in critical])
    return selected,skipped,preview(selected)


def working_dkms(src):
    kernel=src.get('kernel','').strip()
    selected={}
    for line in src.get('dkms','').splitlines():
        match=re.match(r'^([\w.-]+)(?:/|,\s*)([\w.+~-]+),\s*([^,]+),\s*[^:]+:\s*installed\b',line)
        if not match:continue
        name,version,release=match.groups()
        if release.strip()!=kernel:continue
        require(name not in ('.','..') and version not in ('.','..') and selected.setdefault(name,version)==version,'Ambiguous DKMS module '+name)
    return selected


def install_dkms(job,modules,release,run):
    rows=[]
    if isinstance(modules,dict):
        rows=[dict(name=name,version=version,source='/usr/src/'+name+'-'+version,
                   required=True) for name,version in modules.items()]
    else:
        rows=[dict(row) for row in (modules or [])]
    current_row=None;current_source_row=None
    try:
        for row in rows:
            mod,version=row.get('name',''),row.get('version','')
            require(DKMS_IDENT.fullmatch(mod or '') and DKMS_IDENT.fullmatch(version or ''),
                    'Invalid DKMS module identity')
            source=row.get('source') or '/usr/src/'+mod+'-'+version
            require(DKMS_SOURCE.fullmatch(source),'Invalid DKMS source path')
            record=dict(name=mod,version=version,source=source,target_kernel=release,
                        source_kernel=row.get('source_kernel',''),registration='pending',
                        build='pending',installation='pending',verification='pending',
                        moduleLoad='pending',dependentService=row.get('dependentService',''))
            current_row=record
            current_source_row=row
            activity(job,'dkms',mod+' '+version+' / '+release)
            view_update(job,operation='dkms',operationLabelRu='Восстановление модулей ядра',
                        operationLabelEn='Kernel module recovery',
                        operationDetail=mod+' '+version+' / '+release,dkmsModules=rows)
            args=['-m',mod,'-v',version]
            if not Path('/var/lib/dkms',mod,version).exists():
                require(Path(source,'dkms.conf').is_file(),'Missing DKMS sources: '+mod+' '+version)
                run(['dkms','add',*args],timeout=120)
            record['registration']='pass'
            # Do not rebuild a valid target-kernel installation.  This makes
            # resume/retry idempotent while still repairing an unregistered or
            # old-kernel-only source.
            status=call('dkms','status',*args,'-k',release)
            installed=any(x['name']==mod and x['version']==version and
                          x['kernel']==release and x['state']=='installed'
                          for x in parse_dkms_status(status))
            if not installed:
                run(['dkms','install',*args,'-k',release],timeout=1800)
                record['build']='pass';record['installation']='pass'
            else:
                record['build']='already-ready';record['installation']='already-ready'
            run(['depmod','-a',release],timeout=120)
            status=call('dkms','status',*args,'-k',release)
            require(any(x['name']==mod and x['version']==version and
                        x['kernel']==release and x['state']=='installed'
                        for x in parse_dkms_status(status)),
                    'DKMS unavailable: '+mod+' '+version+' / '+release)
            modules_to_check=row.get('built_modules') or [mod]
            for module in modules_to_check:
                require(DKMS_IDENT.fullmatch(module),'Invalid DKMS built module')
                require(call('modinfo','-k',release,module).strip(),'DKMS module metadata missing: '+module)
            record['verification']='pass'
            record['status']='ready'
            row.update(record)
        return rows
    except Exception as exc:
        # Leave the per-module stage in the presentation for retry diagnostics;
        # the caller keeps the migration journal and staged data intact.
        if current_row is not None:
            current_row['status']='failed';current_row['error']=str(exc)[:240]
            if current_source_row is not None:current_source_row.update(current_row)
        view_update(job,dkmsModules=rows)
        raise
    finally:
        view_update(job,operation='',operationDetail='')


def verify_dkms_modules(job,modules,release,run):
    """Verify the target kernel, then load only modules used by the source."""
    status=call('sh','-c','if command -v dkms >/dev/null; then dkms status; fi')
    records=parse_dkms_status(status)
    loaded=[]
    for row in modules:
        mod,version=row['name'],row['version']
        require(any(x['name']==mod and x['version']==version and
                    x['kernel']==release and x['state']=='installed' for x in records),
                'DKMS unavailable: '+mod+' '+version+' / '+release)
        modules_to_check=row.get('built_modules') or [mod]
        for module in modules_to_check:
            require(DKMS_IDENT.fullmatch(module),'Invalid DKMS built module')
            require(call('modinfo','-k',release,module).strip(),
                    'DKMS module metadata missing: '+module)
            if row.get('required'):
                run(['modprobe',module],timeout=45)
                require(Path('/sys/module',module).is_dir() or
                        module in parse_loaded_modules(call('cat','/proc/modules')),
                        'DKMS module load failed: '+module)
                loaded.append(module)
        row['verification']='pass'
        row['moduleLoad']='pass' if row.get('required') else 'not-required'
    view_update(job,dkmsLoaded=sorted(set(loaded)),dkmsStatus='ready')
    return sorted(set(loaded))


def pending_module_kernel(src,root=Path('/')):
    # Only switch to an already installed default kernel, and only if the
    # running kernel has neither headers nor an installable header candidate.
    if not dkms_requirements(src) or not (root/'run/reboot-required').is_file():return ''
    current=os.uname().release
    if (root/'lib/modules'/current/'build/Makefile').is_file():return ''
    image=(root/'boot/vmlinuz').resolve()
    if image.parent!=root/'boot' or not image.is_file() or not image.name.startswith('vmlinuz-'):return ''
    release=image.name[len('vmlinuz-'):]
    if release==current or not re.fullmatch(r'[0-9][\w.+-]+',release):return ''
    if not (root/'boot'/('initrd.img-'+release)).is_file():return ''
    if not (root/'lib/modules'/release/'build/Makefile').is_file():return ''
    policy=call('env','LC_ALL=C','apt-cache','policy','linux-headers-'+current)
    if policy.strip() and 'Candidate: (none)' not in policy:return ''
    return release


def resume_kernel_preparation(state,job):
    import backup
    pending=state['kernelResume']
    if pending['boot']==Path('/proc/sys/kernel/random/boot_id').read_text().strip():return False
    task=api_read(ROOT/'api.json')
    require(task.get('run')==pending['run'] and state['phase']=='prepare' and state.get('fullRoot')
            and not state.get('fenced'),'Stale kernel checkpoint')
    try:
        require(call('cat','/etc/machine-id')==pending['machine'],'Target identity changed')
        require(os.uname().release==pending['kernel'],'Unexpected boot kernel')
        call('sshd','-t')
        clone_validate(job/'stage')
        prepare_clone_modules(job,api_read(job/'source.json'))
        call('apt-get','-s','check')
        view_update(job,prepared=True,inventoryStale=True)
        state['phase']='ready'
        task.pop('error',None)
        task.update(phase='ready',paused=False)
        activity(job,'ready')
    except (OSError,ValueError,RuntimeError,subprocess.SubprocessError,backup.Failure) as exc:
        task.update(error='MIGRATION_KERNEL_PREPARATION_FAILED',paused=False)
        remember_failure(job,state,exc)
    state.pop('kernelResume')
    task.update(running=False,ended=time.time())
    backup.atomic_json(ROOT/'api.json',task)
    backup.atomic_json(ROOT/'current.json',state)
    (job/'reboot').unlink(missing_ok=True)
    return True


def prepare_clone_modules(job,src):
    import backup
    release=os.uname().release
    modules=dkms_requirements(src,release)
    if not modules:
        view_update(job,dkmsModules=[],dkmsStatus='not-required',
                    dkmsStatusLabelRu='Модули ядра не требуются',
                    dkmsStatusLabelEn='No kernel modules required',kernelModulesVerified=True)
        return
    current=call('sh','-c','if command -v dkms >/dev/null; then dkms status; fi')
    present={(x['name'],x['version']):x for x in parse_dkms_status(current)
             if x['kernel']==release and x['state']=='installed'}
    modules=[row for row in modules if (row['name'],row['version']) not in present]
    if not modules:
        ready=[dict(row,registration='already-ready',build='already-ready',
                    installation='already-ready',verification='pending')
               for row in dkms_requirements(src,release)]
        verify_dkms_modules(job,ready,release,backup.deploy_command)
        view_update(job,dkmsModules=ready,dkmsStatus='ready',
                    dkmsStatusLabelRu='Модули ядра готовы',dkmsStatusLabelEn='Kernel modules ready',
                    kernelModulesVerified=True)
        return
    dependencies=['dkms','build-essential']
    if not Path('/lib/modules',release,'build/Makefile').is_file():
        dependencies.append('linux-headers-'+release)
    run=backup.deploy_command
    activity(job,'dependencies',release)
    run(['apt-get','update'],timeout=600)
    flags=['apt-get','--no-remove','--no-install-recommends']
    run([*flags,'-s','install',*dependencies],timeout=240)
    run([*flags,'-y','install',*dependencies],timeout=1800)
    require(Path('/lib/modules',release,'build/Makefile').is_file(),'Kernel headers unavailable')
    for row in modules:
        name,version=row['name'],row['version']
        dest=Path(row.get('source') or '/usr/src/'+name+'-'+version)
        require(DKMS_SOURCE.fullmatch(str(dest)),'Unsafe module path')
        source=job/'stage'/dest.relative_to('/')
        require(dest.resolve()==dest and source.resolve()==source,'Unsafe module path')
        require((source/'dkms.conf').is_file() and not (source/'dkms.conf').is_symlink(),
                'Missing source: '+name+' '+version)
        if exists(dest):
            require(dest.is_dir() and not dest.is_symlink(),'DKMS source conflict: '+name+' '+version)
            import hashlib
            def digest(folder):
                h=hashlib.sha256()
                for entry in sorted(folder.rglob('*')):
                    if entry.is_symlink() or not (entry.is_dir() or entry.is_file()):
                        raise ValueError('Unsafe DKMS source: '+str(entry))
                    h.update(str(entry.relative_to(folder)).encode()+b'\0')
                    if entry.is_file():
                        with entry.open('rb') as stream:
                            for chunk in iter(lambda:stream.read(1024*1024),b''):h.update(chunk)
                return h.digest()
            if digest(source)!=digest(dest):
                checkpoint(job,dest);copy_tree(source,dest,exact=True)
        else:
            checkpoint(job,dest)
            copy_tree(source,dest)
    install_dkms(job,modules,release,run)
    verify_dkms_modules(job,modules,release,run)
    view_update(job,dkmsStatusLabelRu='Модули ядра готовы',dkmsStatusLabelEn='Kernel modules ready',
                kernelModulesVerified=True)


def install_packages(job,src,dst,report=None,activate=None):
    import backup
    preflight=report is not None
    activity(job,'dependencies')
    if not preflight:report=api_read(job/'presentation.json').get('apt',dict(warnings=[]))
    versions=packages(src['packages'])
    modules=dkms_requirements(src,os.uname().release)
    dkms=bool(modules or any(x.endswith('-dkms') for x in versions))
    release=os.uname().release
    def run(argv,**kwargs):
        kwargs['capture']=True
        return backup.deploy_command(argv,**kwargs)
    def query(*args):
        return run(['apt-cache',*args],timeout=180)
    status=call('dpkg-query','-W',r'-f=${db:Status-Abbrev}\t${binary:Package}\n')
    installed={line.split('\t')[1] for line in status.splitlines() if line.startswith(('ii \t','hi \t'))}
    names=package_plan(src,dict(dst,packages=''.join(n+'\tinstalled\n' for n in installed)),backup.protected_package)
    runtimes=api_read(job/'python312.json') or []
    if (runtimes or 'python3.12' in versions or 'python3.12-minimal' in versions) and not Path('/usr/bin/python3.12').exists():
        names.append('python3.12')
    if dkms:
        names.extend(['dkms','build-essential'])
        if not Path('/lib/modules',release,'build/Makefile').exists():names.append('linux-headers-'+release)
    notes=list(report.get('warnings',[]))
    for attempt in range(2):
        if preflight:
            try:run(['apt-get','-o','APT::Update::Error-Mode=any','update'],timeout=600)
            except backup.Failure:
                report.update(phase='blocked',failed='update')
                view_update(job,apt=report)
                backup.component_check(False,'REPO','apt-get')
        report.update(phase='resolve')
        view_update(job,apt=report)
        transitional={n:[p for p in deps if not backup.protected_package(p)] for n,deps in api_read(job/'apt-transitional.json').items()}
        resolved,replacements,missing,warnings=apt_resolve(names,installed,query,transitional)
        if not attempt and missing and activate and activate(missing):continue
        break
    # A missing application package can be repaired before activation. Do not
    # relax the database, transport, firewall or kernel requirements.
    critical={item['package'] for item in src.get('logical',[])}
    critical.update(n for n in names if n.startswith(('linux-headers-','dkms','rsync','ufw','ipset','iptables','nftables','amneziawg')) or n.endswith('-dkms'))
    if src.get('docker') or 'docker_store' in src:
        critical.update(n for n in names if n.startswith(('docker-ce','docker.io','containerd','runc')))
    later=sorted(set(missing)-critical) if src.get('portable') else []
    missing=sorted(set(missing)-set(later))
    report.update(available=len(resolved),missing=missing,replacements=replacements,
                  warnings=sorted(set(notes+warnings)))
    names=resolved
    pinned=[n for n in names if n not in installed]
    flags=backup.APT_RECOVERY_FLAGS
    try:
        owned={native_package(n) for n in api_read(job/'apt-added.json')}
        installed_native={native_package(n) for n in installed}
        proposed=backup.apt_tool_removals(pinned,installed_native)
        critical.update(backup.APT_TOOL_REPLACEMENTS[old] for old in proposed)
        pinned,conflicts,preview=simulate_packages(run,pinned,critical if src.get('portable') else set(pinned),owned,installed_native)
        flags=replacement_flags(preview,owned)
        removed=backup.apt_tool_removals(pinned,installed_native)
        report['replacements'].extend(old+' → '+backup.APT_TOOL_REPLACEMENTS[old] for old in sorted(removed))
        names=[n for n in names if n not in conflicts]
        report['available']-=len(conflicts)
        for line in preview.splitlines():
            if re.match(r'^Inst \S+ \[',line) and backup.protected_package(line.split()[1]):
                raise ValueError(line)
    except (backup.Failure,ValueError) as error:
        report.update(phase='blocked',failed='simulation')
        report['missing']=sorted(set(missing+re.findall(r'(?:Depends: |Conflicts: |Unable to locate package )([a-z0-9][a-z0-9+.:_-]*)',str(error))))
        view_update(job,apt=report)
        raise
    application_report(job,packages=['APT / '+n for n in later]+['APT conflict / '+n for n in conflicts])
    report.update(phase='blocked' if missing else 'checked')
    view_update(job,apt=report)
    backup.component_check(not missing,'PACKAGE',','.join(missing))
    plan=job/'apt-plan.json'
    if preflight:
        backup.atomic_json(plan,dict(packages=names,preview=preview))
    elif plan.exists():
        saved=api_read(plan)
        required={native_package(n) for n in saved['packages']}
        current={native_package(n) for n in names}
        present={native_package(n) for n in installed}
        require(required-present==current-present,'APT dependency plan changed')
        if pinned:
            def changes(text):
                return sorted(row for row in text.splitlines() if row.startswith(('Inst ','Remv ','Purg ')))
            require(changes(saved['preview'])==changes(preview),'APT transaction changed')
    if preview or not (job/'apt-preview').exists():(job/'apt-preview').write_text(preview)
    if preflight or (not pinned and not dkms):return
    added = job/'apt-added.json'
    new = {line.split()[1] for line in preview.splitlines() if line.startswith('Inst ') and
           not re.match(r'^Inst \S+ \[',line)}
    backup.atomic_json(added,sorted(new | (set(json.loads(added.read_text())) if added.exists() else set())))
    # A private mount namespace keeps the system policy intact on interruption.
    policy = job/'deny-start'
    policy.write_text('#!/bin/sh\nexit 101\n')
    policy.chmod(0o755)
    marker = Path('/usr/sbin/policy-rc.d')
    created = not exists(marker)
    if created:
        marker.touch(exist_ok=False)
    try:
        if pinned:activity(job,'install',str(len(pinned)))
        if pinned:run(['unshare','--mount','--propagation','private','sh','-ec',
             'mount --bind "$1" /usr/sbin/policy-rc.d; shift; exec "$@"','rfs',str(policy),
             *flags,'-y','install',*pinned,*(old+'-' for old in sorted(removed))],timeout=5400)
    finally:
        if created and marker.stat().st_size==0:
            marker.unlink()
    installed = packages(call('dpkg-query','-W',r'-f=${binary:Package}\t${Version}\n'))
    for package in names:
        if package=='linux-headers-'+release and Path('/lib/modules',release,'build/Makefile').exists():continue
        require(native_package(package) in {native_package(n) for n in installed},'Missing package '+package)
    backup.atomic_json(job/'version-differences.json',{n:[v,installed.get(n)] for n,v in versions.items()
                        if not backup.protected_package(n) and installed.get(n)!=v})
    if dkms:
        require(Path('/lib/modules',release,'build/Makefile').is_file(),'Kernel headers unavailable')
        install_dkms(job,modules,release,run)
        if 'amneziawg' in src.get('dkms','').lower() or 'amneziawg-dkms' in versions:
            backup.prepare_awg(backup.awg_action(),run)


def undo_packages(job,dst):
    import backup
    added = job/'apt-added.json'
    if not added.exists():
        return
    original = {native_package(n) for n in packages(dst['packages'])}
    installed = set(call('dpkg-query','-W',r'-f=${db:Status-Abbrev}${binary:Package}\n').splitlines())
    present={native_package(row[3:]) for row in installed if row.startswith('ii ')}
    remove=sorted({native_package(n) for n in json.loads(added.read_text())} & present - original)
    retained={new for old,new in backup.APT_TOOL_REPLACEMENTS.items() if old in original-present and new in remove}
    for name in sorted(retained):print('APT / replacement retained:',name,flush=True)
    remove=[n for n in remove if n not in retained]
    remove=[n for n in remove if not backup.protected_package(n)]
    if management_https():
        remove=[n for n in remove if not n.startswith(('nginx','libnginx-'))]
    if remove:
        preview = call('apt-get','-s','remove',*remove)
        for line in preview.splitlines():
            if line.startswith(('Remv ','Purg ')):
                name=line.split()[1]
                require(native_package(name) in remove,'Rollback apt-get -s remove / '+line)
            require(not line.startswith('Inst '),line)
        backup.deploy_command(['apt-get','-y','remove',*remove],timeout=3600)


USER_TRIGGERS=('.config/systemd/user','.local/share/systemd/user','.config/autostart')


def delayed_path(name):
    if re.match(r'^/(?:etc|usr/lib)/systemd/system/nginx[.]service(?:[.]d(?:/|$)|$)',name):return True
    if name.startswith(('/etc/letsencrypt','/etc/ssl/private','/root/cert','/root/.acme.sh')):return True
    return name=='/etc/nginx' or name.startswith(('/etc/nginx/','/etc/cron','/var/spool/cron/','/var/lib/systemd/linger/')) or any(
        name.endswith('/'+d) or '/'+d+'/' in name for d in USER_TRIGGERS)


def activation_guards(state,enabled,install):
    # Persistent, scoped conditions survive a reboot and are removed only
    # by explicit activation or rollback. Existing unrelated units stay live.
    for unit in target_units(sorted(set(state['units'])|set(enabled))):
        require(UNIT.fullmatch(unit) and not SYSTEM.match(unit),'Invalid activation unit')
        folder=UNIT_DIR/(unit+'.d')
        require(folder.resolve()==folder,'Invalid unit directory')
        guard=folder/('90-rfs-'+state['id']+'.conf')
        if install:
            folder.mkdir(mode=0o755,exist_ok=True)
            require(not guard.is_symlink(),'Invalid unit guard')
            guard.write_text('[Unit]\nConditionPathExists=/run/rfs-'+state['id']+'\n')
        else:guard.unlink(missing_ok=True)
    call('systemctl','daemon-reload')


def publish_workloads(s,src,dst,enabled,job,phase,api):
    import backup
    enabled=workloads(enabled)
    s['units']=workloads(s['units'])
    if not s.get('fullRoot') and not s.get('directDeployment') and not s.get('releasing') and src.get('portable'):
        portable_apps(job,s['paths'],True)
    if not s.get('releasing') and api_read(job/'presentation.json').get('repairRequired'):
        s['defer']=True
    if s.get('fullRoot'):
        require(not s.get('switching') or not api_read(job/'presentation.json').get('repairRequired'),
                'Missing application services')
        if s.get('activationRetry'):refresh_activation(job,s,src,dst)
        else:clone_publish(job,s,src,dst)
    hold=s.get('defer',False) and not s.get('releasing')
    if management_https() and not (job/'nginx.before').exists():
        import https_api
        https_api.isolate(job)
    if hold:
        if 'docker_store' in src:
            enabled=sorted(set(enabled)|{'docker.service','docker.socket','containerd.service'})
        s['guarded']=target_units(sorted(set(enabled)|set(s['units'])))
        backup.atomic_json(ROOT/'current.json',s)
        activation_guards(s,enabled,True)
    if not s.get('fullRoot') and not s.get('directDeployment'):dispatch(s)
    if not hold and management_https():
        import https_api
        https_api.release(job)
    if s.get('fullRoot'):
        s['publishPending']=False
        view=api_read(job/'presentation.json')
        if (view.get('originalError') or {}).get('phase')=='publish':
            view.pop('originalError',None)
            view.pop('failedStep',None)
            backup.atomic_json(job/'presentation.json',view)
    s['published']=True
    s.setdefault('enabled',[])
    if hold:
        if api:view_update(job,accepted=False,reportReady=False,activationPending=True)
        phase('deferred')
        return False
    if s.get('releasing'):
        activation_guards(s,s.get('guarded',[]),False)
        if api:view_update(job,activationPending=False)
    if not s.get('fullRoot') and not s.get('directDeployment'):import_logical(job,src)
    s.pop('releasing',None)
    phase('start')
    return True


def worker(ident,operation):
    import backup
    s = json.loads((ROOT/'current.json').read_text())
    require(s['id']==ident and s['phase']==operation,'Stale operation')
    job = ROOT/ident
    src,dst = [json.loads((job/(name+'.json')).read_text()) for name in ('source','target')]
    sanitize_operation(job,s,src,dst)
    if operation=='undo':
        require(s.get('action','cancel')=='cancel','Explicit cancellation required')
        undo_packages(job,dst)
        restore_files(job)
        accounts = job/'accounts.json'
        if accounts.exists():
            before = json.loads(accounts.read_text())
            for kind,key,command in [('passwd','users','userdel'),('group','groups','groupdel')]:
                current = {row[0] for row in rows(call('getent',kind))}
                created = {row[0] for row in rows(src[key])} - {row[0] for row in rows(before[kind])}
                for name in sorted(current & created):
                    call(command,'--',name)
        call('systemctl','daemon-reload')
        return
    prepare = operation=='prepare'
    checked = (job/'dependencies.json').exists()
    if not prepare and checked:
        manifest = json.loads((job/'dependencies.json').read_text())
        require(manifest['roots']==s['paths'],'Manifest changed during cutover')
        gaps = stage_gaps(job/'stage',manifest['mandatory'],check_size=False)
        require(not gaps,'Missing data: '+', '.join(gaps[:10]))
    if prepare:
        mapping = []
    else:
        account_file = job/'accounts.json'
        if not account_file.exists():
            backup.atomic_json(account_file,{k:call('getent',k) for k in ('passwd','group')})
        mapping = identities(src)
    if not prepare:
        for unit in target_units(s['units']):
            state = call('systemctl','show','-p','ActiveState','--value',unit).strip()
            require(state in ('inactive','failed'),unit+' still running')
    issues = set()
    mapping_ipv4 = address_map(src,dst)
    tracked = set()
    python_roots={job/'stage'/name[1:] for name in api_read(job/'preserved-venvs.json')}
    def migrate_config(file):
        if any(parent in python_roots for parent in file.parents):return
        if adapt(file,src['route'],dst['route'],issues,mapping_ipv4):
            tracked.add(str(file.relative_to(job/'stage')))
    for name in s['paths']:
        if operation=='publish' and s.get('defer'):
            if s.get('releasing'):
                if not delayed_path(name):
                    if name.startswith('/home/'):
                        for trigger in USER_TRIGGERS:
                            source=job/'stage'/name[1:]/trigger
                            if not exists(source):continue
                            require(source.resolve()==source and source.is_dir(),'Invalid user activation path')
                            copy_tree(source,Path(name)/trigger,mapping)
                    continue
            elif delayed_path(name):continue
        if name=='/etc/nginx/conf.d/routerforge-api.conf':continue
        if name in FIREWALL_FILES or name in src.get('awg_tools',[]):
            continue
        if name.startswith(('/etc/apt/','/usr/share/keyrings/','/usr/src/'))!=prepare:
            continue
        if name.startswith(('/etc/apt/','/usr/share/keyrings/')):continue
        path = Path(name)
        require(path.parent.resolve()==path.parent,name)
        staged = job/'stage'/name[1:]
        if not exists(staged):
            legacy_required = name in src.get('mounts',[]) or name in (
                '/var/lib/docker','/var/lib/containerd','/var/lib/mysql','/var/lib/postgresql')
            require(prepare or checked or not legacy_required,'Missing data: '+name)
            continue
        if name in ('/usr/local/bin/python','/usr/local/bin/python3'):continue
        if staged.is_symlink() and path.is_symlink() and os.readlink(staged)==os.readlink(path):
            continue
        require(staged.parent.resolve()==staged.parent,name)
        if path.is_symlink() and staged.is_symlink() and path.parent.resolve()==path.parent:
            checkpoint(job,path)
            path.unlink()
        checkpoint(job,path)
        if name=='/etc/crontab':
            source_lines = staged.read_text().splitlines()
            before = job/'original/etc/crontab'
            original = before.read_text() if before.exists() else ''
            extra = [x for x in source_lines if x.strip() and not x.lstrip().startswith('#')
                     and x not in original.splitlines() and 'routerforge' not in x.lower()]
            staged.write_text(original.rstrip()+'\n'+'\n'.join(extra)+'\n')
        if not prepare and name not in src.get('mounts',[])[:1] and not name.startswith(('/var/lib/','/home/','/root/cert')):
            if staged.is_dir() and not staged.is_symlink():
                for child in staged.rglob('*'):
                    migrate_config(child)
            else:
                migrate_config(staged)
        print('Restore',name,flush=True)
        store = name in ('/var/lib/docker','/var/lib/containerd') or name in src.get('mounts',[])[:1]
        if not store and name.startswith(('/opt/','/home/','/srv/','/var/www/')) and staged.is_dir() and not staged.is_symlink():
            require(not path.is_symlink(),name)
            path.mkdir(exist_ok=True,parents=True)
            def mapped(argv,**kwargs):
                if argv[0]=='rsync':
                    verify = ['--checksum'] if s.get('source_recovered') else []
                    held=['--exclude=/'+d for d in USER_TRIGGERS] if s.get('defer') and name.startswith('/home/') else []
                    argv = [argv[0],*verify,*mapping,*held,*argv[1:]]
                return backup.deploy_command(argv,**kwargs)
            backup.deploy_rsync(staged,path,call=mapped,home=name.startswith('/home/'))
            restore_acl(staged,path,mapping,held=s.get('defer') and name.startswith('/home/'))
            continue
        copy_tree(staged,path,[] if store else mapping,exact=store or name in (
            '/var/lib/mysql','/var/lib/postgresql','/var/lib/redis','/var/lib/mongodb'))
    if prepare:
        install_packages(job,src,dst)
        return
    if s.get('releasing'):return
    backup.atomic_json(job/'review-files.json',sorted(tracked))
    backup.atomic_json(job/'review.json',[(str(Path(path).relative_to(job/'stage')),n)
                                         for path,n in sorted(issues)])
    jail = Path('/etc/fail2ban')
    if jail.is_dir():
        for config in [*jail.glob('jail.*'),*jail.glob('jail.d/*')]:
            if config.is_file():
                for log in re.findall(r'(?m)^\s*logpath\s*=\s*(/var/log/[\w./-]+)\s*$',config.read_text()):
                    p = Path(log)
                    if p.resolve()==p and not exists(p):
                        p.parent.mkdir(parents=True,exist_ok=True)
                        p.touch(mode=0o640)
    call('systemctl','daemon-reload')


def dispatch(s):
    import backup
    e = backup.Engine()
    run = backup.start(e,'migration',s['id'],snapshot=s['phase'])
    follow(e,run)


def follow(e,run):
    import backup
    print('Worker',run['id'],flush=True)
    with (e.runs/(run['id']+'.log')).open(errors='replace') as stream:
        while True:
            result = backup.run_status(e,run['id'])
            print(stream.read(),end='',flush=True)
            if result['state'] in backup.TERMINAL:
                require(result['state']=='success',result.get('error','Worker failed'))
                break
            time.sleep(1)



def operation_file_lock(path):
    import fcntl
    lock = path.open('a')
    try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    except OSError:
        lock.close()
        raise
    return lock


def migration_lock(root):
    return operation_file_lock(root/'migration.lock')


def recovery_target_lock(root):
    # Recovery deployment uses this lock without reporting a migration as active.
    return operation_file_lock(root/'recovery-target.lock')


def startup_groups(units):
    units=workloads(units)
    groups = [[],[],[]]
    for unit in units:
        index = 0 if 'antiscan' in unit.lower() or unit.startswith('ipset') else (
            1 if unit.startswith(('docker.','containerd.')) else 2)
        groups[index].append(unit)
    return [group for group in groups if group]


def successful_oneshot(cmd,unit):
    import backup
    if not unit.endswith('.service'):
        return False
    data = cmd('systemctl','show','-p','Type,ConditionResult,Result,ExecMainStatus,ExecMainStartTimestampMonotonic',unit)
    return backup.systemd_oneshot_completed(backup.systemd_properties(data))


def control(cmd,units,stop,ident):
    units=workloads(units)
    if stop and 'nginx.service' in units:
        if cmd is call:
            units=target_units(units)
        elif cmd('sh','-c','if test -s /etc/routerforge-server/https/settings.json && test -s /etc/nginx/conf.d/routerforge-api.conf; then echo managed; fi').strip()=='managed':
            units.remove('nginx.service')
    if not units:
        return
    for unit in units:
        require(UNIT.fullmatch(unit) and not SYSTEM.match(unit),unit)
        guard = '/etc/systemd/system/'+unit+'.d/90-rfs-'+ident+'.conf'
        if stop:
            cmd('mkdir','-p',os.path.dirname(guard))
            cmd('sh','-c','printf "[Unit]\\nConditionPathExists=/run/rfs-'+ident+
                '\\n" > '+shlex.quote(guard))
        else:
            cmd('rm','-f',guard)
    cmd('systemctl','daemon-reload')
    if stop:
        cmd('systemctl','stop',*units)
    else:
        for group in startup_groups(units):
            cmd('systemctl','start',*group)
    restarts = {}
    for delay in ([0] if stop else [2,5,10]):
        time.sleep(delay)
        for unit in units:
            state = cmd('systemctl','show','--value','-p','ActiveState',unit).strip()
            if not stop and state=='inactive' and successful_oneshot(cmd,unit):
                continue
            require(state==('inactive' if stop else 'active'),unit+' '+state)
            if not stop and unit.endswith('.service'):
                count = cmd('systemctl','show','--value','-p','NRestarts',unit).strip()
                require(delay!=10 or restarts.get(unit)==count,unit+' restarting')
                restarts[unit] = count


def stop_containers(cmd):
    ids = cmd('docker','ps','-q','--no-trunc').split()
    if ids:
        require(all(re.fullmatch('[a-f0-9]{64}',x) for x in ids),'Container ID')
        cmd('docker','stop',*ids)
    # AutoRemove containers need not exist after a successful stop.
    require(not cmd('docker','ps','-q').strip(),'Docker writers still running')


class TransferStopped(Exception):
    pass


def sync_lock(job):
    import fcntl
    lock=(job/'sync.lock').open('a')
    fcntl.flock(lock,fcntl.LOCK_EX)
    return lock


def request_sync(job,run,command):
    import backup
    with sync_lock(job):
        control=api_read(job/'sync.json')
        require(run and run==control.get('run') and command in control.get('actions',[]),'MIGRATION_STALE')
        require(control.get('request',command)==command,'MIGRATION_BUSY')
        backup.atomic_json(job/'sync.json',dict(control,request=command))


def sync(ssh,peer,stage,paths,final,repair=False):
    try:
        return managed_sync(ssh,peer,stage,paths,final,repair)
    finally:
        if paths==['/'] and stage.is_dir() and not stage.is_symlink():stage.chmod(0o700)


def managed_sync(ssh,peer,stage,paths,final,repair=False):
    import backup
    job=stage.parent
    state=api_read(job.parent/'current.json')
    run=state.get('apiRun') if state.get('id')==job.name and '-F' in ssh else None
    if not run:return sync_pass(ssh,peer,stage,paths,final,repair)
    actions=(['pause'] if state.get('fullRoot') else ['pause','stop']) if state['phase']=='initial' else ['pause'] if final else []
    with sync_lock(job):
        backup.atomic_json(job/'sync.json',dict(run=run,actions=actions))
    try:
        sync_pass(ssh,peer,stage,paths,final,repair)
    finally:
        with sync_lock(job):
            request=api_read(job/'sync.json').get('request')
            backup.atomic_json(job/'sync.json',{})
    if request:raise TransferStopped(request)


def independent_ssh(ssh):
    """Reuse the pinned identity and lease, but never a shared TCP master."""
    out=['ssh','-o','ControlMaster=no','-o','ControlPath=none','-o','ControlPersist=no']
    args=iter(ssh[1:])
    for arg in args:
        if arg=='-S':
            next(args)
        elif arg=='-o':
            value=next(args)
            if not value.lower().startswith(('controlmaster=','controlpath=','controlpersist=')):out.extend([arg,value])
        else:out.append(arg)
    return out


def transfer_groups(files,count):
    # Largest first, stable tie-breaking. One owner per path. Only regular
    # file payloads; rsync -H's hardlink references wait for reconciliation.
    groups=[[] for _ in range(count)]
    sizes=[0]*count
    for name in sorted(files,key=lambda k:(-files[k],k)):
        i=min(range(count),key=lambda j:(sizes[j],len(groups[j]),j))
        groups[i].append(name)
        sizes[i]+=files[name]
    return [sorted(group) for group in groups if group]


def record_payload(raw,files):
    if not raw.startswith(b'RFS:'):return False
    parts=raw.split(b':',3)
    if len(parts)!=4:return True
    parts[2]=parts[2].replace(b',',b'')
    if not parts[1].startswith(b'>f') or not parts[2].isdigit():return True
    name=os.fsdecode(parts[3])
    if (len(files)<150000 and name and '\\' not in name and not name.startswith(('/','-','#',';'))
            and all(p not in ('','.','..') for p in name.split('/')) and int(parts[2])):
        files[name]=int(parts[2])
    return True


def probe_rate(job,ssh,peer,count):
    # Time and byte bounded, non-compressible transport (Compression=no).
    import selectors
    children=[]
    with selectors.DefaultSelector() as selector:
        try:
            start=time.monotonic()
            for _ in range(count):
                p=subprocess.Popen([*ssh,peer,'head -c 4194304 /dev/zero'],stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,start_new_session=True,bufsize=0)
                children.append(p)
                selector.register(p.stdout,selectors.EVENT_READ)
            sizes={p.stdout:0 for p in children}
            while selector.get_map() and time.monotonic()-start<2:
                request=api_read(job/'sync.json').get('request')
                if request:raise TransferStopped(request)
                for key,_ in selector.select(.1):
                    chunk=os.read(key.fd,65536)
                    if not chunk:selector.unregister(key.fileobj)
                    sizes[key.fileobj]+=len(chunk)
            if any(not n for n in sizes.values()) or any(p.poll() not in (0,None) for p in children):return 0
            return sum(sizes.values())/max(.001,time.monotonic()-start)
        finally:
            for p in children:
                if p.poll() is None:p.kill()
                p.wait()
                p.stdout.close()


def choose_workers(job,ssh,peer,files,mode):
    limit=min(4,len(files))
    if mode=='single' or limit<2:return 1
    if mode=='fast':return limit
    size=sum(files.values())
    if size<32*1024**2 or max(files.values())>size*.9:return 1
    best=1
    rate=0
    for n in sorted({1,2,limit}):
        measured=probe_rate(job,ssh,peer,n)
        if not measured:return 1
        if measured>rate*1.12:
            rate=measured
            best=n
    return best


class ParallelProgress:
    def __init__(self,job,count,pending):
        import threading
        self.job=job
        self.count=count
        self.pending=pending
        self.lock=threading.Lock()
        self.abort=threading.Event()
        self.rows={}
        self.start=self.tick=time.monotonic()
        self.logged=self.written=self.previous=0
        self.speed=None
        self.history=api_read(job/'stream.json').get('events',[])
        self.finished={}
        self.active=0

    def update(self,index,row,totals):
        import backup
        with self.lock:
            self.rows[index]=row
            if row['mode'] in ('complete','interrupted','paused','cancelled'):
                self.finished[index]=dict(totals)
            now=time.monotonic()
            active=len(self.rows)-len(self.finished)
            if active and active==self.active and now-self.written<.45:return
            self.active=active
            size=sum(x.get('bytes',0) for x in self.rows.values())
            files=sum(x.get('files',0) or 0 for x in self.rows.values())
            if now-self.tick>=.75:
                self.speed=int(max(0,size-self.previous)/(now-self.tick))
                self.tick=now
                self.previous=size
            average=int(size/max(.001,now-self.start))
            total=self.pending if self.pending and size<=self.pending else None
            mode='transfer' if active else row['mode']
            if now-self.logged>=8 or not active:
                self.history.append(dict(at=time.time(),mode=mode,bytes=size,files=files,workers=active))
                self.logged=now
            live=dict(run=row['run'],mode=mode,workers=active,selected=self.count,bytes=size,
                      average=average,files=files,total=total,current=self.speed,
                      percent=round(100*size/total,2) if total else None,
                      eta=round((total-size)/average) if average and total else None,
                      lastActivity=max(x.get('lastActivity') or 0 for x in self.rows.values()) or None,
                      started=min(x['started'] for x in self.rows.values()),events=self.history[-48:])
            backup.atomic_json(self.job/'stream.json',live)
            self.written=now


def parallel_payloads(job,ssh,peer,stage,files,pending,mode):
    from concurrent.futures import ThreadPoolExecutor
    import backup
    ssh=independent_ssh(ssh)
    if mode=='auto' and len(files)>1:
        prior=api_read(job/'stream.json')
        backup.atomic_json(job/'stream.json',dict(prior,mode='probe',workers=0))
    try:count=choose_workers(job,ssh,peer,files,mode)
    except (OSError,subprocess.SubprocessError):count=1
    if count<2:return False
    parents=set()
    safe={}
    for position,(name,size) in enumerate(files.items()):
        if position%512==0:
            request=api_read(job/'sync.json').get('request')
            if request:raise TransferStopped(request)
        dest=stage/name
        # Never traverse an existing staging symlink or update two names of
        # the same inode concurrently. The single pass handles conflicts.
        if dest.parent not in parents:
            if dest.parent.resolve()!=dest.parent:continue
            try:dest.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
            except FileExistsError:continue
            parents.add(dest.parent)
        if dest.is_symlink() or dest.exists() and (not dest.is_file() or dest.stat().st_nlink>1):continue
        safe[name]=size
    groups=transfer_groups(safe,count)
    if len(groups)<2:return False
    aggregate=ParallelProgress(job,len(groups),pending)
    def send(index,group):
        manifest=job/('lane-'+str(index))
        manifest.write_bytes(b''.join(os.fsencode(name)+b'\0' for name in group))
        args=['rsync','-aAXSR','--numeric-ids','--partial','--no-implied-dirs','--no-recursive',
              '--no-dirs','--no-links','--no-specials','--no-devices','--from0','--files-from='+str(manifest),
              '--timeout=120','--stats','--info=progress2','--outbuf=N','-e',shlex.join(ssh),peer+':/',str(stage)+'/']
        try:
            result=api_transfer(args,job,None,lane=(aggregate,index))
            if result.returncode:aggregate.abort.set()
        except (OSError,subprocess.SubprocessError):
            aggregate.abort.set()
        finally:manifest.unlink(missing_ok=True)
    with ThreadPoolExecutor(len(groups)) as pool:
        futures=[pool.submit(send,i,g) for i,g in enumerate(groups)]
        for future in futures:future.result()
    request=api_read(job/'sync.json').get('request')
    if request:raise TransferStopped(request)
    data=api_read(job/'presentation.json')
    values=list(aggregate.finished.values())
    received=sum(x.get('Total bytes received',0) for x in values)
    transferred=sum(x.get('Total transferred file size',0) for x in values)
    view_update(job,received=data.get('received',0)+received,transferred=data.get('transferred',0)+transferred,
                selectedWorkers=len(groups),fallback=aggregate.abort.is_set())
    return True


# Same-release transfer is rooted at /, never at the application inventory.
# The list describes ownership boundaries, not applications to include.
CLONE_RUNTIME = ('/dev','/proc','/sys','/run')
CLONE_CONTROL = ('/etc/routerforge-server','/opt/routerforge-server','/var/lib/routerforge-server',
                 '/usr/local/bin/rfs','/usr/local/bin/vps-manager','/etc/nginx/conf.d/routerforge-api.conf')
CLONE_HOST = (
    # Storage, boot chain, machine identity, provisioning and network.
    '/boot','/etc/kernel','/etc/initramfs-tools','/var/lib/initramfs-tools','/var/lib/grub',
    '/var/lib/shim-signed','/etc/apt/apt.conf.d/01autoremove-kernels','/etc/fstab','/etc/crypttab','/etc/default/grub','/etc/default/grub.d',
    '/etc/machine-id','/var/lib/dbus/machine-id','/etc/hostname','/etc/hosts','/etc/cloud',
    '/var/lib/cloud','/etc/netplan','/etc/network','/etc/systemd/network','/etc/NetworkManager',
    '/var/lib/NetworkManager','/etc/resolv.conf','/var/lib/systemd/random-seed',
    # Preserve the destination login path, including admin overrides.
    '/etc/ssh','/etc/default/ssh','/etc/pam.d','/etc/security','/etc/sudoers','/etc/sudoers.d',
    '/etc/nsswitch.conf','/etc/systemd/system/ssh.service.d','/etc/systemd/system/ssh.socket.d')


def clone_platform(pair):
    a,b=pair['source'],pair['destination']
    return (a.get('compatible') and b.get('compatible') and a.get('os')==b.get('os')=='ubuntu'
            and a.get('version')==b.get('version') and a.get('arch')==b.get('arch')=='x86_64')


DIRECT_EXTRA_EXCLUSIONS = (
    '/var/lib/dpkg','/var/lib/apt','/etc/apt','/usr/lib/modules','/var/lib/dkms',
    '/usr/src','/boot','/etc/cloud','/var/lib/cloud')


def validate_disk_exclusions(values,candidates=()):
    allowed={str(x.get('path')) for x in candidates if isinstance(x,dict) and isinstance(x.get('path'),str)}
    result=[]
    for value in values or ():
        require(isinstance(value,str) and re.fullmatch(r'/[A-Za-z0-9][A-Za-z0-9_./@:+-]{0,255}',value),
                'MIGRATION_DISK_EXCLUSION')
        path=str(PurePosixPath(value))
        require(path==value and path not in ('/','/etc','/var','/opt','/home','/root'),
                'MIGRATION_DISK_EXCLUSION')
        if allowed:require(path in allowed,'MIGRATION_DISK_EXCLUSION_NOT_ANALYZED')
        result.append(path)
    return sorted(set(result),key=lambda x:(len(x),x))


def disk_candidates(remote):
    """Read-only hints for optional cache/log cleanup; never excludes by itself."""
    paths=('/opt/lucx-country-patch','/var/log','/root/.cache','/root/go',
           '/var/backups','/opt/backups','/var/lib/routerforge-server/backups')
    try:
        text=remote('sh','-c','for p in "$@"; do test -e "$p" && du -sx -B1 -- "$p" 2>/dev/null || true; done','rfs',*paths)
    except (OSError,ValueError,RuntimeError,subprocess.SubprocessError):
        return []
    result=[]
    for line in text.splitlines():
        fields=line.split('\t',1)
        if len(fields)!=2:fields=line.split(None,1)
        if len(fields)!=2 or not fields[0].isdigit():continue
        path=fields[1].strip()
        if path in paths:result.append(dict(path=path,bytes=int(fields[0])))
    return sorted(result,key=lambda row:(-row['bytes'],row['path']))


def estimate_remote_bytes(remote,paths):
    values=[]
    for start in range(0,len(paths),64):
        batch=[p for p in paths[start:start+64] if isinstance(p,str) and p.startswith('/')]
        if not batch:continue
        try:text=remote('sh','-c','total=0; for p in "$@"; do test -e "$p" || continue; n=$(du -sx -B1 -- "$p" 2>/dev/null | awk "NR==1{print \\$1}"); case "$n" in (*[!0-9]*|"") continue;; esac; total=$((total+n)); done; echo "$total"','rfs',*batch)
        except (OSError,ValueError,RuntimeError,subprocess.SubprocessError):continue
        for line in text.splitlines():
            if line.strip().isdigit():values.append(int(line.strip()))
    # ``du`` reports one row per selected root.  Duplicate nested roots are
    # removed by discover(), but retain the defensive maximum instead of
    # claiming a smaller requirement when a remote implementation aggregates.
    return sum(values)


def apply_disk_exclusions(paths,excluded):
    excluded=tuple(PurePosixPath(x) for x in excluded or ())
    return [path for path in paths if not any(PurePosixPath(path)==root or root in PurePosixPath(path).parents
                                              for root in excluded)]


def clone_exclusions(remote,selected=()):
    import backup
    # Inspect the actual mount tree on each pass. Do not use -x: /home,
    # /srv and application volumes can be separate persistent filesystems.
    temporary={'proc','sysfs','devpts','devtmpfs','tmpfs','ramfs','cgroup','cgroup2','securityfs',
               'debugfs','tracefs','pstore','mqueue','bpf','configfs','hugetlbfs','fusectl','autofs',
               'binfmt_misc','efivarfs','nsfs','rpc_pipefs'}
    excluded=set(CLONE_RUNTIME+CLONE_CONTROL)
    excluded.update(backup.swap_files(remote('cat','/proc/swaps'),remote('cat','/etc/fstab')))
    excluded.update(clone_target_swap(Path('/'))[0])
    for line in remote('cat','/proc/self/mountinfo').splitlines():
        left,right=line.split(' - ',1)
        path=backup.linux_path(left.split()[4])
        kind=right.split()[0]
        if path=='/':continue
        if kind in temporary or (kind=='overlay' and path.endswith('/merged')) or (
                kind=='squashfs' and path.startswith('/snap/')):
            excluded.add(path)
    excluded.update(validate_disk_exclusions(selected))
    return sorted(excluded)


def direct_exclusions(remote,selected=()):
    """Protected paths for same-size deployment into the live destination."""
    excluded=set(clone_exclusions(remote,selected))
    excluded.update(CLONE_HOST)
    excluded.update(DIRECT_EXTRA_EXCLUSIONS)
    # These are selectively copied by the bounded auxiliary pass when needed.
    excluded.update(FIREWALL_FILES)
    return sorted(excluded)


def direct_manifest(job,paths):
    manifest=Path(job)/'direct-manifest'
    safe=[]
    for path in sorted(set(paths)):
        require(isinstance(path,str) and path.startswith('/') and '..' not in PurePosixPath(path).parts,
                'MIGRATION_PATH')
        safe.append(path.lstrip('/') or '.')
    manifest.write_text(''.join(x+'\n' for x in safe))
    return manifest


def direct_sync(ssh,peer,job,paths,remote,final=False):
    """Stream selected source paths into the fenced destination.

    Unlike full staging this never creates a second source tree. Rsync's
    backup-dir contains only files actually replaced by this attempt, forming
    the selective rollback journal. No destination-only files are deleted.
    """
    from backup import RECOVERY_RSYNC
    job=Path(job)
    manifest=direct_manifest(job,paths)
    rollback=job/'direct-rollback'
    rollback.mkdir(mode=0o700,exist_ok=True)
    state=api_read(job.parent/'current.json')
    excluded=direct_exclusions(remote,state.get('diskExclusions',[]))
    args=[*RECOVERY_RSYNC,'--relative','--partial','--checksum','--no-implied-dirs',
          '--files-from='+str(manifest),'--backup','--backup-dir='+str(rollback),
          '--timeout=120','--stats','--outbuf=L',*clone_filters(excluded),
          '-e',shlex.join(ssh),peer+':/','/']
    state=api_read(job.parent/'current.json')
    run=state.get('apiRun') if state.get('id')==job.name and '-F' in ssh else None
    if run:
        actions=['pause'] if final else ['pause','stop'] if state.get('phase')=='initial' else []
        with sync_lock(job):
            import backup
            backup.atomic_json(job/'sync.json',dict(run=run,actions=actions))
    try:
        result=api_transfer(args,job,None)
    finally:
        request=api_read(job/'sync.json').get('request') if run else None
        if run:
            with sync_lock(job):
                import backup
                backup.atomic_json(job/'sync.json',{})
        if request:raise TransferStopped(request)
    if result.returncode:raise RuntimeError('Direct deployment transfer failed (rc=%s)'%result.returncode)
    state=api_read(job.parent/'current.json')
    view=api_read(job/'presentation.json')
    received=result.stdout.get('Total bytes received',0) if isinstance(result.stdout,dict) else 0
    transferred=result.stdout.get('Total transferred file size',0) if isinstance(result.stdout,dict) else 0
    backup_manifest=job/'direct-rollback-manifest'
    if rollback.is_dir():
        backup_manifest.write_text(''.join(str(p.relative_to(rollback))+'\n' for p in rollback.rglob('*')
                                           if p.is_file() or p.is_symlink()))
    view_update(job,received=view.get('received',0)+received,transferred=view.get('transferred',0)+transferred,
                directMode=True,stagingBytes=0,rollbackBytes=disk_path_bytes(rollback))
    refresh_disk_accounting(job,state)
    return result


def direct_adapt(job,src,dst,paths):
    issues=set();tracked=set();mapping=address_map(src,dst)
    for name in paths:
        path=Path(name)
        if not path.exists() or path.is_symlink() or path.parent.resolve()!=path.parent:continue
        tree=path.rglob('*') if path.is_dir() else (path,)
        for file in tree:
            if file.is_symlink() or not file.is_file():continue
            if adapt(file,src.get('route',''),dst.get('route',''),issues,mapping):
                tracked.add(str(file))
    backup.atomic_json(Path(job)/'review-files.json',sorted(tracked))
    backup.atomic_json(Path(job)/'review.json',[(p,n) for p,n in sorted(issues)])
    if issues:
        view=api_read(Path(job)/'presentation.json')
        view_update(job,repairRequired=sorted(set(view.get('repairRequired',[]))))


def restore_direct_rollback(job):
    from backup import RECOVERY_RSYNC
    rollback=Path(job)/'direct-rollback'
    if not rollback.is_dir():return []
    manifest=Path(job)/'direct-rollback-manifest'
    rows=[str(path.relative_to(rollback)) for path in rollback.rglob('*')
          if path.is_file() or path.is_symlink()]
    if rows:
        manifest.write_text(''.join(row+'\n' for row in rows))
        call(*RECOVERY_RSYNC,'--relative','--files-from='+str(manifest),str(rollback)+'/', '/')
    return rows


def direct_capacity_check(job,state):
    view=api_read(Path(job)/'presentation.json')
    disk=disk_accounting(job,state,view)
    view_update(job,disk=disk)
    # This is an actual direct-deployment capacity gate: there is no hidden
    # second source tree to make the check pass after the copy starts.
    require((disk.get('free') or 0)>=disk.get('requiredFree',0)+256*2**20,
            'MIGRATION_INSUFFICIENT_SPACE')
    return disk


def direct_delta(ssh,peer,job,paths,remote):
    """Measure changed bytes against the live destination without staging."""
    from backup import RECOVERY_RSYNC
    job=Path(job)
    manifest=direct_manifest(job,paths)
    state=api_read(job.parent/'current.json')
    excluded=direct_exclusions(remote,state.get('diskExclusions',[]))
    itemized=[]
    args=[*RECOVERY_RSYNC,'--relative','--dry-run','--checksum','--no-implied-dirs',
          '--files-from='+str(manifest),'--itemize-changes','--out-format=%i|%n',
          '--stats','--outbuf=L',*clone_filters(excluded),
          '-e',shlex.join(ssh),peer+':/','/']
    result=api_transfer(args,job,None,scan=True,itemized=itemized)
    if result.returncode:raise RuntimeError('Direct deployment preflight failed (rc=%s)'%result.returncode)
    total=result.stdout.get('Total transferred file size',0) if isinstance(result.stdout,dict) else 0
    # Rsync's backup directory stores only destination entries that are
    # replaced. New files need incoming space but no rollback copy. Use the
    # itemized dry-run to keep same-size migrations from reserving a second
    # complete source tree merely because the source has new files.
    rollback=0
    for marker,name in itemized:
        if marker[0] not in '<>c' or len(marker)<2 or marker[1] not in 'fLDS':continue
        if '+' in marker[2:]:continue
        path=Path('/')/name.lstrip('/')
        try:
            rollback+=path.lstat().st_size
        except OSError:
            continue
    state['plannedBytes']=int(total or 0)
    state['directRollbackEstimate']=int(rollback)
    import backup
    backup.atomic_json(job.parent/'current.json',state)
    view_update(job,planned=state['plannedBytes'],directDelta=state['plannedBytes'],
                directRollbackEstimate=state['directRollbackEstimate'])
    return state['plannedBytes']


def direct_prepare(job,state,src,dst,ssh,peer,remote):
    """Fence destination applications and stream the bounded initial pass."""
    import backup
    if not state.get('directTargetFenced'):
        target=target_units(sorted(set(src.get('apps',[]))|set(dst.get('apps',[]))))
        loaded=[u for u in target if call('systemctl','show','--value','-p','LoadState',u).strip()=='loaded']
        if loaded:
            # Keep the pre-existing destination state so cancelling before
            # cutover can restore only services that were running beforehand.
            state['directTargetUnits']=[u for u in loaded if
                                        call('systemctl','show','--value','-p','ActiveState',u).strip()=='active']
            control(call,loaded,True,state['id'])
        state['directTargetFenced']=True
        backup.atomic_json(ROOT/'current.json',state)
    direct_delta(ssh,peer,job,state['paths'],remote)
    state.update(plannedBytes=api_read(ROOT/'current.json').get('plannedBytes',state.get('plannedBytes',0)),
                 directRollbackEstimate=api_read(ROOT/'current.json').get('directRollbackEstimate',state.get('directRollbackEstimate',0)))
    direct_capacity_check(job,state)
    request=api_read(Path(job)/'sync.json').get('request')
    if request:raise TransferStopped(request)
    direct_sync(ssh,peer,job,state['paths'],remote,False)
    request=api_read(Path(job)/'sync.json').get('request')
    if request:raise TransferStopped(request)
    direct_adapt(job,src,dst,state['paths'])


def direct_restore_destination(job,state,restart=False):
    if not state.get('directDeployment'):return
    restore_direct_rollback(job)
    if state.get('directTargetFenced'):
        for unit in target_units(state.get('units',[])):
            guard=UNIT_DIR/(unit+'.d')/('90-rfs-'+state['id']+'.conf')
            guard.unlink(missing_ok=True)
        call('systemctl','daemon-reload')
        if restart and state.get('directTargetUnits'):
            control(call,state['directTargetUnits'],False,state['id'])


def clone_target_swap(target):
    import backup
    swaps=backup.read_swap_file(Path('/proc/swaps')) if target==Path('/') else ''
    paths=backup.swap_files(swaps,backup.read_swap_file(target/'etc/fstab')) | set(backup.SWAP_CONTROL)
    return paths,backup.active_swap(swaps)


def clone_preserved(job,target):
    return set(api_read(job/'clone-excludes.json')) | clone_target_swap(target)[0]


def verify_clone_swap(target,before,job=None):
    after=clone_target_swap(target)[1]
    require(all(after.get(path)==kind for path,kind in before.items()),'Destination swap is no longer active')
    if target==Path('/'):
        from swap_manager import SwapManager
        result=SwapManager().recover(before,after)
        if job is not None:view_update(job,swap=result)


def clone_filters(excluded):
    args=['--exclude='+re.sub(r'([\\*?\[])',r'\\\1',p) for p in excluded]
    # Temporary guards and migration jobs are operation state, not boot policy.
    args+=['--exclude=/etc/systemd/system/*.d/90-rfs-*.conf',
           '--exclude=/etc/systemd/system/**/rfs-migration-*',
           '--exclude=/etc/systemd/system/rfs-migration-*',
           '--exclude=/var/lib/docker/overlay2/*/merged/***']
    return args


def begin_clone(job,state,src,dst,remote,phase):
    import backup
    require(remote('cat','/etc/machine-id')==state['machine'],'Source changed')
    require(call('cat','/etc/machine-id')==dst['machine'],'Target identity changed')
    if not state.get('fullRoot'):
        # Keep the original plans for diagnosis and never discard a legacy tree.
        backup.atomic_json(job/'before-full.json',dict(state=state,source=src,target=dst))
    state.update(fullRoot=True,paths=['/'],defer=state.get('defer',True),cloneBlocked=False,publishPending=False)
    state.pop('activeSQLite',None)
    full_report(job)
    src.pop('portable',None)
    src.pop('logical',None)  # cold physical copy, including all SQL engines
    active=app_units(remote('systemctl','list-units','--plain','--no-legend','--type=service,timer,socket',
                            '--state=running,listening,waiting'))
    state['plannedUnits']=sorted(set(workloads(state.get('plannedUnits',state['units'])))|
                                 (set(active)-set(dst.get('apps',[]))))
    state['units']=list(state['plannedUnits'])
    backup.atomic_json(job/'source.json',src)
    backup.atomic_json(job/'clone-excludes.json',clone_exclusions(remote,state.get('diskExclusions',[])))
    view_update(job,prepared=False,accepted=False,reportReady=False,activationPending=False,fullRoot=True)
    phase('initial')


def clone_rsync(excluded):
    from backup import RECOVERY_RSYNC
    return [*RECOVERY_RSYNC,'--partial','--checksum','--delete-delay',
            '--info=progress2',*clone_filters(excluded)]


def clone_accounts(stage,target):
    """Keep live identities stable. Map only the incoming tree, never live files by ID."""
    import backup
    job=stage.parent
    bundle=backup.private_dir(job/'clone-accounts')
    def read(base,name):
        path=base/'etc'/name
        require(path.resolve()==path and path.is_file() and path.stat().st_nlink==1,str(path))
        return {row[0]:row for row in rows(path.read_text()) if len(row)>1}
    def joined(a,b):
        return ','.join(sorted(set(filter(None,(a+','+b).split(',')))))
    maps={}
    logins=set()
    for name in ('group','passwd','shadow','gshadow'):
        incoming=read(stage,name)
        local=read(target,name)
        if name in ('passwd','group'):
            require(incoming['root'][2]==local['root'][2]=='0','Invalid root identity')
            used={int(r[2]) for r in local.values()}
            reserved=used|{int(r[2]) for r in incoming.values()}
            numbers={}
            for key,row in sorted(incoming.items(),key=lambda item:(item[0] not in local,item[0])):
                old=int(row[2])
                if key in local:
                    new=int(local[key][2])
                elif old in numbers:new=numbers[old]
                elif old not in used:new=old
                else:
                    pool=range(999,99,-1) if old<1000 else range(1000,60000)
                    new=next((x for x in pool if x not in reserved),None)
                    if new is None:new=next(x for x in range(60000,65534) if x not in reserved)
                require((old==0)==(new==0) and numbers.setdefault(old,new)==new,'Ambiguous '+name+' ID '+str(old))
                row[2]=str(new)
                reserved.add(new)
                if name=='passwd':row[3]=str(maps['group'].get(int(row[3]),int(row[3])))
            maps[name]={i:j for i,j in numbers.items() if i!=j}
        for key,row in local.items():
            previous=incoming.get(key)
            if name=='passwd' and (key=='root' or row[-1].split('/')[-1] not in ('nologin','false')):
                logins.add(key)
            if not previous or name in ('passwd','shadow') and key in logins:
                incoming[key]=row
            elif name in ('group','gshadow'):
                previous[3]=joined(previous[3],row[3])
                if name=='gshadow':previous[2]=joined(previous[2],row[2])
        out=bundle/name
        call('cp','-a','--remove-destination',str(target/'etc'/name),str(out))
        out.write_text(''.join(':'.join(row)+'\n' for row in incoming.values()))
    backup.atomic_json(job/'clone-ids.json',maps)
    return []


def clone_owner_args(job):
    maps=api_read(job/'clone-ids.json')
    return ['--'+option+'='+','.join(str(a)+':'+str(b) for a,b in maps[key].items())
            for key,option in [('passwd','usermap'),('group','groupmap')] if maps.get(key)]


def clone_acls(stage,target,plan,job):
    ids=api_read(job/'clone-ids.json')
    maps={tag:{int(a):b for a,b in ids.get(key,{}).items()} for tag,key in ((2,'passwd'),(8,'group'))}
    if not any(maps.values()):return
    for raw in plan.read_bytes().split(b'\0'):
        if not raw:continue
        rel=os.fsdecode(raw)
        path=stage/rel
        if path.is_symlink():continue
        for key in os.listxattr(path,follow_symlinks=False):
            if key not in ('system.posix_acl_access','system.posix_acl_default'):continue
            acl=os.getxattr(path,key,follow_symlinks=False)
            mapped=mapped_acl(acl,maps)
            if mapped!=acl:os.setxattr(target/rel,key,mapped,follow_symlinks=False)


def clone_overlay(stage,target):
    require(stage.is_dir() and stage.resolve()==stage and stage!=target,'Invalid clone root')
    paths=list(CLONE_HOST+CLONE_CONTROL)
    for folder in ('root','home'):
        home=stage/folder
        if not home.is_dir() or home.is_symlink():continue
        for parent in ([home] if folder=='root' else home.iterdir()):
            if not parent.is_symlink() and (parent/'.ssh').is_dir():
                paths.append('/'+str(parent.relative_to(stage))+'/.ssh')
    for line in (target/'etc/passwd').read_text().splitlines():
        home=line.split(':')[5]
        if home.startswith('/') and '..' not in PurePosixPath(home).parts and exists(target/home[1:]/'.ssh'):
            paths.append(home.rstrip('/')+'/.ssh')
    # Never follow staged links into the running system.
    selected=[]
    for name in sorted(set(paths)):
        if name=='/var/lib/routerforge-server':continue
        rel=name[1:]
        path=stage/rel
        require(path.parent.resolve()==path.parent,'Unsafe clone parent '+name)
        if exists(target/rel):selected.append(rel)
        elif path.is_symlink() or path.is_file():path.unlink()
        elif path.is_dir():
            import shutil
            shutil.rmtree(path)
    call('rsync','-aHAXSR','--numeric-ids','--delete','--no-implied-dirs',*[str(target).rstrip('/')+'/./'+name for name in selected],str(stage)+'/')
    return clone_accounts(stage,target)


def clone_validate(stage):
    for rel in ('usr/lib/os-release','var/lib/dpkg/status','usr/bin/dpkg','usr/sbin/sshd'):
        path=stage/rel
        require(path.resolve().is_relative_to(stage) and path.is_file() and path.stat().st_size,'Missing '+rel)
    installed=call('dpkg-query','--admindir='+str(stage/'var/lib/dpkg'),'-W',
                   '-f=${binary:Package}\t${db:Status-Abbrev}\t${Version}\n')
    require(any(p=='dpkg' and state[1:2]=='i' for p,state,v in rows_tab(installed)),'Incomplete dpkg database')
    return {p:v for p,state,v in rows_tab(installed) if state[1:2]=='i'}


def rows_tab(text):
    return (line.split('\t') for line in text.splitlines() if line.count('\t')==2)


def clone_plan(stage,target,job,changed=None):
    # Build a NUL-delimited plan before touching the destination. Do not copy
    # a directory recursively from this plan: every child must pass separately.
    # DKMS source trees are restored selectively by prepare_clone_modules;
    # copying all historical /usr/src entries would mask the version choice.
    protect=set(CLONE_RUNTIME+CLONE_HOST+CLONE_CONTROL+('/etc/ufw','/usr/src','/usr/lib/modules','/var/lib/dkms',
        '/var/lib/dpkg','/etc/default/nginx','/etc/passwd','/etc/shadow','/etc/group','/etc/gshadow',
        '/etc/passwd-','/etc/shadow-','/etc/group-','/etc/gshadow-')) | clone_preserved(job,target)
    protected_packages=set(api_read(job/'clone-keep.json'))
    plan=job/('clone-plan' if changed is None else 'activation-plan')
    parents={parent for rel in changed for parent in rel.parents} if changed is not None else set()
    with plan.open('wb') as out:
        for folder,dirs,files in os.walk(stage):
            base=Path(folder)
            for entry in list(dirs)+files:
                path=base/entry
                rel=path.relative_to(stage)
                name='/'+str(rel)
                dest=target/rel
                if (name in protect or infrastructure(name) or entry=='.ssh' or
                        name in protected_packages):
                    if entry in dirs:dirs.remove(entry)
                    continue
                if changed is not None:
                    if entry in dirs and rel not in parents:dirs.remove(entry)
                    if rel not in changed:continue
                require(dest.parent.resolve()==dest.parent,'Unsafe target parent: '+name)
                if dest.is_symlink() and not path.is_symlink() and path.is_dir() and name.startswith('/usr/share/doc/'):
                    # Preserve target package documentation aliases without traversing them.
                    if entry in dirs:dirs.remove(entry)
                    continue
                if dest.is_symlink() and path.is_symlink() and os.readlink(dest)==os.readlink(path):continue
                require(not exists(dest) or dest.is_symlink() or path.is_symlink() or
                        path.is_dir()==dest.is_dir(),'Target type conflict: '+name)
                if dest.is_dir() and not dest.is_symlink() and path.is_symlink():
                    raise ValueError('Refusing to replace live directory '+name)
                if path.is_socket():continue
                out.write(os.fsencode(str(rel))+b'\0')
    return plan


def clone_apply(stage,target,job):
    import fcntl,contextlib
    swaps=clone_target_swap(target)[1]
    db=target/'var/lib/dpkg'
    with contextlib.ExitStack() as stack:
        for name in ('lock-frontend','lock'):
            fd=stack.enter_context((db/name).open('a'))
            fcntl.lockf(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        require((db/'status').read_bytes()==(job/'status.before').read_bytes() and
                not any((db/'updates').glob('[0-9]*')),'Destination packages changed')
        install_clone(stage,target,job,db)
        verify_clone_swap(target,swaps,job)


def copy_clone_changes(stage,target,job,rollback,changed=None):
    from backup import RECOVERY_RSYNC
    plan=clone_plan(stage,target,job,changed)
    call(*RECOVERY_RSYNC,*clone_owner_args(job),'--checksum','--no-recursive','--dirs',
         '--no-implied-dirs','--from0','--files-from='+str(plan),'--delay-updates',
         '--backup','--backup-dir='+str(rollback),str(stage)+'/',str(target)+'/')
    clone_acls(stage,target,plan,job)


def install_clone(stage,target,job,db):
    rollback=job/'clone-rollback'
    copy_clone_changes(stage,target,job,rollback)
    call('rsync','-aAX','--numeric-ids','--checksum','--backup','--backup-dir='+str(rollback/'etc'),
         *(str(job/'clone-accounts'/name) for name in ('group','gshadow','shadow','passwd')),str(target/'etc')+'/')
    call('rsync','-aHAX','--checksum','--delay-updates','--delete-delay','--backup',
         '--backup-dir='+str(rollback/'var/lib/dpkg'),'--exclude=/lock*','--exclude=/updates/*',
         '--exclude=/triggers/Lock',str(job/'clone-dpkg')+'/',str(db)+'/')
    if (job/'extended_states').exists():
        call('rsync','-a','--chmod=F644','--backup','--backup-dir='+str(rollback/'var/lib/apt'),
             str(job/'extended_states'),str(target/'var/lib/apt')+'/')
    require(clone_validate(target)==api_read(job/'clone-versions.json'),'Installed packages differ from plan')
    apt_check(db)


def user_guard(job,uid):
    return UNIT_DIR/('user@'+str(uid)+'.service.d')/('90-rfs-'+job.name+'.conf')


def clone_user_services(job,activate):
    import backup,grp,pwd
    journal=job/'active-users.json'
    if not activate:
        for user,units in api_read(journal).items():
            row=pwd.getpwnam(user)
            uid=row.pw_uid
            guard=user_guard(job,uid)
            guard.parent.mkdir(exist_ok=True)
            require(guard.parent.resolve()==guard.parent and not guard.is_symlink(),'Unsafe user guard')
            guard.write_text('[Unit]\nConditionPathExists=/run/rfs-'+job.name+'\n')
            call('systemctl','daemon-reload')
            if Path('/run/user',str(uid),'bus').exists():
                call('runuser','-u',user,'--','env','XDG_RUNTIME_DIR=/run/user/'+str(uid),
                     'systemctl','--user','stop',*units)
            call('systemctl','stop','user@'+str(uid)+'.service')
        journal.unlink(missing_ok=True)
        return
    active={}
    folder=job/'stage/var/lib/systemd/linger'
    if not folder.is_dir() or folder.resolve()!=folder:return
    for marker in folder.iterdir():
        user=marker.name
        if not re.fullmatch(r'[A-Za-z_][A-Za-z_0-9.-]*',user):continue
        row=pwd.getpwnam(user)
        home=Path(row.pw_dir)
        require(home.is_absolute() and home.resolve()==home,'Invalid user home')
        folder=job/'stage'/str(home)[1:]/'.config/systemd/user'
        units=workloads(sorted({p.name for name in ('default','timers','sockets')
            if (wants:=folder/(name+'.target.wants')).is_dir() and wants.resolve()==wants
            for p in wants.iterdir() if p.is_symlink() and UNIT.fullmatch(p.name)}))
        if not units:continue
        user_guard(job,row.pw_uid).unlink(missing_ok=True)
        call('systemctl','daemon-reload')
        active[user]=units
        backup.atomic_json(journal,active)
        account=dict(name=user,uid=row.pw_uid,gid=row.pw_gid,group=grp.getgrgid(row.pw_gid).gr_name,home=str(home))
        try:
            backup.activate_user(dict(account=account,units=units),backup.deploy_command)
        except backup.Failure as exc:
            detail=listener_diagnostics({},call,[])
            raise ValueError(f'User services {user}: {exc} / {detail}') from exc


def clone_users(remote,state,save):
    # User managers own user services and timers; the root SSH session lives
    # in a separate session scope. Do not unfreeze a pre-existing admin freeze.
    listing=remote('systemctl','list-units','--plain','--no-legend','--state=running','user@*.service')
    for row in listing.splitlines():
        unit=row.split()[0]
        if not re.fullmatch(r'user@\d+\.service',unit):continue
        if remote('systemctl','show','--value','-p','FreezerState',unit).strip()!='running':continue
        if state.get('switching'):
            state.setdefault('stoppedUsers',[]).append(unit)
            save()
            guard='/etc/systemd/system/'+unit+'.d/90-rfs-'+state['id']+'.conf'
            remote('mkdir','-p',os.path.dirname(guard))
            remote('sh','-c','printf "[Unit]\\nConditionPathExists=/run/rfs-'+state['id']+'\\n" > '+shlex.quote(guard))
            remote('systemctl','daemon-reload')
            remote('systemctl','stop',unit)
            continue
        state.setdefault('frozenUsers',[]).append(unit)
        save()
        remote('systemctl','freeze',unit)


def thaw_users(remote,state):
    for unit in state.get('stoppedUsers',[]):
        require(re.fullmatch(r'user@\d+\.service',unit),'Invalid user manager')
        remote('rm','-f','/etc/systemd/system/'+unit+'.d/90-rfs-'+state['id']+'.conf')
        remote('systemctl','daemon-reload')
        remote('systemctl','start',unit)
        unit_status(remote,unit)
    state.pop('stoppedUsers',None)
    for unit in state.get('frozenUsers',[]):
        require(re.fullmatch(r'user@\d+\.service',unit),'Invalid user manager')
        if remote('systemctl','show','--value','-p','FreezerState',unit).strip()=='frozen':
            remote('systemctl','thaw',unit)
        unit_status(remote,unit)
    state.pop('frozenUsers',None)


# Boot files and the packages that own them stay together. The Python ABI of
# migrated applications follows the source, not the host's default python3.
BOOT_PACKAGE=re.compile(r'^(?:linux-(?:base|image|main-modules|modules|headers|generic|virtual|tools|cloud-tools|aws|azure|gcp|kvm|oem|oracle|signed|firmware|buildinfo|restricted-modules|objects|signatures|[^:]*-[0-9]+[.][0-9]+[.][0-9]+)|grub|shim|initramfs-tools|dracut|efibootmgr|mokutil|systemd-boot)(?:-|:|$)')
HOST_PACKAGE=re.compile(r'^(?:openssh|libpam|libnss-systemd|netplan|libnetplan|network-manager|systemd|libsystemd|udev|libudev|cloud-init|nginx|libnginx|routerforge|sudo|iproute2|ifupdown|isc-dhcp|dhcpcd|rsync)(?:[0-9]|-|:|$)')


def package_records(folder):
    result={}
    for record in (folder/'status').read_bytes().split(b'\n\n'):
        if not record.strip():continue
        fields=dict(re.findall(rb'(?m)^([A-Za-z-]+): (.*)$',record))
        name=fields[b'Package'].decode()
        if fields.get(b'Multi-Arch')==b'same':name+=':'+fields[b'Architecture'].decode()
        require(name not in result,'Duplicate dpkg package '+name)
        result[name]=record.strip()
    return result


def package_files(folder,packages):
    paths=set()
    for package in packages:
        listing=folder/'info'/(package+'.list')
        if not listing.is_file():continue
        for line in listing.read_text(errors='surrogateescape').splitlines():
            if line.startswith('/') and '..' not in PurePosixPath(line).parts:
                paths.add(re.sub(r'^/(bin|sbin|lib|lib64)/',r'/usr/\1/',line))
    return paths


def reconcile_admin(src,dst,out,keep,drop,protected):
    import shutil
    native={pkg.split(':')[0] for pkg in keep}
    def retained(pkg):return pkg in keep or ':' not in pkg and pkg in native
    def owned(name):
        return name in protected or any(name==p or name.startswith(p+'/') for p in CLONE_HOST+CLONE_CONTROL)
    def lines(root,name):
        f=root/name
        return f.read_text().splitlines() if f.is_file() else []
    # Diversions are ordered triples; statoverride rows can contain spaces.
    ids=api_read(out.parent/'clone-ids.json')
    for name in ('diversions','statoverride'):
        data={}
        for folder in (src,dst):
            content=lines(folder,name)
            stride=3 if name=='diversions' else 1
            require(len(content)%stride==0,'Malformed '+name)
            for i in range(0,len(content),stride):
                row=content[i:i+stride]
                path=row[0] if stride==3 else row[0].split(None,3)[3]
                local=owned(path) or stride==3 and retained(row[2])
                if stride==1 and folder==src:
                    fields=row[0].split(None,3)
                    for index,kind in enumerate(('passwd','group')):
                        value=fields[index]
                        if value.startswith('#') and value[1:] in ids.get(kind,{}):
                            fields[index]='#'+str(ids[kind][value[1:]])
                    row=[' '.join(fields)]
                if (folder==dst)==local or folder==dst and path not in data and not local:
                    data[path]=row
        if data or (out/name).exists():
            (out/name).write_text(''.join(line+'\n' for row in data.values() for line in row))
    # Keep the entire alternative group, including slaves, with its provider.
    for alt in (dst/'alternatives').glob('*'):
        if not alt.is_file():continue
        group=lines(dst,'alternatives/'+alt.name)
        if len(group)<2:continue
        if not (out/'alternatives'/alt.name).exists() or owned(group[1]):
            (out/'alternatives').mkdir(exist_ok=True)
            shutil.copy2(alt,out/'alternatives'/alt.name)
            protected.update(('/etc/alternatives/'+alt.name,group[1]))
            for i in range(2,len(group)-1,2):
                if not group[i]:break
                protected.update(('/etc/alternatives/'+group[i],group[i+1]))
    for folder in (src,dst):
        require(not lines(folder,'triggers/Unincorp'),'Unprocessed dpkg triggers')
    for trigger in set(f.name for root in (src,dst) for f in (root/'triggers').glob('*'))-{'Lock','Unincorp'}:
        merged={}
        for folder in (src,dst):
            for row in lines(folder,'triggers/'+trigger):
                key,_,values=row.partition(' ') if trigger=='File' else ('','','')
                for value in (values.split() if key else row.split()):
                    pkg=value.split('/')[0]
                    if (folder==dst)==retained(pkg) and pkg not in drop:
                        merged.setdefault(key,set()).add(value)
        path=out/'triggers'/trigger
        if merged:
            path.parent.mkdir(exist_ok=True)
            path.write_text(''.join((k+' ' if k else '')+(' ' if k else '\n').join(sorted(v))+'\n' for k,v in merged.items()))
        else:path.unlink(missing_ok=True)


def refresh_clone_repositories(job,stage,codename,probe_allowed=True):
    """Probe a changed vendor suite with APT signature checks in private lists."""
    import tempfile,hashlib,backup
    proofs=api_read(job/'repo-proofs.json')
    if codename not in ('noble','resolute'):return
    folder=stage/'etc/apt/sources.list.d'
    require(folder.resolve()==folder,'Unsafe repository directory')
    warnings=[]
    for path in sorted(folder.glob('*')):
        if path.suffix not in ('.sources','.list') or path.is_symlink() or not path.is_file():continue
        body=path.read_text()
        records=list(apt_records(path,body))
        if len(records)!=1:continue
        enabled,url,suite,components,key,arch=records[0]
        if not enabled or suite==codename or suite not in ('focal','jammy','noble','resolute'):continue
        if not re.fullmatch(r'https://[\w.-]+(?:/[\w./+-]*)?',url):continue
        if not re.fullmatch(r'/(?:etc/apt/keyrings|usr/share/keyrings)/[\w.-]+\.(?:asc|gpg)',key):continue
        if not re.fullmatch(r'[\w .+-]*',components+arch):continue
        signing=stage/key[1:]
        if signing.resolve()!=signing or not signing.is_file():continue
        if path.suffix=='.sources':
            changed=re.sub(r'(?im)^(Suites:\s*)'+suite+r'(?=\s|$)',r'\g<1>'+codename,body)
        else:
            changed=body.replace(url+' '+suite+' ',url+' '+codename+' ')
        if body==changed:continue
        require(path.stat().st_nlink==1,'Linked repository definition')
        digest=hashlib.sha256(changed.encode()+b'\0'+signing.read_bytes()).hexdigest()
        if proofs.get(path.name)==digest:
            path.write_text(changed)
            continue
        if not probe_allowed:
            warnings.append(path.name)
            continue
        with tempfile.TemporaryDirectory(dir=job) as tmp:
            probe=Path(tmp)/'probe.sources'
            probe.write_text(f'Types: deb\nURIs: {url}\nSuites: {codename}\nComponents: {components}\nSigned-By: {signing}\n')
            try:
                subprocess.run(['apt-get','-o','Dir::Etc::sourcelist='+str(probe),'-o','Dir::Etc::sourceparts=-',
                                '-o','Dir::State::lists='+tmp,'-o','APT::Update::Error-Mode=any','update'],
                               timeout=120,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
            except (subprocess.CalledProcessError,subprocess.TimeoutExpired):
                warnings.append(path.name)
                continue
        proofs[path.name]=digest
        backup.atomic_json(job/'repo-proofs.json',proofs)
        path.write_text(changed)
    view_update(job,repositoryWarnings=warnings)


def clone_replacements(incoming,installed):
    import backup
    def names(record,field):
        value=re.search(rb'(?m)^'+field+rb': (.*)$',record)
        return set(re.findall(r'(?:^|,)\s*([a-z0-9][a-z0-9+.-]*)',value[1].decode())) if value else set()
    selected={}
    for old in installed.keys()-incoming.keys():
        if b'Status: install ok installed\n' not in installed[old]:continue
        capabilities=names(installed[old],b'Provides') & {'time-daemon'}
        tool=backup.APT_TOOL_REPLACEMENTS.get(old)
        if not capabilities and not tool:continue
        for new in incoming.keys()-installed.keys():
            record=incoming[new]
            if b'Status: install ok installed\n' not in record:continue
            if new==tool or capabilities & names(record,b'Provides') & names(record,b'Conflicts'):
                require(old not in selected,'Ambiguous replacement: '+old)
                selected[old]=new
    return selected


def prepare_clone_packages(job,stage):
    import backup
    status=stage/'var/lib/dpkg/status'
    require(status.resolve()==status,'Unsafe staged package database')
    replacements=clone_replacements(package_records(status.parent),package_records(Path('/var/lib/dpkg')))
    if not replacements:return
    activity(job,'dependencies')
    command=[x for x in backup.APT_RECOVERY_FLAGS if x!='--no-remove']
    args=['install',*sorted(replacements.values()),*(x+'-' for x in sorted(replacements))]
    run=backup.deploy_command
    run(['apt-get','update'],timeout=600)
    preview=run([*command,'-s',*args],capture=True,timeout=240)
    replacement_flags(preview,set())
    removed={native_package(row.split()[1]) for row in preview.splitlines() if row.startswith('Remv ')}
    require(removed==set(replacements),'Unexpected dependency removal')
    require(not re.search(r'(?m)^Inst \S+ \[',preview),'Unexpected dependency upgrade')
    activity(job,'install',str(len(replacements)))
    run([*command,'-y',*args],timeout=1800)
    call('apt-get','-s','check')
    view_update(job,cloneReplacements=[old+' → '+new for old,new in sorted(replacements.items())])


def clone_packages(stage,target,job):
    import backup,shutil
    source=clone_validate(stage)
    local=clone_validate(target)
    src=stage/'var/lib/dpkg'
    dst=target/'var/lib/dpkg'
    out=job/'clone-dpkg'
    require(out.resolve()==out and src.resolve()==src and dst.resolve()==dst,'Unsafe dpkg directory')
    keep={p for p in local if p not in source or BOOT_PACKAGE.match(p) or HOST_PACKAGE.match(p) or re.match(r'^(apt(?:-|$)|libapt)',p)}
    drop={p for p in source if BOOT_PACKAGE.match(p) and p not in local}
    expected={p:v for p,v in source.items() if p not in drop}
    expected.update({p:local[p] for p in keep})
    records=package_records(src)
    shutil.copyfile(dst/'status',job/'status.before')
    real=package_records(dst)
    for p in drop:records.pop(p,None)
    for p in keep:records[p]=real[p]
    protected=package_files(src,keep|drop)|package_files(dst,keep)
    protected={name for name in protected if name not in ('/','/.') and
               not any((root/name[1:]).is_dir() and not (root/name[1:]).is_symlink() for root in (stage,target))}
    # Compose in private storage. No package scripts, upgrades or live status
    # edits are needed to inspect dependency closure before quiescing.
    out.mkdir(exist_ok=True)
    for root in (src,dst):
        require(not any((root/'updates').glob('[0-9]*')),'dpkg transaction in progress')
        for d in ('info','alternatives','triggers'):
            require((root/d).resolve()==root/d,'Unsafe dpkg '+d)
    call('rsync','-aHAX','--checksum','--delete','--exclude=/lock*','--exclude=/updates/*',str(src)+'/',str(out)+'/')
    if records!=package_records(src):(out/'status').write_bytes(b''.join(row+b'\n\n' for row in records.values()))
    replaced=keep|drop
    for folder in (out,dst):
        for file in (folder/'info').glob('*'):
            pkg=file.name.rpartition('.')[0]
            if pkg not in replaced:continue
            if folder==out:file.unlink()
            elif pkg in keep:shutil.copy2(file,out/'info'/file.name,follow_symlinks=False)
    reconcile_admin(src,dst,out,keep,drop,protected)
    # APT's auto/manual selection lives outside dpkg. Retain the host's
    # selections for protected packages so autoremove sees the same roots.
    rel='var/lib/apt/extended_states'
    selections=[]
    for base in (stage,target):
        file=base/rel
        if not file.is_file():continue
        for paragraph in file.read_bytes().split(b'\n\n'):
            fields=dict(re.findall(rb'(?m)^([A-Za-z-]+): (.*)$',paragraph))
            if b'Package' not in fields:continue
            name=fields[b'Package'].decode()
            native=name+':'+fields.get(b'Architecture',b'').decode()
            pkg=native if native in expected else name
            if pkg in expected and (base==target)==(pkg in keep):
                selections.append(paragraph.strip()+b'\n\n')
    if selections or (stage/rel).is_file() or (target/rel).is_file():
        protected.add('/'+rel)
        (job/'extended_states').write_bytes(b''.join(selections))
    else:(job/'extended_states').unlink(missing_ok=True)
    backup.atomic_json(job/'clone-keep.json',sorted(protected))
    backup.atomic_json(job/'clone-versions.json',expected)
    backup.atomic_json(job/'clone-packages.json',dict(retained=sorted(keep),excluded=sorted(drop)))
    apt_check(out)
    return expected


def apt_check(folder):
    try:
        call('apt-get','-s','-o','Dir::State::status='+str(folder/'status'),
             '-o','Dir::Cache::pkgcache=','-o','Dir::Cache::srcpkgcache=','check')
    except subprocess.CalledProcessError as error:
        raise ValueError('APT check: '+(error.stdout+error.stderr)[-1200:]) from error


def clone_config(stage,src,dst):
    tracked=[]
    issues=set()
    mapping=address_map(src,dst)
    for folder in ('etc','opt','srv','home','usr/local','root'):
        base=stage/folder
        if base.resolve()!=base or not base.is_dir():continue
        for path in base.rglob('*'):
            rel='/'+str(path.relative_to(stage))
            if any(rel==p or rel.startswith(p+'/') for p in CLONE_HOST+CLONE_CONTROL):continue
            if any(x in ('.ssh','.gnupg','site-packages','.git','node_modules') for x in path.parts):continue
            if path.suffix not in ('.service','.socket','.conf','.cfg','.ini','.toml','.yaml','.yml','.env','.json') and path.name!='.env':continue
            if adapt(path,src['route'],dst['route'],issues,mapping):tracked.append(rel[1:])
    import backup
    backup.atomic_json(stage.parent/'review-files.json',tracked)
    backup.atomic_json(stage.parent/'review.json',[(str(Path(p).relative_to(stage)),n) for p,n in sorted(issues)])


def activation_retry(job,s):
    if not (s.get('fullRoot') and s.get('published') and s.get('phase')=='retry'
            and s.get('source_live') and not s.get('fenced') and s.get('paths')==['/']):return False
    error=api_read(job/'presentation.json').get('originalError') or {}
    # ``activationRetry`` was not persisted by early workers.  A durable
    # publish/start failure is sufficient evidence when the staging and clone
    # manifests are intact; never force a full 19 GiB recopy merely because
    # that advisory flag is false.
    activation_failure=(error.get('phase') in ('publish','start') and
                        error.get('op') in ('activate','start','resume','retry'))
    return ((s.get('activationRetry') or activation_failure) and
            all((job/name).is_file() for name in ('clone-plan','clone-ids.json','clone-keep.json',
                                                 'clone-versions.json','clone-packages.json')))


def activation_changes(job):
    # The receiver appends across retries. A failed transfer must not lose
    # changes already written to staging before the next rsync quick check.
    changes=set()
    with (job/'activation-rsync.log').open('rb') as stream:
        for line in stream:
            _,marker,raw=line.partition(b'RFS-CHANGE:')
            if not marker:continue
            raw=re.sub(rb'\\#([0-7]{3})',lambda m:bytes([int(m[1],8)]),raw.rstrip(b'\r\n'))
            rel=Path(os.fsdecode(raw))
            if rel.parts and not rel.is_absolute() and '..' not in rel.parts:changes.add(rel)
    return changes


def refresh_activation(job,s,src,dst,target=Path('/')):
    stage=job/'stage'
    swaps=clone_target_swap(target)[1]
    expected=api_read(job/'clone-versions.json')
    policy=api_read(job/'clone-packages.json')
    retained=set(policy['retained'])
    excluded=retained|set(policy['excluded'])
    incoming={p:v for p,v in clone_validate(stage).items() if p not in excluded}
    require(clone_validate(target)==expected and incoming=={p:v for p,v in expected.items() if p not in retained},
            'Package versions changed since publish')
    require(not clone_sqlite(job,s.get('activeSQLite',[])),'Active database verification failed')
    clone_config(stage,src,dst)
    changed=activation_changes(job)
    rollback=job/'activation-rollback'
    # Only retire previously published working files removed at the source.
    # Never recursively delete a directory or a destination-only file.
    published=set((job/'clone-plan').read_bytes().split(b'\0'))
    preserve=clone_preserved(job,target)
    for rel in changed:
        if exists(stage/rel) or os.fsencode(rel) not in published:continue
        if any('/'+path.as_posix() in preserve for path in (rel,*rel.parents)):continue
        dest=target/rel
        if not (dest.is_file() or dest.is_symlink()):continue
        require(dest.parent.resolve()==dest.parent,'Unsafe target parent: '+str(rel))
        saved=rollback/'removed'/rel
        saved.parent.mkdir(parents=True,exist_ok=True)
        import shutil
        shutil.move(str(dest),str(saved))
    copy_clone_changes(stage,target,job,rollback,changed)
    verify_clone_swap(target,swaps,job)
    (job/'activation-rsync.log').unlink()
    call('systemctl','daemon-reload')
    call('sshd','-t')


def clone_publish(job,s,src,dst,target=Path('/')):
    import backup
    stage=job/'stage'
    require(stage.resolve()==stage and stage.is_dir(),'Unsafe clone root')
    problems=clone_sqlite(job,s.get('activeSQLite',[]))
    problems+=clone_overlay(stage,target)
    clone_packages(stage,target,job)
    if target==Path('/'):refresh_clone_repositories(job,stage,dst.get('release',{}).get('VERSION_CODENAME'),False)
    if not s.get('releasing') or s.get('switching'):
        clone_config(stage,src,dst)
    backup.atomic_json(job/'clone-conflicts.json',problems)
    application_report(job,clone=problems)
    s['cloneBlocked']=bool(problems)
    if problems:
        require(not s.get('switching'),'Active database verification failed')
        s.pop('releasing',None)
        s['defer']=True
    if not s.get('releasing') and s.get('defer'):return
    require(not problems,'Incompatible live package base')
    require(call('cat','/etc/machine-id')==dst['machine'],'Target identity changed')
    call('sshd','-t')
    # Preserve the running control plane. UFW is installed separately with
    # the existing SSH-aware merge, never by a raw copy of live rules.
    clone_apply(stage,target,job)
    call('systemctl','daemon-reload')
    call('sshd','-t')
    require(not call('dpkg','--audit').strip(),'Incomplete package database')
    call('apt-get','-s','check')


def sync_pass(ssh,peer,stage,paths,final,repair=False):
    # Rebuild the manifest for the cold pass so vanished files are not replayed.
    manifest = stage.parent/('repair-manifest' if repair else 'manifest')
    manifest.write_text(''.join(p[1:]+'\n' for p in paths))
    args = ['rsync','-aHAXSrR','--numeric-ids','--partial','--delete','--info=progress2',
            '--ignore-missing-args','--files-from='+str(manifest),'-e',shlex.join(ssh)]
    if repair:
        args.remove('--delete')
        args.append('--ignore-existing' if repair=='missing' else '--checksum')
    args.extend('--exclude='+p for p in EXCLUDE)
    args.extend(['--exclude=/usr/local/bin/rfs','--exclude=/usr/local/bin/vps-manager',
                 '--exclude=/etc/ssl/private/ssl-cert-snakeoil.key','--exclude=/home/*/.gnupg'])
    if paths==['/']:
        excluded=api_read(stage.parent/'clone-excludes.json')
        require(isinstance(excluded,list) and set(CLONE_RUNTIME+CLONE_CONTROL)<=set(excluded),'Missing root mount exclusions')
        args=[*clone_rsync(excluded),'--copy-dest=/','-e',shlex.join(ssh)]

        if repair:args.remove('--delete-delay')
    retry_start=final and paths==['/'] and api_read(stage.parent.parent/'current.json').get('activationRetry')
    if retry_start:
        args.remove('--checksum')
        args.extend(['--modify-window=-1','--log-file='+str(stage.parent/'activation-rsync.log'),
                     '--log-file-format=RFS-CHANGE:%n'])
    if final and not retry_start and '--checksum' not in args:
        args.append('--checksum')
    streaming='-F' in ssh and '/dev/null' in ssh
    args.extend(['--timeout=120','--stats','--outbuf=N' if streaming else '--outbuf=L'])
    if not streaming:args.append('--human-readable')
    pending=None
    job=stage.parent
    state=api_read(job.parent/'current.json') if streaming else {}
    speed=state.get('speed','auto') if state.get('phase')=='initial' and not repair else 'single'
    files={} if speed in ('auto','fast') else None
    if not final and repair!='missing':
        import shutil
        def estimate():
            scan_args=list(args)
            if paths==['/']:
                # rsync 3.5.2 attempts gen_entry_copy_xattrs even in a dry
                # run, when destination directories have not been created.
                # Scan payloads only. Both real passes still use -aHAXS.
                scan_args[scan_args.index('--copy-dest=/')]='--compare-dest=/'
                scan_args.extend(['--no-xattrs','--no-acls'])
            if streaming:
                extra=[]
                if files is not None:
                    files.clear()
                    extra=['--out-format=RFS:%i:%l:%n']
                result=api_transfer([*scan_args,'--dry-run','--info=progress0,flist2',*extra,peer+':/',str(stage)+'/'],
                                    job,None,scan=True,payloads=files)
                result.check_returncode()
                return result.stdout
            return subprocess.check_output([*(x for x in scan_args if x!='--human-readable'),'--dry-run','--info=progress0',
                peer+':/',str(stage)+'/'],text=True,env={**os.environ,'LC_ALL':'C'})
        stats = retry(estimate,(10,12,30,35,255))
        if streaming:pending=stats.get('Total transferred file size')
        else:
            match = re.search(r'Total transferred file size: ([0-9,]+)',stats)
            if match:pending=int(match[1].replace(',',''))
        if pending is not None:
            print(f'Staging: {pending//2**20} MiB pending',flush=True)
            require(shutil.disk_usage(stage).free>pending+256*2**20,'Insufficient staging space')
    reconcile=False
    if streaming and not repair and not final and pending is not None:
        previous=api_read(job/'presentation.json').get('planned',0)
        view_update(job,planned=max(previous,pending),selectedWorkers=1,fallback=False)
        if files and len(files)>1:
            reconcile=parallel_payloads(job,ssh,peer,stage,files,pending,speed)
            if reconcile:
                # Single authoritative traversal fixes hardlinks, directory
                # metadata and deletions. Refresh the delta only after failure.
                if api_read(job/'presentation.json').get('fallback'):
                    files=None
                    pending=retry(estimate,(10,12,30,35,255)).get('Total transferred file size')
                    reconcile=False
                else:pending=None
    def transfer():
        argv=[*args,peer+':/',str(stage)+'/']
        if paths==['/'] and (job/'before-full.json').is_file() and not final:
            argv[1:1]=['--backup','--backup-dir='+str(job/'prior-stage')]
        if streaming:
            result=api_transfer(argv,job,pending,reconcile=reconcile)
        else:
            result=subprocess.run(argv)
        if final or result.returncode!=24:
            result.check_returncode()
    retry(transfer,(10,12,30,35,255))


def _route_tokens(line,table):
    tokens=shlex.split(line)
    if not tokens:return []
    clean=[];skip=False
    for token in tokens:
        if skip:
            skip=False
            continue
        if token in ('table','proto'):
            skip=True
            continue
        clean.append(token)
    # ``proto kernel`` is a property of the source route, not a valid
    # migration request.  Static route attributes (scope, src, metric, ...)
    # remain intact.
    if 'proto' in clean:
        index=clean.index('proto')
        clean[index:index+2]=[]
    if not clean or 'dev' not in clean:return []
    dev=clean[clean.index('dev')+1] if clean.index('dev')+1<len(clean) else ''
    if not VPN_NAME.fullmatch(dev):return []
    clean.extend(['table',str(table)])
    return clean


def _rule_tokens(line,table):
    tokens=shlex.split(line)
    if not tokens:return []
    priority=''
    if re.fullmatch(r'\d+:',tokens[0]):priority=tokens.pop(0)[:-1]
    elif re.fullmatch(r'\d+',tokens[0]):priority=tokens.pop(0)
    if not priority or not re.search(r'\b(?:lookup|table)\s+'+re.escape(str(table))+r'\b',' '.join(tokens)):
        return []
    # ip rule accepts the printed selector after an explicit priority.  Keep
    # every selector (including iif/oif, fwmark, from/to and suppressors).
    return ['priority',priority,*tokens]


def _network_routing(src):
    runtime=src.get('runtime',{}) if isinstance(src,dict) else {}
    rows=[]
    for row in runtime.get('routing',[]) if isinstance(runtime,dict) else []:
        if not isinstance(row,dict):continue
        try:family=int(row['family']);table=str(row['table']);dev=str(row['dev'])
        except (KeyError,TypeError,ValueError):continue
        if family not in (4,6) or table in ('0','253','254','255','local','main','default') or not VPN_NAME.fullmatch(dev):continue
        routes=[x for x in row.get('routes',[]) if isinstance(x,str)]
        rules=[x for x in row.get('rules',[]) if isinstance(x,str)]
        rows.append((family,table,dev,routes,rules))
    if rows:return rows
    tables={(int(f),str(t),str(d)) for f,t,d,_ in runtime.get('tables',[])
            if str(t) not in ('0','253','254','255','local','main','default') and VPN_NAME.fullmatch(str(d))}
    for family in (4,6):
        routes=src.get('routes'+str(family),src.get('routes',''))
        rules=src.get('rules'+str(family),src.get('rules',''))
        for line in routes.splitlines():
            match=re.search(r'\bdev (\S+).*?\btable ([\w.-]+)\b',line)
            if not match:continue
            dev,table=match.groups()
            if (family,table,dev) not in tables:continue
            rows.append((family,table,dev,[line],rules.splitlines()))
    return rows


def _network_undo(entry):
    if isinstance(entry,dict):
        return entry.get('undo')
    # Journals written before H1 contain command arrays.
    if not isinstance(entry,list) or not entry:return None
    if entry[0]=='ufw':
        return ['ufw','--force','delete',*(entry[2:] if len(entry)>1 and entry[1]=='--force' else entry[1:])]
    if entry[0]=='iptables':return [*entry[:4],'-D',*entry[5:]]
    if entry[0]=='ip':
        if len(entry)>2 and entry[1] in ('-4','-6'):
            return ['ip',entry[1],entry[2],'del',*entry[3:]]
        return ['ip',entry[1],'del',*entry[3:]]
    return None


def network(job,src,dst,undo=False):
    import backup
    journal = job/'network.json'
    applied = json.loads(journal.read_text()) if journal.exists() else []
    if undo:
        for entry in reversed(applied):
            command=_network_undo(entry)
            if command:
                subprocess.run(command,check=False,stderr=subprocess.DEVNULL)
            applied.pop()
            backup.atomic_json(journal,applied)
        return
    def add(args):
        if args not in applied:
            call(*args)
            applied.append(args)
            backup.atomic_json(journal,applied)
    def add_ip(command,inverse,kind):
        call(*command)
        applied.append(dict(kind=kind,command=command,undo=inverse))
        backup.atomic_json(journal,applied)
    # Only point-to-point tunnel forwarding. Never replace the host's default policy.
    for line in src.get('forward','').splitlines():
        if not re.fullmatch(r'-A FORWARD -[io] (?:tun|awg|wg)[\w.-]* -j ACCEPT',line):
            continue
        if Path('/sys/class/net',line.split()[3]).exists() and line not in call('iptables','-S','FORWARD').splitlines():
            add(['iptables','-w','-t','filter',*line.split()])
    for line in src.get('nat','').splitlines():
        # Replay tunnel egress only. Do not copy Docker, provider or SSH DNAT chains.
        if not re.fullmatch(r'-A POSTROUTING -s [0-9./]+ -o [\w.-]+ -j MASQUERADE',line):
            continue
        old,new = (re.search(r'\bdev (\S+)',x.get('route','')) for x in (src,dst))
        if old and new:
            line = line.replace(' -o '+old[1]+' ',' -o '+new[1]+' ')
        if line not in call('iptables-save','-t','nat').splitlines():
            add(['iptables','-w','-t','nat',*line.split()])
    for family,table,dev,routes,rules in _network_routing(src):
        flag='-'+str(family)
        # The table belongs to a VPN interface recorded in the source
        # snapshot.  Never copy a route into main or a provider table.
        if not Path('/sys/class/net',dev).exists():
            continue
        current=call('ip',flag,'route','show','table',table).splitlines()
        for line in routes:
            spec=_route_tokens(line,table)
            if not spec:continue
            rendered=' '.join(x for x in spec if x not in ('table',str(table)))
            exact=any(' '.join(_route_tokens(old,table))==' '.join(spec) for old in current)
            if exact:continue
            destination=spec[0]
            conflicts=[old for old in current if old.split() and old.split()[0]==destination]
            if conflicts and not any(('dev '+dev+' ') in old+' ' for old in conflicts):
                raise ValueError('ROUTE_CONFLICT IPv'+str(family)+' '+destination+'/'+table)
            prior=conflicts[0] if conflicts else None
            command=['ip',flag,'route','replace',*spec]
            inverse_spec=_route_tokens(prior,table) if prior else spec
            inverse=['ip',flag,'route','replace' if prior else 'del',*inverse_spec]
            add_ip(command,inverse,'route')
            current.append(' '.join(spec))
        current_rules=call('ip',flag,'rule','show').splitlines()
        seen=set()
        for line in rules:
            spec=_rule_tokens(line,table)
            if not spec or tuple(spec) in seen:continue
            seen.add(tuple(spec))
            normalized=' '.join(spec)
            if any(normalized==(' '.join(_rule_tokens(old,table))) for old in current_rules):continue
            priority=spec[1]
            occupied=[old for old in current_rules if old.split(':',1)[0].strip()==priority]
            if occupied:
                raise ValueError('POLICY_RULE_CONFLICT IPv'+str(family)+' '+priority+'/'+table)
            command=['ip',flag,'rule','add',*spec]
            inverse=['ip',flag,'rule','del',*spec]
            add_ip(command,inverse,'rule')
            current_rules.append(priority+': '+' '.join(spec[2:]))




def new_attempt(previous,ident):
    # Use a fresh rollback journal, never reuse the original target baseline.
    return dict(id=ident,host=previous['host'],key=previous['key'],port=previous['port'],
                previous=previous['id'],machine=previous['machine'],phase='inventory')


def reuse_stage(root,state):
    old = root/state['previous']/'stage'
    new = root/state['id']/'stage'
    if old.is_dir() and not old.is_symlink() and not new.exists():
        old.rename(new)


def verify_firewall_stage(job,src,dst):
    if not ufw_required(src):
        return
    stage = job/'stage/etc/ufw'
    for family,meta in src['runtime']['firewall']['families'].items():
        if not meta['ufw'] and family=='6':
            continue
        suffix = '6.rules' if family=='6' else '.rules'
        for part in ('before','after','user'):
            path = stage/(part+suffix)
            require(path.is_file() and not path.is_symlink(),'Missing UFW rules: '+str(path))
            if part=='before':
                ssh_before_rules(path.read_text(),dst['live_ssh'])


def prepare_runtime(src,dst,remote,job,units):
    import backup
    import shutil
    src['live_ssh'] = ssh_listeners(remote)
    src['awg_tools'] = awg_tools(remote)
    src['awg_libraries'] = awg_libraries(remote,src['awg_tools'])
    dst['live_ssh'] = ssh_listeners(call)
    for data,cmd in ((src,remote),(dst,call)):
        links = json.loads(cmd('ip','-j','-d','address','show','scope','global'))
        for family in (4,6):
            data['public_ipv'+str(family)] = public_addresses(links,family)
    src['runtime'] = runtime_snapshot(remote,src)
    # Persist the destination VPN set before any migrated service is started.
    # It is the boundary used by rollback to distinguish a residual link
    # created by this operation from an administrator-owned interface.
    if 'vpn_baseline' not in dst:
        dst['vpn_baseline'] = sorted(vpn_interfaces(call))
    dst['verified_ssh'] = ssh_reachable(remote,dst['public_ipv4']+dst['public_ipv6'],dst['live_ssh'])
    for unit in app_units(src['enabled']):
        if unit.lower().startswith(('antiscan-ipset-restore','mtproxyl.')) and unit not in units and successful_oneshot(remote,unit):
            units.append(unit)
    src['apps'] = units
    if ufw_required(src):
        require(dst['live_ssh'],'Cannot confirm destination SSH listener')
        if not shutil.which('ufw'):
            backup.deploy_command(['apt-get','--no-remove','-y','install','ufw'],timeout=600)
    # Repair masks introduced by package scripts, preserving pre-existing admin masks.
    for unit in [*units,'ufw.service']:
        if unit in dst.get('masked',[]):
            continue
        if call('systemctl','show','--value','-p','LoadState',unit).strip()=='masked':
            call('systemctl','unmask',unit)
    # Retry/activation must use the measured port bindings, including native
    # AWG interfaces that are not represented by a standard *.conf.
    # ``job`` is optional for the inventory-only/runtime probe path (and is
    # deliberately omitted by callers that do not own a migration yet).  Do
    # not turn that read-only probe into a persistence failure; normal
    # migration jobs always provide the directory and retain the bindings.
    if job is not None:
        backup.atomic_json(job/'source.json',src)
        backup.atomic_json(job/'target.json',dst)



def scheduled(unit):
    return unit.endswith('.timer') or unit in ('cron.service','crond.service','atd.service')


def parallel_notice(s,lang):
    if s.get('cutover') or s.get('switching'):
        return ('Приложения источника остановлены до возврата. DNS переключается вручную.' if lang=='ru' else
                'Source applications remain stopped until return. Switch DNS manually.')
    jobs = sorted({u for u in s['units'] if scheduled(u)})
    jobs += sorted({p for p in s.get('paths',[]) if p.startswith(('/etc/cron','/var/spool/cron/'))})
    if lang=='ru':
        text = ('После финальной копии источник снова работает. DNS переключается вручную. '
                'Новые записи не синхронизируются. Проверьте дублирование фоновых заданий, '
                'очередей, резервных копий и обновлений DNS на двух серверах.')
    else:
        text = ('The source runs again after the final copy. Switch DNS manually. '
                'Writes may diverge. Check duplicate jobs, queues, backups and DNS updates on both servers.')
    return text+('\n'+' / '.join(jobs) if jobs else '')


def resume_source(s,src,remote,phase,next_phase):
    restore_source(s,src,remote)
    s.update(fenced=False,docker_frozen=False,sourceStopped=False,quiescing=False,source_recovered=True,source_live=True)
    phase(next_phase)


def menu_prompt(lang):
    # Plain, single-action entry for scripts using migration.py directly.
    rows = (('Server migration','Start migration','Resume or repeat migration',
             'Cancel migration and clean up','Return workloads to the source server (stop the destination)',
             'Start source and keep destination running','Back','Choice [0 / Enter - back]: ')
            if lang=='en' else
            ('Миграция сервера','Начать миграцию','Продолжить или повторить миграцию',
             'Отменить миграцию с очисткой','Вернуть работу на исходный сервер (остановить назначение)',
             'Запустить источник без остановки назначения','Назад','Выбор [0 / Enter — назад]: '))
    return '\n'.join([rows[0],*(f' [{i}] {rows[i]}' for i in range(1,6)),f' [0] {rows[6]}',rows[7]])



# The management broker authorizes full access before invoking this RPC.
# Only public keys cross the Server Manager broker in token mode.
API_RUN=Path('/run/routerforge-migration')
API_ID=re.compile('[a-f0-9]{32}')
API_KEY=re.compile(r'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI[A-Za-z0-9+/]{43}')
API_ACTIONS={'restart':'7','verify':'6','activate':'2','prepare':'1','start':'2','resume':'2','retry':'2','cancel':'3','return':'4','source':'5'}
API_PHASES=('deferred','inventory','initial','prepare','ready','final','resume-source','publish','start','done',
            'recovering','retry','undo','restart-source','returning','returned','cancelled','legacy-source')


def api_read(path):
    return json.loads(path.read_text()) if path.is_file() else {}


def api_actions(state):
    phase=state.get('phase')
    if state.get('kernelResume'):return []
    if state.get('finalized'):return ['check','prepare']
    if phase in (None,'cancelled'):return ['check','prepare']
    if phase=='inventory':return ['check','resume','cancel']
    if phase=='deferred':
        # Activation is the explicit next step after a deferred publish.
        # Resume is retained for a blocked/preparation state, but must not be
        # presented as the primary action when the destination is ready.
        return ['resume','cancel'] if state.get('cloneBlocked') else ['activate','resume','cancel']
    if phase=='done':
        actions=['return','verify'] if state.get('cutover') else ['return','source','retry','cancel','verify']
        if state.get('reviewUnits'):actions.append('restart')
        view=api_read(ROOT/state.get('id','')/'presentation.json') if state.get('id') else {}
        if view.get('accepted') and view.get('reportReady') and not state.get('cleanupAccepted'):
            actions.append('cleanup')
        if view.get('accepted') and view.get('reportReady'):
            actions.append('finalize')
        return actions
    if phase=='returned':return ['retry','cancel']
    if phase=='ready':return ['start','cancel']
    if phase=='retry':return ['retry','cancel']
    if phase in ('undo','restart-source'):return ['retry','cancel']
    if phase=='returning':return ['return']
    if phase=='legacy-source':return ['source']
    return ['resume','cancel']


def api_status():
    state=api_read(ROOT/'current.json')
    task=api_read(ROOT/'api.json')
    phase=state.get('phase')
    active=False
    try:
        with migration_lock(ROOT):pass
    except BlockingIOError:active=True
    if task.get('running'):
        live=subprocess.run(['systemctl','is-active','--quiet','rfs-mig-'+task['run']+'.service']).returncode==0
        active=active or live
        if not active and time.time()-task['started']>5:task.update(running=False,error='MIGRATION_INTERRUPTED')
        else:active=True
    ident=state.get('id')
    log=[]
    if ident:
        path=ROOT/ident/'operation.log'
        if path.exists():
            with path.open('rb') as f:
                f.seek(max(0,path.stat().st_size-16384))
                for line in f.read().decode(errors='replace').splitlines():
                    fields=line.split()
                    if len(fields)==2 and fields[1] in API_PHASES:log.append(line[:100])
    if task.get('error'):log.append(task['error'])
    view=api_read(ROOT/ident/'presentation.json') if ident else {}
    if ident:
        view['activity']=api_read(ROOT/ident/'activity.json').get('events',[])
        # Legacy staged jobs may have been left with the old stage-free value
        # and no disk projection. Refresh the real destination filesystem
        # view periodically without changing migration state or cleanup policy.
        measured=view.get('disk',{}).get('measuredAt',0) if isinstance(view.get('disk'),dict) else 0
        try:age=time.time()-float(measured or 0)
        except (TypeError,ValueError):age=float('inf')
        if age>=5:
            try:
                refresh_disk_accounting(ROOT/ident,state)
                view=api_read(ROOT/ident/'presentation.json')
            except (OSError,ValueError,RuntimeError,subprocess.SubprocessError):
                pass
    if state.get('fullRoot'):drop_expired_error(view)
    log.extend('ABI / '+warning for warning in view.get('abiWarnings',[]))
    log.extend('WARNING / SQLite / '+item for item in view.get('sqliteWarnings',[]))
    repairs=['REPAIR REQUIRED / '+item for item in view.get('repairRequired',[])]
    if repairs:
        log.extend(repairs)
        if 'apt' in view:view['apt'].setdefault('warnings',[]).extend(repairs)
    reboot=bool(ident and (ROOT/ident/'reboot').exists())
    if task.get('op')=='check' and task.get('hosts'):view['hosts']=task['hosts']
    if task.get('op')=='check' and phase=='cancelled':view={'hosts':task.get('hosts',{})}
    if task.get('op')=='check' and phase in (None,'cancelled'):log=[task['error']] if task.get('error') else []
    outcome,actions=view_result(state,task,view,active,reboot)
    rows=view_timing(view,active)
    now=time.time()
    if state.get('jobStarted'):
        view['totalSeconds']=int(max(0,state.get('jobEnded',now)-state['jobStarted']))
        view['downtimeSeconds']=int(state.get('outageSeconds',0)+max(0,now-state.get('outageStart',now)))
    for row,step in zip(rows,view.get('steps',[])):
        if task.get('run') and step.get('run') and step['run']!=task['run'] and step.get('status') in ('failed','paused'):
            row['previous']=True
    view.pop('steps',None)
    view.pop('run',None)
    run=task.get('run')
    control=api_read(ROOT/ident/'sync.json') if ident and active else {}
    transfer=api_read(ROOT/ident/'stream.json') if ident else {}
    events=transfer.pop('events',[])
    request=None
    if run and control.get('run')==run:
        actions=control['actions']
        request=control.get('request')
    if active and not task.get('streaming'):
        transfer=api_read(ROOT/'progress.json')
        if phase in ('inventory','initial') and task.get('op') in ('prepare','resume'):actions=['stop']
    elif transfer.get('run')!=run or not run:transfer={}
    if transfer:
        transfer['age']=max(0,int(time.time()-(transfer.get('lastActivity') or transfer.get('started') or time.time())))
        if not active:transfer.update(eta=None,speed=None,current=None,workers=0)
        if active and transfer['age']>=15 and transfer.get('mode') in ('waiting','transfer'):
            transfer.update(mode='idle',eta=None,speed=None,current=None)
    if not active and phase=='initial' and task.get('streaming') and 'cancel' in actions and not state.get('fullRoot'):
        actions=['resume','stop']
    for key in ('originalError','rollbackError'):
        failure=view.get(key)
        if failure:
            log.append(' / '.join(str(x) for x in (key,failure['phase'],failure.get('op'),failure.get('command'),
                       'rc='+str(failure['rc']) if failure.get('rc') is not None else '',failure['detail']) if x))
    before=phase in ('inventory','initial','prepare','ready')
    source='unchanged' if before else 'unknown'
    destination='staging' if before and phase!='inventory' else 'unchanged' if before else 'unverified'
    view['kernelResume']=bool(state.get('kernelResume'))
    view['cutover']=bool(state.get('cutover') and state.get('sourceStopped'))
    history=migration_history()
    if state.get('finalized'):
        # A finalized job is history, not an active migration.  Keep the
        # internal state (and its host fields) for the next prepare/check, but
        # expose an empty operation slot to the UI.
        finalized_outcome='running' if active else 'connected' if task.get('connected') else 'idle'
        finalized_actions=['stop'] if active else ['prepare','check'] if task.get('connected') else ['check','prepare']
        return dict(id=None,phase='idle',active=active,actions=finalized_actions,requested=request,events=events,
                outcome=finalized_outcome,supported=SUPPORTED,adaptive=True,speed=state.get('speed','auto'),defer=state.get('defer',True),summary={},steps=[],
                host='',user='root',port=22,source='',mode='ssh',spaceEfficient=True,directDeployment=False,fullStaging=False,
                sourceState='unchanged',destinationState='unchanged',reboot=False,log=[],elapsed=0,task=task,transfer=transfer,
                finalized=True,history=history)
    return dict(id=ident,phase=phase or 'idle',active=active,actions=actions,requested=request,events=events,
                outcome=outcome,supported=SUPPORTED,adaptive=True,speed=state.get('speed','auto'),defer=state.get('defer',True),summary=view,steps=rows,
                workSeconds=round(sum(x['seconds'] or 0 for x in rows),1),
                host=state.get('host',''),user=state.get('user','root'),port=state.get('port',22),
                source=state.get('api_source',''),mode=state.get('api_mode','ssh'),
                spaceEfficient=bool(state.get('spaceEfficient',not state.get('fullRoot',False))),directDeployment=bool(state.get('directDeployment')),
                fullStaging=bool(state.get('fullRoot') and not state.get('spaceEfficient')),
                sourceState='unknown' if phase in ('undo','restart-source') and not state.get('verifiedUndo') else 'stopped' if state.get('sourceStopped') and state.get('fenced') else
                    'stopping' if state.get('fenced') else 'restored' if state.get('source_live') or state.get('source_recovered') else source,
                destinationState='deferred' if phase=='deferred' else 'verified' if phase=='done' and view.get('accepted') else ('stopped' if phase in ('returned','retry') else destination),
                reboot=reboot,log=log[-60:],
                elapsed=max(0,int(task.get('ended',time.time())-task.get('started',time.time()))),
                task=task,transfer=transfer,history=history)


def api_issue():
    import backup
    backup.private_dir(API_RUN)
    ident=uuid.uuid4().hex
    folder=backup.private_dir(API_RUN/ident)
    try:
        call('ssh-keygen','-q','-t','ed25519','-N','','-C','rfs','-f',str(folder/'key'))
        call('systemd-run','--quiet','--collect','--on-active=5min','--unit=rfs-expire-'+ident,
             '/usr/bin/python3','-B',str(Path(__file__).resolve()),'--expire',ident)
        return dict(scoped=True,ticket=ident,public=' '.join((folder/'key.pub').read_text().split()[:2]))
    except Exception:
        api_expire(ident)
        raise


def api_expire(ident):
    require(API_ID.fullmatch(ident),'MIGRATION_TICKET')
    for name in ('key','key.pub','identity'):
        (API_RUN/ident/name).unlink(missing_ok=True)
    try:(API_RUN/ident).rmdir()
    except OSError:pass



def transport_peer(value):
    try:addr=ipaddress.IPv4Address(value)
    except ValueError:raise ValueError('MIGRATION_DESTINATION_IP') from None
    require(str(addr)==value and not (addr.is_multicast or addr.is_reserved or addr.is_unspecified),'MIGRATION_DESTINATION_IP')
    return str(addr)


def lease_rules(ident,peer,port,opening):
    """Only session-tagged, in-memory INPUT rules. No UFW reload or persistence."""
    import shutil
    require(API_ID.fullmatch(ident) and 1024<=port<=65535,'MIGRATION_TICKET')
    peer=transport_peer(peer)
    tag='rfs-source-'+ident
    ipt=shutil.which('iptables')
    nft=shutil.which('nft')
    require(ipt or nft,'MIGRATION_FIREWALL_UNAVAILABLE')
    compat=ipt and 'nf_tables' in call(ipt,'--version')
    if nft:
        rows=json.loads(call(nft,'-a','-j','list','ruleset'))['nftables']
        batch=[]
        # With nft alone even an empty ruleset must reject other clients.
        guard='rfs_lease_'+ident
        if not ipt and opening:
            batch.extend([f'create table ip {guard}',
                          f'add chain ip {guard} scoped {{ type filter hook input priority -1; policy accept; }}',
                          f'add rule ip {guard} scoped ip saddr != {peer} tcp dport {port} drop'])
        elif not opening and any(x.get('table',{}).get('name')==guard and x['table']['family']=='ip' for x in rows):
            batch.append(f'delete table ip {guard}')
        for entry in rows:
            obj=entry.get('chain' if opening else 'rule')
            if not obj or obj['family'] not in ('ip','inet'):continue
            if opening:
                if obj.get('hook')!='input' or obj.get('type')!='filter':continue
                if compat and (obj['family'],obj['table'],obj['name'])==('ip','filter','INPUT'):continue
                chain=obj['name']
            else:
                if obj.get('comment')!=tag+'-nft':continue
                chain=obj['chain']
            require(all(re.fullmatch(r'[A-Za-z_][A-Za-z0-9_.-]*',v) for v in (obj['table'],chain)),'MIGRATION_FIREWALL_UNSUPPORTED')
            path=' '.join((obj['family'],obj['table'],chain))
            if opening:
                for op,verdict in [('!= ','drop'),('','accept')]:
                    batch.append(f'insert rule {path} ip saddr {op}{peer} tcp dport {port} {verdict} comment "{tag}-nft"')
            else:batch.append(f'delete rule {path} handle {int(obj["handle"])}')
        if batch:subprocess.run([nft,'-f','-'],input='\n'.join(batch)+'\n',text=True,check=True)
    if ipt:
        rules=[['!','-s',peer,'-j','DROP'],['-s',peer,'-j','ACCEPT']]
        for tail in (rules if opening else reversed(rules)):
            args=['-p','tcp','--dport',str(port),'-m','comment','--comment',tag,*tail]
            def run(*action):
                return subprocess.run([ipt,'-w','5',*action,*args],stderr=subprocess.DEVNULL).returncode
            status=run('-C','INPUT')
            require(status in (0,1),'MIGRATION_FIREWALL_FAILED')
            if opening and status==1:require(run('-I','INPUT','1')==0,'MIGRATION_FIREWALL_FAILED')
            if not opening and status==0:
                require(run('-D','INPUT')==0 and run('-C','INPUT')==1,'MIGRATION_CLEANUP_FAILED')


def lease_folder(ident):
    require(API_ID.fullmatch(ident),'MIGRATION_TICKET')
    return Path('/run')/('rfs-source-'+ident)


def lease_cleanup(ident):
    folder=lease_folder(ident)
    data=api_read(folder/'lease.json')
    if not data:return
    for name in ('authorized','host','host.pub'):(folder/name).unlink(missing_ok=True)
    for attempt in range(3):
        try:
            lease_rules(ident,data['peer'],data['port'],False)
            (folder/'lease.json').unlink(missing_ok=True)
            return
        except (ValueError,OSError,subprocess.SubprocessError):
            if attempt==2:raise ValueError('MIGRATION_CLEANUP_FAILED') from None
            time.sleep(.25)


def serve_lease(ident):
    # The source owns teardown, even if the router is offline or the worker dies.
    import signal
    folder=lease_folder(ident)
    data=api_read(folder/'lease.json')
    stop=False
    def stopping(*_):
        nonlocal stop
        stop=True
    signal.signal(signal.SIGTERM,stopping)
    daemon=None
    try:
        lease_rules(ident,data['peer'],data['port'],True)
        daemon=subprocess.Popen(['/usr/sbin/sshd','-D','-e','-f','/dev/null','-h',str(folder/'host'),
            '-p',str(data['port']),'-o','ListenAddress='+data['listen'],'-o','UsePAM=yes','-o','AllowUsers=root',
            '-o','PermitRootLogin=prohibit-password','-o','AuthenticationMethods=publickey','-o','PasswordAuthentication=no',
            '-o','KbdInteractiveAuthentication=no','-o','DisableForwarding=yes','-o','PermitTTY=no','-o','PidFile=none',
            '-o','ClientAliveInterval=10','-o','ClientAliveCountMax=2','-o','AuthorizedKeysFile='+str(folder/'authorized')])
        time.sleep(.25)
        require(daemon.poll() is None,'MIGRATION_LISTENER_FAILED')
        (folder/'ready').touch()
        deadline=time.monotonic()+90
        while not stop and daemon.poll() is None:
            if (folder/'closing').exists():break
            owner=folder/'owner'
            if owner.exists():
                pid=owner.read_text().strip()
                if pid and (not pid.isdigit() or not Path('/proc',pid).exists()):break
            elif time.monotonic()>=deadline:break
            time.sleep(.25)
    finally:
        if daemon and daemon.poll() is None:
            daemon.terminate()
            try:daemon.wait(timeout=4)
            except subprocess.TimeoutExpired:daemon.kill();daemon.wait()
        lease_cleanup(ident)
        if (folder/'closing').exists() and not stop:
            (folder/'closed').touch()
            time.sleep(1)


def api_revoke(ident):
    import shutil
    folder=lease_folder(ident)
    unit=folder.name+'.service'
    subprocess.run(['systemctl','stop',unit],stderr=subprocess.DEVNULL,timeout=45)
    status=call('systemctl','show','--property=ActiveState','--value',unit).strip()
    require(status in ('inactive','failed'),'MIGRATION_CLEANUP_FAILED')
    if folder.exists():
        lease_cleanup(ident)
        shutil.rmtree(folder)
    return {'revoked':True}


def api_grant(key,peer,listen='0.0.0.0',ttl=43200,namespace=None):
    import backup,socket
    require(isinstance(key,str) and API_KEY.fullmatch(key),'MIGRATION_PUBLIC_KEY')
    peer=transport_peer(peer)
    ident=uuid.uuid4().hex
    folder=backup.private_dir(lease_folder(ident))
    script=str(Path(__file__).resolve())
    try:
        (folder/'authorized').write_text('from="'+peer+'",restrict '+key+'\n')
        call('ssh-keygen','-q','-t','ed25519','-N','','-C','rfs','-f',str(folder/'host'))
        public=' '.join((folder/'host.pub').read_text().split()[:2])
        with socket.socket() as sock:
            sock.bind((listen,0))
            port=sock.getsockname()[1]
        backup.atomic_json(folder/'lease.json',dict(peer=peer,listen=listen,port=port))
        # Keep the journal outside systemd RuntimeDirectory so failed cleanup is retryable.
        options=['--property=NetworkNamespacePath='+namespace] if namespace else []
        call('systemd-run','--quiet','--collect','--unit='+folder.name,'--property=Type=exec',*options,
             '--property=RuntimeMaxSec='+str(ttl),'--property=KillMode=mixed','--property=UMask=0077',
             '--property=ExecStopPost=/usr/bin/python3 -B '+script+' --lease-clean '+ident,
             '/usr/bin/python3','-B',script,'--lease-serve',ident)
        for _ in range(80):
            if (folder/'ready').exists():return dict(lease=ident,port=port,hostKey=public,scoped=True)
            if not folder.exists():break
            time.sleep(.1)
        raise ValueError('MIGRATION_LISTENER_FAILED')
    except Exception:
        api_revoke(ident)
        raise


def ssh_failure(stderr):
    text=stderr.lower()
    for words,code in [(('timed out','timeout'),'TIMEOUT'),(('connection refused',),'REFUSED'),
                       (('host key verification failed','host identification has changed','no matching host key'),'HOST_KEY_MISMATCH'),
                       (('permission denied','authentication failed','too many authentication failures'),'AUTH_FAILED'),
                       (('no route to host','network is unreachable'),'UNREACHABLE')]:
        if any(word in text for word in words):return 'MIGRATION_SSH_'+code
    return 'MIGRATION_SSH_FAILED'


def transport_probe(ssh,peer):
    try:
        probe=list(ssh)
        if '-S' in probe:probe[probe.index('-S')+1]='none'
        result=subprocess.run([*probe,peer,'id -u'],stdin=subprocess.DEVNULL,capture_output=True,text=True,
                              timeout=20,env={**os.environ,'LC_ALL':'C'})
    except subprocess.TimeoutExpired:raise ValueError('MIGRATION_SSH_TIMEOUT') from None
    if result.returncode:
        raise ValueError(ssh_failure(result.stderr)) from subprocess.CalledProcessError(result.returncode,[*probe,peer,'id -u'],stderr=result.stderr)
    require(result.stdout.strip()=='0','MIGRATION_ROOT_REQUIRED')


def hold_lease(ssh,peer,ident):
    import select
    folder=lease_folder(ident)
    # A channel on the pinned SSH connection tracks the worker's lifetime.
    command=(f'cd {folder} && echo $$ >owner && echo ready && cat >/dev/null; '
             'touch closing; for i in $(seq 1 100); do if test -f closed; then echo closed; exit 0; fi; sleep .1; done; exit 1')
    child=subprocess.Popen([*ssh,peer,command],stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True)
    if select.select([child.stdout],[],[],20)[0] and child.stdout.readline().strip()=='ready':return child
    child.kill();child.wait()
    raise ValueError('MIGRATION_SSH_FAILED')


def release_lease(child):
    try:
        out,_=child.communicate(timeout=18)
        return child.returncode==0 and out.strip()=='closed'
    except subprocess.TimeoutExpired:
        child.kill();child.wait()
        return False

def api_queue(req,op):
    import backup,shutil
    state=api_read(ROOT/'current.json')
    old=api_read(ROOT/'api.json')
    speed=req.get('speed',state.get('speed','auto'))
    defer=req.get('defer',state.get('defer',True))
    space_efficient=req.get('spaceEfficient',state.get('spaceEfficient',not state.get('fullRoot',False)))
    disk_exclusions=validate_disk_exclusions(req.get('diskExclusions',state.get('diskExclusions',[])))
    require(speed in ('single','auto','fast') and type(defer)==bool and type(space_efficient)==bool,'MIGRATION_OPTIONS')
    view=api_read(ROOT/state['id']/'presentation.json') if state.get('id') else {}
    if old.get('op')=='check' and old.get('hosts'):view['hosts']=old['hosts']
    _,available=view_result(state,old,view,False,False)
    if state.get('finalized'):
        require(op in ('check','prepare') and req.get('id') in (None,state.get('id')),'MIGRATION_STALE')
    else:
        require(op in available and req.get('id')==state.get('id'),'MIGRATION_STALE')
    host=req.get('host','')
    port=req.get('port',22)
    user=req.get('user','root')
    require(isinstance(host,str) and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.-]{0,252}',host),'MIGRATION_HOST')
    require(type(port)==int and 0<port<65536 and re.fullmatch('[a-z_][a-z0-9_-]{0,31}',user),'MIGRATION_LOGIN')
    ticket=req.get('ticket','')
    source=req.get('source','')
    source_name=req.get('sourceName','')
    destination_name=req.get('destinationName','')
    require((isinstance(source_name,str) and len(source_name)<=256) and
            (isinstance(destination_name,str) and len(destination_name)<=256),'MIGRATION_INVALID')
    if ticket:
        require(API_ID.fullmatch(ticket) and API_ID.fullmatch(req['lease']) and API_KEY.fullmatch(req['hostKey'])
                and user=='root' and re.fullmatch('[a-zA-Z0-9_-]{1,128}',source),'MIGRATION_TICKET')
    else:
        require(not source and not req.get('lease') and not req.get('hostKey'),'MIGRATION_TICKET')
    if op not in ('prepare','check') or op=='check' and state.get('phase')=='inventory':
        require(host==state['host'] and user==state.get('user','root') and source==state.get('api_source','') and
                (ticket or port==state['port']),'MIGRATION_SOURCE_CHANGED')
    if state.get('phase') in ('undo','restart-source') and old.get('error') and not view.get('rollbackError'):
        remember_failure(ROOT/state['id'],dict(state,action=old.get('op'),apiRun=old.get('run')),ValueError(old['error']),True)
    started=time.time()
    run=uuid.uuid4().hex
    folder=backup.private_dir(API_RUN/run)
    try:
        if ticket:
            (API_RUN/ticket/'key').rename(folder/'identity')
            api_expire(ticket)
            (folder/'known').write_text('rfs-peer '+req['hostKey']+'\n')
        else:
            password=req.get('password','')
            key=req.get('privateKey','')
            require(isinstance(password,str) and isinstance(key,str) and not (password and key)
                    and not any(c in password for c in '\r\n\0'),'MIGRATION_CREDENTIAL')
            if password:(folder/'password').write_text(password)
            if key:(folder/'identity').write_text(key.strip()+'\n')
        spec=dict(op=op,run=run,speed=speed,defer=defer,spaceEfficient=space_efficient,
                  diskExclusions=disk_exclusions,
                  host=host,user=user,port=port,source=source,sourceName=source_name,destinationName=destination_name,lease=req.get('lease',''),
                  id=state.get('id'),mode='token' if ticket else 'ssh')
        if ticket:
            # Synchronous probe from the destination. A rejected request is
            # still owned by the management broker, which can revoke via HTTPS.
            ssh,peer=api_transport(spec)
            try:transport_probe(ssh,peer)
            except ValueError as exc:
                now=time.time()
                backup.atomic_json(ROOT/'api.json',dict(run=run,op=op,started=started,ended=now,running=False,error=str(exc),host=host,mode=spec['mode'],source=source,port=port,user=user))
                backup.atomic_json(ROOT/'progress.json',{})
                raise
        backup.atomic_json(folder/'request.json',spec)
        task=dict(run=run,op=op,speed=speed,defer=defer,spaceEfficient=space_efficient,
                  diskExclusions=disk_exclusions,
                   started=started,streaming=True,running=True,host=host,mode=spec['mode'],source=source,
                   sourceName=source_name,destinationName=destination_name,port=port,user=user)
        if req.get('requestId'):task['requestId']=req['requestId']
        backup.atomic_json(ROOT/'api.json',task)
        backup.atomic_json(ROOT/'progress.json',{})
        call('systemd-run','--collect','--quiet','--unit=rfs-mig-'+run,'--property=Type=exec',
             '--property=StandardOutput=null','--property=StandardError=null','--property=UMask=0077',
             '--property=RuntimeDirectory=routerforge-migration/'+run,'--property=RuntimeDirectoryMode=0700',
             '/usr/bin/python3','-B',str(Path(__file__).resolve()),'--api-run',run)
        return task
    except Exception:
        shutil.rmtree(folder,ignore_errors=True)
        raise


def api_queue_cleanup(req,status):
    """Queue post-acceptance cleanup on the existing migration worker.

    Cleanup has no source transport and therefore must not go through the
    migration credential/probe path.  It still uses the same durable api.json,
    progress.json and systemd-run lifecycle as every other long operation.
    """
    import backup,shutil
    state=api_read(ROOT/'current.json')
    ident=req.get('id')
    require(ident==status.get('id') and state.get('id')==ident,'MIGRATION_STALE')
    request_id=req.get('requestId','')
    require(isinstance(request_id,str) and (not request_id or API_ID.fullmatch(request_id)),'MIGRATION_INVALID')
    previous=api_read(ROOT/'api.json')
    if request_id and previous.get('requestId')==request_id:
        return previous
    require(not status.get('active'),'MIGRATION_BUSY')
    require('cleanup' in status.get('actions',[]),'MIGRATION_STALE')
    run=uuid.uuid4().hex;started=time.time();folder=backup.private_dir(API_RUN/run)
    spec=dict(op='cleanup',run=run,id=ident)
    task=dict(run=run,op='cleanup',requestId=request_id,started=started,streaming=False,
              running=True,id=ident,mode='local',stage='queued',lastActivity=started)
    try:
        backup.atomic_json(folder/'request.json',spec)
        backup.atomic_json(ROOT/'api.json',task)
        backup.atomic_json(ROOT/'progress.json',dict(op='cleanup',run=run,stage='queued',
                          totalBytes=0,removedBytes=0,remainingArtifacts=[],remainingBytes=0,
                          updatedAt=started))
        call('systemd-run','--collect','--quiet','--unit=rfs-mig-'+run,'--property=Type=exec',
             '--property=StandardOutput=null','--property=StandardError=null','--property=UMask=0077',
             '--property=RuntimeDirectory=routerforge-migration/'+run,'--property=RuntimeDirectoryMode=0700',
             '/usr/bin/python3','-B',str(Path(__file__).resolve()),'--api-run',run)
        return task
    except Exception:
        shutil.rmtree(folder,ignore_errors=True)
        raise


def clear_initial(job):
    import shutil
    resume_timer(job.name,False)
    for name in ('stage','builds'):
        folder=job/name
        if folder.exists():shutil.rmtree(folder)


def api_rpc(req,engine=None):
    import backup
    os.umask(0o077)
    backup.private_dir(ROOT)
    backup.private_dir(API_RUN)
    op=req['action'].removeprefix('migration-')
    if op=='capabilities':return dict(lifecycle=1,scopedTransport=True,version=1,ssh=True,token=True,deferred=True,adaptive=True,requiresRoot=True,
                                      directDeployment=True,fullStaging=True,diskAccounting=1,cleanup=1,finalization=1,history=1)
    if op in ('status','log'):return api_status()
    if op=='finalize':return finalize_migration(req,api_status())
    if op=='grant':return api_grant(req['public'],req.get('destination'))
    if op=='revoke':
        require(API_ID.fullmatch(req['lease']),'MIGRATION_TICKET')
        try:return api_revoke(req['lease'])
        except (OSError,ValueError,subprocess.SubprocessError):raise ValueError('MIGRATION_CLEANUP_FAILED') from None
    if op=='issue':return api_issue()
    if op=='discard':
        ticket=req.get('ticket')
        require(isinstance(ticket,str) and API_ID.fullmatch(ticket),'MIGRATION_TICKET')
        if (API_RUN/ticket/'key').is_file():api_expire(ticket)
        return {'discarded':True}
    if op in ('pause','stop'):
        status=api_status()
        require(op in status['actions'] and req.get('id')==status['id'],'MIGRATION_STALE')
        job=ROOT/status['id']
        task=status['task']
        if task.get('streaming'):
            require(req.get('run')==task['run'],'MIGRATION_STALE')
            if status['active']:request_sync(job,task['run'],op)
            else:
                with migration_lock(ROOT):
                    state=api_read(ROOT/'current.json')
                    require(op=='stop' and state.get('phase')=='initial' and state.get('id')==job.name and
                            api_read(ROOT/'api.json').get('run')==task['run'] and not api_status_unlocked(),'MIGRATION_STALE')
                    clear_initial(job)
                    backup.atomic_json(ROOT/'current.json',dict(state,phase='cancelled'))
                    task.pop('error',None)
                    backup.atomic_json(ROOT/'api.json',dict(task,paused=False,cancelled=True))
        else:(job/'cancel-request').touch(mode=0o600)
        return {'requested':True}
    if op=='cleanup':
        status=api_status()
        # A browser retry may arrive while the worker is still running.  The
        # request id is the durable idempotency key; return the existing job
        # instead of turning a lost response into a second cleanup or a
        # misleading MIGRATION_STALE error.
        request_id=req.get('requestId','')
        existing=status.get('task') or {}
        if request_id and existing.get('op')=='cleanup' and existing.get('requestId')==request_id:
            return existing
        require(req.get('id')==status.get('id') and not status.get('active'),
                'MIGRATION_STALE')
        with migration_lock(ROOT),recovery_target_lock(ROOT):
            state=api_read(ROOT/'current.json')
            require(state.get('id')==status.get('id'),'MIGRATION_STALE')
            # Cleanup is an explicit, idempotent post-acceptance operation.
            # A repeated click must report the current disk state rather than
            # becoming a stale-action error after the first successful pass.
            if state.get('cleanupAccepted'):
                refresh_disk_accounting(ROOT/state['id'],state)
                return dict(cleaned=True,removed=[],disk=api_read(ROOT/state['id']/'presentation.json').get('disk',{}))
            require('cleanup' in status.get('actions',[]),'MIGRATION_STALE')
            return api_queue_cleanup(req,status)
    require(op in API_ACTIONS or op=='check','MIGRATION_ACTION')
    ident=req.get('requestId','')
    require(isinstance(ident,str) and (not ident or API_ID.fullmatch(ident)),'MIGRATION_INVALID')
    from contextlib import nullcontext
    with migration_lock(ROOT),(nullcontext() if op=='check' else recovery_target_lock(ROOT)):
        if ident:
            previous=api_read(ROOT/'api.json')
            if previous.get('requestId')==ident:
                require(previous['op']==op,'MIGRATION_INVALID')
                return previous
        require(not api_status_unlocked(),'MIGRATION_BUSY')
        if op!='check':
            require_recovery_idle(backup.runs(engine if engine is not None else backup.Engine()))
        return api_queue(req,op)


def api_task_active(task):
    return task.get('running') and (time.time()-task['started']<5 or
        subprocess.run(['systemctl','is-active','--quiet','rfs-mig-'+task['run']+'.service']).returncode==0)


def api_status_unlocked():
    return api_task_active(api_read(ROOT/'api.json'))


def require_recovery_idle(rows):
    import backup
    for row in rows:
        if row['operation'] in ('recovery-deploy','swap-size'):
            require(backup.observed_run_state(row) in backup.TERMINAL,'MIGRATION_BUSY')


def api_transport(spec):
    folder=API_RUN/spec['run']
    known=folder/'known' if spec['lease'] else ROOT/'known_hosts'
    ssh=['ssh','-F','/dev/null','-p',str(spec['port']),'-o','ControlMaster=auto','-o','ControlPersist=60','-o','Compression=no',
         '-S',str(folder/'socket'),'-o','ConnectTimeout=15','-o','ServerAliveInterval=15','-o','ServerAliveCountMax=3',
         '-o','UserKnownHostsFile='+str(known),'-o','GlobalKnownHostsFile=/dev/null','-o','NumberOfPasswordPrompts=1']
    if spec['lease']:ssh.extend(['-4','-o','HostKeyAlias=rfs-peer','-o','StrictHostKeyChecking=yes'])
    else:ssh.extend(['-o','StrictHostKeyChecking=accept-new'])
    if (folder/'identity').exists():ssh.extend(['-o','IdentitiesOnly=yes','-i',str(folder/'identity')])
    if (folder/'password').exists():
        helper=ROOT/('ask-'+spec['run'])
        helper.write_text('#!/bin/sh\nexec cat '+shlex.quote(str(folder/'password'))+'\n')
        helper.chmod(0o700)
        os.environ.update(SSH_ASKPASS=str(helper),SSH_ASKPASS_REQUIRE='force',DISPLAY='rfs')
        ssh.extend(['-o','PreferredAuthentications=password'])
    else:ssh.extend(['-o','BatchMode=yes'])
    return ssh,spec['user']+'@'+spec['host']


def safe_diagnostic(text):
    text=re.sub(r'(?is)-----BEGIN [^-]*PRIVATE KEY-----.*?(?:-----END [^-]*PRIVATE KEY-----|\Z)','[redacted]',text)
    text=re.sub(r'(?im)^.*(?:password|passwd|authorization|token|secret|bearer|private[_ -]?key|api[_ -]?key|cookie)\s*["\s:=].*$','[redacted]',text)
    return re.sub(r'\S+://\S+','[repository]',text)


def failure_info(error,phase,op,run):
    cause=error.__cause__ if isinstance(error.__cause__,subprocess.CalledProcessError) else error
    command=getattr(cause,'cmd',None)
    label=''
    if isinstance(command,(list,tuple)) and command:
        label=Path(str(command[0])).name
        # Do not log SSH credentials, script bodies, repository URLs or argv values.
        if label=='ssh':
            remote=str(command[-1]).partition(' ')[0]
            if re.fullmatch(r'[/\w.-]+',remote):label+=' '+remote
        elif label in ('apt-get','systemctl','dpkg-query','ip','ss','docker'):
            label+=' '+' '.join(str(x) for x in command[1:5] if re.fullmatch(r'[\w.+@:-]+',str(x)))
    detail=getattr(cause,'stderr',None) or (type(error).__name__ if command else str(error))
    if isinstance(detail,bytes):detail=detail.decode(errors='replace')
    detail=safe_diagnostic(detail)
    return dict(phase=phase,op=op,run=run,command=label.strip(),rc=getattr(cause,'returncode',None),
                detail=detail.strip()[-16384:])


def remember_failure(job,s,error,rollback=False):
    key='rollbackError' if rollback else 'originalError'
    info=failure_info(error,s.get('phase'),s.get('action'),s.get('apiRun'))
    if not info['command'] and 'apt-get -s remove' in info['detail']:
        info.update(command='apt-get -s remove',rc=0)
    view_update(job,**{key:info})
    with (job/'failures.jsonl').open('a') as log:
        print(json.dumps({key:info}),file=log)


def resume_undo(job,s,src,dst,remote,phase):
    """Recover a cancelled worker, never continue deletion on resume."""
    import backup
    require(call('cat','/etc/machine-id')==dst['machine'],'Target identity changed')
    require((job/'stage').is_dir() and s.get('paths') is not None,'Staging unavailable')
    view=api_read(job/'presentation.json')
    require(view.get('prepared') or s.get('undo_from') in ('ready','retry','deferred','publish','start','done') or
            (job/'apt-added.json').is_file() and (job/'apt-preview').exists(),'No prepared checkpoint')
    late=bool(s.get('undo_stop') or s.get('published') or s.get('fenced') or s.get('sourceStopped'))
    s.pop('verifiedUndo',None)
    backup.atomic_json(ROOT/'current.json',s)
    if late:stop_destination(s,src)
    # Verify a pre-cutover source without starting or restarting anything.
    restore_source(s,src,remote,start=bool(s.get('fenced') or s.get('sourceStopped')))
    s.update(fenced=False,sourceStopped=False,source_live=True,source_recovered=True,docker_frozen=False,verifiedUndo=True)
    s.pop('releasing',None)
    s.pop('switching',None)
    backup.atomic_json(ROOT/'current.json',s)
    # Legacy undo restored files before simulating package removal. Rebuild
    # only missing APT configuration, without discarding the prepared payload.
    journal=api_read(job/'original.json')
    if any(n.startswith(('/etc/apt/','/usr/share/keyrings/')) and not exists(Path(n)) for n in journal):
        release=dst.get('release') or backup.recovery_os(Path('/etc/os-release').read_text())
        enable=apt_environment(job,remote,release['VERSION_CODENAME'],dict(warnings=[]))
        enable(api_read(job/'apt-added.json'))
    added=api_read(job/'apt-added.json')
    present=set(call('dpkg-query','-W',r'-f=${db:Status-Abbrev}${binary:Package}\n').splitlines())
    installed={native_package(row[3:]) for row in present if row.startswith(('ii ','hi '))}
    missing={native_package(n) for n in added}-installed
    call('apt-get','-s','check')
    if missing or not view.get('prepared') or s.get('undo_from')=='prepare':
        # A completed removal needs package repair, never a new initial sync.
        phase('prepare')
        return
    view_update(job,prepared=True,accepted=False,reportReady=False)
    phase('retry' if late else 'ready')


def api_run(run):
    import backup,shutil
    require(API_ID.fullmatch(run),'MIGRATION_TICKET')
    folder=API_RUN/run
    spec=api_read(folder/'request.json')
    task=api_read(ROOT/'api.json')
    require(task.get('run')==run and spec.get('run')==run,'MIGRATION_STALE')
    op=spec['op']
    ssh=None;owner=None
    try:
        require(task.get('op')==op,'MIGRATION_STALE')
        if op=='cleanup':
            state=api_read(ROOT/'current.json')
            require(state.get('id')==spec.get('id'),'MIGRATION_STALE')
            job=ROOT/spec['id']
            activity(job,'cleanup','started')
            def cleanup_progress(value):
                value=dict(value,run=run,lastActivity=time.time())
                task.update(stage=value.get('stage',''),lastActivity=value['lastActivity'])
                backup.atomic_json(ROOT/'progress.json',value)
                backup.atomic_json(ROOT/'api.json',task)
            task.update(stage='starting',lastActivity=time.time())
            backup.atomic_json(ROOT/'api.json',task)
            cleanup_migration_artifacts(job,state,cleanup_progress)
            task.update(stage='complete',result='success')
            activity(job,'cleanup','complete')
        else:
            ssh,peer=api_transport(spec)
            if spec['lease']:owner=hold_lease(ssh,peer,spec['lease'])
            spec['transport']=ssh
        if op=='check':
            transport_probe(ssh,peer)
            task['connected']=True
            task['hosts']=platform_pair(lambda *args:call(*ssh,peer,shlex.join(args)),call)
            if not all(h['compatible'] for h in task['hosts'].values()):task['error']='MIGRATION_PLATFORM'
        elif op!='cleanup':
            main('en',choice=API_ACTIONS[op],api=spec)
            state=api_read(ROOT/'current.json')
            task['phase']=state.get('phase')
            if state.get('phase')=='cancelled' and op in ('prepare','resume'):
                task['cancelled']=True
            elif op=='prepare':require(state.get('phase')=='ready','MIGRATION_NOT_READY')
            elif op=='cancel':
                require(state.get('phase')=='cancelled','MIGRATION_NOT_CANCELLED')
                stage=ROOT/state['id']/'stage'
                if stage.exists():shutil.rmtree(stage)
            elif op=='return':require(state.get('phase')=='returned','MIGRATION_NOT_RETURNED')
            elif op=='retry' and state.get('phase')=='retry' and state.get('source_live'):pass
            else:require(state.get('phase') in ('done','ready','deferred'),'MIGRATION_INCOMPLETE')
    except TransferStopped as exc:
        require(exc.args[0]=='pause','MIGRATION_STALE')
        task.update(paused=True,phase=api_read(ROOT/'current.json').get('phase'))
    except Exception as exc:
        current=api_read(ROOT/'current.json')
        if current.get('id') and current.get('id')==spec.get('id') and op!='check':
            job=ROOT/current['id']
            if job.is_dir() and not getattr(exc,'recorded',False):
                remember_failure(job,dict(current,action=op,apiRun=run),exc,op=='cancel' or current.get('phase') in ('recovering','restart-source'))
        if isinstance(exc,BlockingIOError):
            task['error']='MIGRATION_BUSY'
        elif isinstance(exc,subprocess.CalledProcessError):
            task['error']='MIGRATION_SSH_FAILED' if exc.returncode==255 else 'MIGRATION_COMMAND_RC_'+str(exc.returncode)
        else:
            task['error']=safe_diagnostic(str(exc))[:240] if isinstance(exc,(ValueError,RuntimeError,backup.Failure)) else type(exc).__name__
        raise
    finally:
        if ssh:
            if spec.get('lease') and (owner is None or not release_lease(owner)):
                task['cleanup']='MIGRATION_CLEANUP_FAILED'
            try:subprocess.run([*ssh,'-O','exit',peer],timeout=5)
            except subprocess.SubprocessError:pass
        (ROOT/('ask-'+run)).unlink(missing_ok=True)
        shutil.rmtree(folder,ignore_errors=True)
        state=api_read(ROOT/'current.json')
        if state.get('apiRun')==run:
            result='paused' if task.get('paused') or (ROOT/state['id']/'reboot').exists() and task.get('error')=='MIGRATION_NOT_READY' else 'failed' if task.get('error') else 'success'
            view_step(ROOT/state['id'],run,outcome=result)
        task.update(running=False,ended=time.time())
        backup.atomic_json(ROOT/'api.json',task)


def api_progress(line):
    match=re.match(r'^\s*([\d,]+)\s*B?\s+(\d+)%\s+([\d.,]+\s*[kMGTP]?i?B/s)',line,re.I)
    if not match:return None
    return dict(bytes=int(match[1].replace(',','')),percent=int(match[2]),speed=match[3])


def stop_group(proc):
    import signal
    # Give rsync's cleanup handler time to rename the partial file before
    # escalating. The multiplexed master and lease are outside this group.
    for sig,timeout in ((signal.SIGINT,4),(signal.SIGTERM,2),(signal.SIGKILL,2)):
        try:os.killpg(proc.pid,sig)
        except ProcessLookupError:break
        try:proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:continue
        try:os.killpg(proc.pid,0)
        except ProcessLookupError:break
    proc.wait()


def api_transfer(argv,job,pending,scan=False,payloads=None,lane=None,reconcile=False,itemized=None):
    import backup,selectors
    path=job/'stream.json'
    control=api_read(job/'sync.json')
    started=time.monotonic()
    stage='scan' if scan else 'reconcile' if reconcile else 'verify' if '--checksum' in argv else 'waiting'
    live=dict(run=control.get('run'),workers=0 if scan else 1,mode=stage,total=pending,started=time.time(),lastActivity=None)
    totals={}
    history=api_read(path).get('events',[])
    last_write=last_log=0
    dirty=True

    def publish(force=False):
        nonlocal last_write,last_log,dirty
        now=time.monotonic()
        if not force and (not dirty or now-last_write<(.2 if lane else 1)):return
        if lane:
            lane[0].update(lane[1],dict(live),totals)
            dirty=False
            last_write=now
            return
        if force or now-last_log>=10:
            history.append({k:live[k] for k in ('mode','bytes','speed','files','workers') if k in live}|dict(at=time.time()))
            del history[:-48]
            last_log=now
        backup.atomic_json(path,dict(live,events=history))
        last_write=now
        dirty=False

    def consume(raw):
        nonlocal dirty
        if payloads is not None and record_payload(raw,payloads):
            live['lastActivity']=time.time()
            dirty=True
            return
        line=raw.decode('ascii','replace').strip()
        if not line:return
        if itemized is not None:
            marker,name=line.partition('|')
            if name and marker and marker[0] in '<>c' and len(marker)>=2 and marker[1] in 'fLDS':
                itemized.append((marker,name))
        stat=re.match(r'^(Total bytes received|Total transferred file size|Number of regular files transferred|Literal data|Matched data): ([0-9,]+)',line)
        if stat:
            totals[stat[1]]=int(stat[2].replace(',',''))
        progress=api_progress(line)
        if progress and not scan:
            size=progress['bytes']
            # progress2's denominator includes skipped files. Prefer the
            # measured dry-run delta. Do not invent a total for cold checksum.
            total=live['total']
            if total is not None and size>total:total=None
            elapsed=time.monotonic()-started
            average=int(size/elapsed) if elapsed>0 else None
            percent=round(100*size/total,2) if total else None
            eta=round((total-size)/average) if total and average else None
            live.setdefault('files',0)
            live.update(mode='transfer',bytes=size,total=total,percent=percent,speed=progress['speed'],
                        average=average,eta=eta)
            count=re.search(r'xfr#([\d,]+)',line)
            if count:live['files']=int(count[1].replace(',',''))
            checked=re.search(r'to-chk=([\d,]+)/([\d,]+)',line)
            if checked:
                left,all_files=(int(s.replace(',','')) for s in checked.groups())
                live['processed']=all_files-left
                live['entries']=all_files
        elif 'file list' not in line and not stat:return
        live['lastActivity']=time.time()
        dirty=True

    stderr=b''
    publish(True)
    with selectors.DefaultSelector() as selector, subprocess.Popen(argv,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
            bufsize=0,start_new_session=True,env={**os.environ,'LC_ALL':'C'}) as proc:
        try:
            for stream in (proc.stdout,proc.stderr):selector.register(stream,selectors.EVENT_READ,b'')
            checked_at=0
            while selector.get_map() or proc.poll() is None:
                now=time.monotonic()
                if now-checked_at>=.2:
                    checked_at=now
                    request=api_read(job/'sync.json').get('request')
                    if lane and lane[0].abort.is_set() and not request:
                        stop_group(proc)
                        live.update(mode='interrupted')
                        publish(True)
                        return subprocess.CompletedProcess(argv,1)
                    if request:
                        stop_group(proc)
                        live.update(mode='paused' if request=='pause' else 'cancelled')
                        publish(True)
                        raise TransferStopped(request)
                for key,_ in selector.select(.2):
                    chunk=os.read(key.fd,65536)
                    if key.fileobj is proc.stderr:stderr=(stderr+chunk)[-4096:]
                    parts=re.split(b'[\r\n]',key.data+chunk)
                    if chunk:selector.modify(key.fileobj,key.events,parts.pop()[-4096:])
                    else:selector.unregister(key.fileobj)
                    for line in parts:consume(line)
                publish()
            code=proc.wait()
        finally:
            if proc.poll() is None:stop_group(proc)
    if not scan and lane is None and 'Total bytes received' in totals:
        data=api_read(job/'presentation.json')
        view_update(job,received=data.get('received',0)+totals['Total bytes received'],
                    transferred=data.get('transferred',0)+totals.get('Total transferred file size',0))
    if not scan and 'Total transferred file size' in totals:
        live.update(bytes=totals['Total transferred file size'],files=totals.get('Number of regular files transferred',live.get('files')))
    live.update(mode='complete' if code==0 else 'interrupted',workers=0,lastActivity=time.time())
    publish(True)
    return subprocess.CompletedProcess(argv,code,stdout=totals,stderr=stderr)


def main(lang,automatic=None,choice=None,api=None):
    import backup
    import software_inventory
    os.umask(0o077)
    root = backup.private_dir(ROOT)
    state = root / 'current.json'
    def tr(ru,en):
        return en if lang=='en' else ru

    def styled(text,color='RFS_BLUE'):
        if automatic or not sys.stdout.isatty() or os.getenv('NO_COLOR'):
            return text
        return os.getenv(color,'')+text+os.getenv('RFS_RESET','')

    def prompt(ru,en,token=None):
        if api:
            if token:
                return token if token in {'STOP','ROLLBACK','RETURN','REPEAT'} else ''
            return api['host'] if 'address' in en else str(api['port']) if 'port' in en else ''
        label = tr(ru,en)
        if token:
            print(styled(label,'RFS_YELLOW'),flush=True)
            label = tr('Для подтверждения введите '+token,'Type '+token+' to confirm')
        return input(label+': ')

    if automatic:
        choice = '2'
    elif choice is None:
        choice = input(menu_prompt(lang))
    if choice not in ('1','2','3','4','5') and not (api and (choice,api['op']) in (('6','verify'),('7','restart'))):
        return
    with migration_lock(root),recovery_target_lock(root):
        # A queued recovery worker may still be waiting for this lock
        # during the systemd handoff.
        engine = backup.Engine()
        history = backup.runs(engine)
        require_recovery_idle(history)
        s = json.loads(state.read_text()) if state.exists() else {}
        if api:
            require(s.get('id')==api['id'] and api['op'] in api_actions(s) and API_ACTIONS[api['op']]==choice,'MIGRATION_STALE')
        if automatic and s.get('api_mode'):
            if s.get('id')==automatic:
                reconcile_fences(s,bool(management_https()))
                if s.get('kernelResume') and not resume_kernel_preparation(s,root/automatic):return
            resume_timer(automatic,False)
            return
        if automatic:
            if s.get('id')!=automatic or s['phase'] in ('done','cancelled','ready','retry','undo','restart-source','returning','returned'):
                resume_timer(automatic,False)
                return
            if s.get('resume_count',0)>=3:
                resume_timer(automatic,False)
                return
            s['resume_count']=s.get('resume_count',0)+1
            backup.atomic_json(state,s)
        for prior in history:
            if prior['operation']=='migration' and prior['state'] not in backup.TERMINAL:
                try:
                    follow(engine,prior)
                except ValueError:
                    if prior.get('profile')!=s.get('id'):
                        raise
        s = json.loads(state.read_text()) if state.exists() else {}
        if api:require(s.get('id')==api['id'] and api['op'] in api_actions(s),'MIGRATION_STALE')
        if choice == '1':
            require(not s or s['phase']=='cancelled' or s.get('finalized'), 'Existing operation')
            print(styled(tr('Подключение к источнику','Source connection')))
            host = prompt('Адрес исходного сервера (SSH, root)','Source server address (SSH, root)')
            require(re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9.-]*',host), 'Host')
            s = dict(id=uuid.uuid4().hex,host=host,port=int(prompt('Порт SSH [22]','SSH port [22]') or 22),
                     key=prompt('Путь к ключу [Enter — пароль или стандартный ключ]','Key path [Enter for password or default key]'),phase='inventory')
        if not api and s.get('api_mode')=='token' and choice!='1' and not (choice=='3' and s['phase'] in ('inventory','initial')):
            raise ValueError('Renew the token transport in Server Manager')
        if choice=='5':
            require(s.get('phase') in ('done','legacy-source'),'No completed migration')
        if choice=='4':
            require(s.get('phase') in ('done','returning'),'No completed migration to return')
        repeat = choice=='2' and s.get('phase') in ('done','returned')
        if choice=='2' and s and s['phase'] in ('done','returned','cancelled') and s.get('machine'):
            if prompt('Приложения возвращены на источник? Новый перенос с прежними данными staging.',
                      'Applications back on source? Reuse staged data.','REPEAT')!='REPEAT':
                return
            if not repeat:
                s = new_attempt(s,uuid.uuid4().hex)
        require(s and s['phase']!='cancelled','No operation')
        if api:
            if s['phase'] in ('inventory','initial','prepare','ready','retry'):
                s.update(speed=api.get('speed','auto'),defer=api.get('defer',True),
                         spaceEfficient=api.get('spaceEfficient',s.get('spaceEfficient',not s.get('fullRoot',False))),
                         diskExclusions=api.get('diskExclusions',s.get('diskExclusions',[])))
            s.update(action=api['op'],api_mode=api['mode'],api_source=api['source'],sourceName=api.get('sourceName') or s.get('sourceName',''),destinationName=api.get('destinationName') or s.get('destinationName',''),user=api['user'],port=api['port'],apiRun=api['run'])
        if not automatic:
            s['resume_count']=0
        job = backup.private_dir(root / s['id'])
        if s.get('previous') and s['phase']=='inventory':
            backup.atomic_json(state,s)
            reuse_stage(root,s)
        stage = backup.private_dir(job / 'stage')
        print(tr('Каталог операции','Operation directory'),job)
        if 'names' in s and 'paths' not in s:
            raise ValueError('Legacy operation state requires the matching migration version')

        def phase(value):
            now=time.time()
            s.setdefault('jobStarted',now)
            if s.get('fenced') and value=='final':
                s.setdefault('outageStart',now)
            if 'outageStart' in s and (not s.get('fenced') or value=='done'):
                s['outageSeconds']=s.get('outageSeconds',0)+max(0,now-s.pop('outageStart'))
            if value in ('done','cancelled','returned'):
                s.setdefault('jobEnded',now)
            else:
                s.pop('jobEnded',None)
            if value!=s.get('phase'):
                s['resume_count']=0
            if api:
                event=None if value=='ready' and s['phase']=='prepare' else value
                view_step(job,api['run'],event)
            s['phase'] = value
            backup.atomic_json(state,s)
            if job.exists() and (job/'presentation.json').exists():
                refresh_disk_accounting(job,s)
            labels = {
                'inventory':tr('Инвентаризация','Inventory'),
                'initial':tr('Первичная синхронизация','Initial synchronization'),
                'prepare':tr('Подготовка пакетов и ядра','Preparing packages and kernel'),
                'ready':tr('Проверка готовности назначения','Checking destination readiness'),
                'final':tr('Остановка и финальная синхронизация','Stopping services and completing final sync'),
                'resume-source':tr('Запуск и проверка источника','Starting and verifying the source'),
                'legacy-source':tr('Запуск источника без остановки назначения','Starting source while keeping destination running'),
                'publish':tr('Восстановление приложений','Restoring applications'),
                'start':tr('Запуск и проверка служб','Starting and verifying services'),
                'recovering':tr('Возврат служб на источник','Restoring source services'),
                'retry':tr('Источник восстановлен, повтор доступен','Source restored, ready to retry'),
                'returning':tr('Возврат работы на источник','Returning workloads to the source'),
                'returned':tr('Работа возвращена на источник','Workloads returned to the source'),
                'undo':tr('Откат изменений','Rolling back changes'),
                'restart-source':tr('Возобновление работы источника','Resuming source services'),
                'cancelled':tr('Миграция отменена','Migration cancelled'),
                'deferred':tr('Развёрнуто, ожидает запуска','Deployed, awaiting activation'),
                'done':tr('Миграция завершена','Migration complete')}
            print(value if automatic else styled(labels.get(value,value)),flush=True)
            with (job / 'operation.log').open('a') as log:
                print(backup.utc(),value,file=log)
            if value in ('done','deferred','cancelled','retry','returned'):
                resume_timer(s['id'],False)

        if api:
            with (job/'actions.jsonl').open('a') as trace:
                print(json.dumps(dict(at=backup.utc(),run=api['run'],op=api['op'],phase=s['phase'])),file=trace)
        phase(s['phase'])
        if choice=='3' and s['phase'] in ('inventory','initial'):
            phase('cancelled')
            return
        ssh = ['ssh','-p',str(s['port']),'-o','ControlMaster=auto','-o','ControlPersist=600',
               '-o','ConnectTimeout=15','-o','ServerAliveInterval=15','-o','ServerAliveCountMax=3',
               '-S',str(job / 'ssh')]
        if s['key']:
            ssh.extend(['-i',s['key']])
        if automatic:
            ssh.extend(['-o','BatchMode=yes'])
        peer = s.get('user','root')+'@'+s['host']
        if api:
            ssh=api['transport']
            transport_probe(ssh,peer)

        def remote(*args):
            return retry(lambda:call(*ssh,peer,shlex.join(args)))

        remote.create_container = lambda name,body:remote_create(ssh,peer,name,body)
        if s['phase']=='inventory':
            import shutil
            platforms=platform_pair(remote,call)
            if api:
                view_update(job,hosts=platforms)
                require(all(h['compatible'] for h in platforms.values()),'MIGRATION_PLATFORM')
            if not shutil.which('rsync'):
                backup.env_apt_apply(['rsync'])
            src,dst=inspect_host(remote,platforms['source']),inspect_host(call,platforms['destination'])
            for side,host in (('source',src),('destination',dst)):
                version=platforms[side]['version']
                host['release']=dict(ID='ubuntu',VERSION_ID=version,VERSION_CODENAME=backup.UBUNTU_RELEASES[version])
            clone_capable=bool(clone_platform(platforms))
            s['fullRoot']=clone_capable and not s.get('spaceEfficient',True)
            s['directDeployment']=bool(clone_capable and s.get('spaceEfficient',True))
            if not s['fullRoot'] and '26.04' in (src['release']['VERSION_ID'],dst['release']['VERSION_ID']):
                src['portable']=True
                src['manual']=remote('apt-mark','showmanual').splitlines()
                src['logical']=sql_catalog(src,remote)
                backup.component_check(not src['logical'] or not set(dst['dirs']) & {'/var/lib/mysql','/var/lib/postgresql'},'SQL','destination')
            if s.get('previous'):
                require(src['machine']==s['machine'],'Repeat source changed')
                prior = json.loads((root/s['previous']/'target.json').read_text())
                require(dst['machine']==prior['machine'],'Repeat destination changed')
            require(src['machine'].strip() and src['machine']!=dst['machine'],'Same machine')
            src['runtime'] = runtime_snapshot(remote,src)
            src['diskCandidates'] = disk_candidates(remote)
            s['diskExclusions']=validate_disk_exclusions(s.get('diskExclusions',[]),src['diskCandidates'])
            # Keep shared infrastructure running. Cron must be fenced with application writers.
            src['apps'] = [u for u in src['apps'] if u not in dst['apps'] or u.startswith(
                ('cron.', 'antiscan', 'ipset', 'docker.', 'containerd.', 'mysql.', 'postgresql', 'redis', 'nginx.', 'apache2.', 'fail2ban.'))]
            for unit in app_units(src['enabled']):
                if unit.lower().startswith(('antiscan-ipset-restore','mtproxyl.')) and unit not in src['apps'] and successful_oneshot(remote,unit):
                    src['apps'].append(unit)
            require(not dst['docker'],'Target already running containers')
            remote('sh','-c','command -v rsync >/dev/null || (apt-get update && DEBIAN_FRONTEND=noninteractive apt-get --no-remove -y install rsync)')
            dst['software'] = software_inventory.scan()
            src['software'] = remote_inventory(ssh,peer)
            clean_host(src)
            clean_host(dst)
            if api:view_update(job,hosts=api_hosts(src,dst,remote,stage,platforms))
            # Persist dependency paths without credentials, command arguments or repository URLs.
            for host_data in (src,dst):
                host_data['definitions'] = '\n'.join(re.findall(
                    r'(?<![\w.])/(?:etc|opt|srv|usr/local|root|var/lib|var/www|usr/lib/systemd/system)/[\w+./@-]+',
                    host_data.get('definitions','')))
                host_data['sources'] = re.sub(r'(://)[^/\s]+@',r'\1',host_data['sources'])
                host_data['legacy'] = '\n'.join(line for line in host_data['legacy'].splitlines()
                                                if not re.search(r'://[^/\s]+@',line))
            backup.atomic_json(job/'source.json',src)
            backup.atomic_json(job/'target.json',dst)
            paths = ['/'] if s['fullRoot'] else discover(src,dst,remote)
            if not s['fullRoot']:
                paths=apply_disk_exclusions(paths,s.get('diskExclusions',[]))
            s.update(machine=src['machine'],units=src['apps'],paths=paths,
                     diskBaseline=disk_snapshot(Path('/')),plannedBytes=estimate_remote_bytes(remote,paths))
            view_update(job,planned=s['plannedBytes'],diskCandidates=src['diskCandidates'],
                        directMode=bool(s.get('directDeployment')))
            print(tr('Службы источника:','Source units:'),*s['units'])
            print(tr('Путей:','Paths:'),len(paths))
            resume_timer(s['id'],True)
            if s['fullRoot']:begin_clone(job,s,src,dst,remote,phase)
            else:phase('initial')

        if s['phase'] not in ('final','publish','start','recovering'):
            require(remote('cat','/etc/machine-id')==s['machine'],'Source changed')
        src,dst = [json.loads((job/(name+'.json')).read_text()) for name in ('source','target')]
        sanitize_operation(job,s,src,dst)
        if api and api['op'] in ('verify','restart'):
            require(s['phase']=='done' and src.get('runtime'),'Missing runtime baseline')
            activity(job,'checks')
            view_update(job,accepted=False)
            require(call('cat','/etc/machine-id')==dst['machine'],'Target identity changed')
            require(remote('cat','/etc/machine-id')==src['machine'],'Source identity changed')
            call('sshd','-t')
            ensure_access(remote,dst)
            call('apt-get','-s','check')
            require(not call('dpkg','--audit').strip(),'Incomplete package database')
            if api['op']=='restart':
                pending=s.get('reviewUnits',[])
                require(pending and set(pending)<=set(s['units']),'Invalid review units')
                for unit in pending:
                    require(UNIT.fullmatch(unit) and not SYSTEM.match(unit) and not infrastructure(unit),'Invalid service')
                    if call('systemctl','show','--value','-p','ActiveState',unit).strip() in ('inactive','failed'):
                        activity(job,'systemd',unit)
                        call('systemctl','start',unit)
            errors=runtime_errors(src,dst)
            if 'docker_store' in src:reconcile_docker(call,src,job,False)
            if management_https():
                import https_api
                https_api.local_health(management_https())
            view=api_read(job/'presentation.json')
            remaining=classify_applications(view.get('reviewUnits',[]))
            errors.extend(remaining)
            s['reviewUnits']=remaining
            backup.atomic_json(state,s)
            accepted=not errors and not src.get('logical') and not view.get('repairRequired')
            view_update(job,accepted=accepted,reviewUnits=remaining,verification=backup.recovery_result(accepted,bool(view.get('sqliteWarnings'))),
                        verificationIssues=errors[:60],sshChecked=bool(dst.get('verified_ssh')))
            return
        if s['phase']=='deferred' and api and api['op']=='resume':
            s['defer']=True
            sqlite_errors=api_read(job/'sqlite-check.json').get('activeErrors')
            if s.get('directDeployment') and s.get('published') and not sqlite_errors:
                require(s.get('source_live') and not s.get('fenced'),'Source recovery required')
                direct_delta(ssh,peer,job,s['paths'],remote)
                s.update(api_read(state))
                direct_capacity_check(job,s)
                phase('publish')
            elif s.get('fullRoot') and s.get('published') and not sqlite_errors:
                require(s.get('source_live') and not s.get('fenced'),'Source recovery required')
                phase('publish')
            else:
                if sqlite_errors:require(s.get('source_live') and not s.get('fenced'),'Source recovery required')
                begin_clone(job,s,src,dst,remote,phase)
        full=s.get('fullRoot',False)
        if full:
            src.pop('portable',None)
            src.pop('logical',None)
        units = s['units']
        sql_units=[u for u in units if SQL_UNIT.fullmatch(u)] if src.get('logical') else []
        enabled = sorted(set(app_units(src['enabled']))-set(app_units(dst['enabled'])))
        original = sorted(set(dst['apps']) & set(units))

        if repeat or choice in ('4','5') or s['phase'] in ('returning','legacy-source'):
            require(call('cat','/etc/machine-id')==dst['machine'],'Target identity changed')
        if s['phase']=='deferred' and choice!='3':
            require(api and api['op']=='activate','MIGRATION_ACTIVATION_REQUIRED')
            require(call('cat','/etc/machine-id')==dst['machine'],'Target identity changed')
            if s.get('directDeployment'):
                direct_delta(ssh,peer,job,s['paths'],remote)
                s.update(api_read(state))
                direct_capacity_check(job,s)
            phase('ready' if full else 'publish')
            if not full:s['releasing']=True
        require(not s.get('cutover') or choice=='4' or s['phase']=='returning','Stop destination before source restart')
        if choice=='5' or s['phase']=='legacy-source':
            print(parallel_notice(s,lang),flush=True)
            phase('legacy-source')
            resume_source(s,src,remote,phase,'done')
            print('Источник проверен. Назначение продолжает работать.' if lang=='ru' else 'Source verified. Destination unchanged.')
            return
        if repeat:
            # Manually returned sources are already live. Verify without restarting them.
            restore_source(s,src,remote,start=False)
            stop_destination(s,src)
            s.update(fenced=False,docker_frozen=False,source_recovered=True)
            phase('retry')
        if choice=='4' or s['phase']=='returning':
            if s['phase']=='done':
                if prompt('Остановить назначение и запустить источник? Новые данные не копируются обратно.',
                          'Stop destination and start source? New writes will not be copied back.','RETURN')!='RETURN':
                    return
                phase('returning')
            stop_destination(s,src)
            restore_source(s,src,remote)
            s.update(fenced=False,docker_frozen=False,source_recovered=True)
            s.update(source_live=True,sourceStopped=False,quiescing=False,cutover=False)
            phase('returned')
            print(tr('Источник проверен. Назначение остановлено. Данные staging и пакеты сохранены.',
                     'Source verified. Destination stopped. Staging and packages retained.'))
            return
        if s['phase']=='recovering':
            recover_source(s,src,remote,phase)
            if automatic or choice!='2':
                return
        if choice=='2' and not automatic and publish_retry(job,s):
            require(call('cat','/etc/machine-id')==dst['machine'],'Target identity changed')
            restore_source(s,src,remote,start=False)
            ensure_access(remote,dst)
            clone_validate(stage)
            s['publishPending']=True
            phase('publish')
        if s['phase'] in ('undo','restart-source') and choice!='3':
            require(choice=='2' and not automatic,'Explicit retry required')
            resume_undo(job,s,src,dst,remote,phase)
            if s['phase']!='prepare':return
        if choice=='3':
            s['action']='cancel'
            require(not api or api['op']=='cancel','Explicit cancellation required')
            if prompt('Отбросить изменения на цели и вернуть службы на источник?','Discard target writes and restart source?','ROLLBACK')!='ROLLBACK':
                return
            if s['phase']!='restart-source':
                if s['phase']!='undo':
                    s.pop('verifiedUndo',None)
                    s['undo_from']=s['phase']
                    s['undo_stop']=s['phase'] in ('start','deferred','done','publish','retry','returned')
                    phase('undo')
                if s.get('undo_stop'):
                    loaded = stop_destination(s,src)
                if s.get('fenced'):
                    restore_source(s,src,remote)
                    s.update(fenced=False,source_recovered=True)
                    backup.atomic_json(state,s)
                if s.get('undo_stop'):
                    network(job,src,dst,True)
                    firewall_restore(job)
                    if s.get('directDeployment'):
                        direct_restore_destination(job,s)
                    for unit in s.get('enabled',[]):
                        if unit in loaded:
                            call('systemctl','disable',unit)
                    s['undo_stop']=False
                    backup.atomic_json(state,s)
                dispatch(s)
                phase('restart-source')
            if s.get('fenced'):
                restore_source(s,src,remote)
            for unit in set(units)|set(s.get('enabled',[]))|set(s.get('guarded',[])):
                guard = UNIT_DIR/(unit+'.d')/('90-rfs-'+s['id']+'.conf')
                guard.unlink(missing_ok=True)
            call('systemctl','daemon-reload')
            if original and (s.get('fenced') or s.get('source_recovered')):
                call('systemctl','start',*original)
            if management_https():
                import https_api
                https_api.release(job,rollback=True)
            phase('cancelled')
            print(tr('Очистка завершена. На целевом сервере могли сохраниться изменения пакетов, ядра и системы.',
                     'Cleanup finished. Target package, kernel and system changes may remain.'))
            return
        # Retry preparation independently of the payload manifest. Older
        # operations never staged disabled repositories or their keyrings.
        if not full and not s.get('directDeployment') and s['phase'] in ('initial','prepare') and not (s['phase']=='initial' and (job/'cancel-request').exists() and not (api and api['op']=='resume')):
            prepare_apt(job,src,dst,remote)
        if s['phase']=='initial':
            # A request queued against a previous Worker must never delete
            # staging when the operator explicitly resumes that operation.
            if api and api['op']=='resume':(job/'cancel-request').unlink(missing_ok=True)
            cancel=api and (job/'cancel-request').exists()
            if not cancel:
                try:
                    if s.get('directDeployment'):
                        direct_prepare(job,s,src,dst,ssh,peer,remote)
                    else:
                        sync(ssh,peer,stage,s['paths'],False)
                except TransferStopped as exc:
                    if exc.args[0]!='stop':raise
                    cancel=True
            if cancel:
                if full and (job/'before-full.json').is_file():
                    phase('deferred')
                    raise TransferStopped('pause')
                if s.get('directDeployment'):
                    # This is the pre-cutover cancellation path. Restore
                    # services that were running on the destination before
                    # fencing; post-cutover rollback deliberately leaves the
                    # destination stopped for explicit retry.
                    direct_restore_destination(job,s,restart=not s.get('undo_stop'))
                else:
                    clear_initial(job)
                phase('cancelled')
                return
            phase('prepare')
        if full and s['phase']=='prepare':
            import shutil
            clone_validate(stage)
            if api and not s.get('kernelAttempted') and not s.get('fenced') and dkms_requirements(src):
                call('apt-get','update')
                kernel=pending_module_kernel(src)
                if kernel:
                    require(call('cat','/etc/machine-id')==dst['machine']!=src['machine'],'Target identity changed')
                    call('sshd','-t')
                    s['kernelAttempted']=True
                    s['kernelResume']=dict(kernel=kernel,run=api['run'],machine=dst['machine'],
                        boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip())
                    backup.atomic_json(state,s)
                    (job/'reboot').write_text(os.uname().release)
                    activity(job,'reboot',kernel)
                    resume_timer(s['id'],True)
                    try:call('systemctl','reboot')
                    except Exception:
                        s.pop('kernelResume')
                        backup.atomic_json(state,s)
                        (job/'reboot').unlink(missing_ok=True)
                        raise
                    return
            prepare_clone_modules(job,src)
            if api:view_update(job,free=shutil.disk_usage(stage).free,prepared=True)
            phase('ready')
            if api:return
        if s['phase']=='prepare':
            # Keep newly installed services gated across maintainer scripts and reboots.
            for unit in target_units(set(units)-set(dst['apps'])-set(sql_units)):
                guard = UNIT_DIR/(unit+'.d')/('90-rfs-'+s['id']+'.conf')
                guard.parent.mkdir(mode=0o755,exist_ok=True)
                guard.write_text('[Unit]\nConditionPathExists=/run/rfs-'+s['id']+'\n')
            call('systemctl','daemon-reload')
            reboot = job/'reboot'
            if reboot.exists() and reboot.read_text()!=os.uname().release:
                reboot.unlink()
            if not reboot.exists() and not s.get('directDeployment'):
                dispatch(s)
            if reboot.exists():
                if not automatic and prompt('Перезагрузить цель и затем продолжить миграцию?','Reboot target, then resume migration?','REBOOT')=='REBOOT':
                    call('systemctl','reboot')
                return
            if s.get('directDeployment'):
                # Direct mode has no full staged dpkg tree. Resolve only the
                # package delta against the destination's package database;
                # the selected application files were already streamed into
                # the fenced root and the destination identity is untouched.
                prepare_apt(job,src,dst,remote)
                prepare_tools(job,src)
                call('apt-get','-s','check')
                if api:view_update(job,prepared=True,directMode=True)
                phase('ready')
                if api and api['op'] in ('prepare','resume','retry'):return
            if src.get('portable'):
                portable_apps(job,s['paths'])
                sql_snapshot(job,src,ssh,peer,True)
                if api:view_update(job,logicalDatabases=[x['name'] for x in src['logical']])
            if api:
                import shutil
                view_update(job,free=shutil.disk_usage(stage).free,prepared=True)
            phase('ready')
            if api and api['op'] in ('prepare','resume','retry'):return
        if s['phase'] in ('ready','retry'):
            if automatic:
                return
            if api:refresh_inventory(job,src,dst,remote,stage)
            planned=s.setdefault('plannedUnits',list(units))
            units=source_plan(remote,planned,src,job)
            prepare_runtime(src,dst,remote,job,units)
            planned.extend(u for u in units if u not in planned)
            s['units']=src['apps']=units
            original = sorted(set(dst['apps']) & set(units))
            backup.atomic_json(job/'target.json',dst)
            def repair(paths):
                sync(ssh,peer,stage,paths,False,repair=True)
            if full:
                s['activationRetry']=activation_retry(job,s)
                s['publishPending']=False
                require(clone_platform(platform_pair(remote,call)),'Clone platform changed')
                clone_validate(stage)
                backup.atomic_json(job/'clone-excludes.json',clone_exclusions(remote,s.get('diskExclusions',[])))
                if s['phase']=='retry' and not s['activationRetry']:sync(ssh,peer,stage,['/'],False,repair='refresh')
                if not s['activationRetry']:
                    # Check the private candidate database while the source still serves traffic.
                    # Recompute after the delta because package versions may change.
                    refresh_clone_repositories(job,stage,dst.get('release',{}).get('VERSION_CODENAME'))
                    prepare_clone_packages(job,stage)
                    prepare_clone_modules(job,src)
                    activity(job,'dependencies')
                    clone_accounts(stage,Path('/'))
                    clone_packages(stage,Path('/'),job)
            else:
                if s.get('directDeployment'):
                    s['paths']=apply_disk_exclusions(discover(src,dst,remote),s.get('diskExclusions',[]))
                    s['plannedBytes']=estimate_remote_bytes(remote,s['paths'])
                    view_update(job,planned=s['plannedBytes'],directMode=True)
                    direct_delta(ssh,peer,job,s['paths'],remote)
                    refreshed=api_read(state)
                    s.update(plannedBytes=refreshed.get('plannedBytes',s['plannedBytes']),
                             directRollbackEstimate=refreshed.get('directRollbackEstimate',0))
                    direct_capacity_check(job,s)
                    if s['phase']=='retry' and s['paths']:
                        # Reuse the deployed destination and transfer only the
                        # changed source paths; never rebuild a full staging tree.
                        direct_sync(ssh,peer,job,s['paths'],remote,False)
                        direct_adapt(job,src,dst,s['paths'])
                else:
                    s['paths'] = refresh_manifest(src,dst,remote,job,repair,backup.atomic_json)
                    if s['phase']=='retry' and s['paths']:
                        # Refresh changed files, not only missing descendants.
                        sync(ssh,peer,stage,s['paths'],False,repair='refresh')
                if src.get('portable') and not s.get('directDeployment'):
                    pair=platform_pair(remote,call)
                    for side,host in (('source',src),('destination',dst)):
                        backup.component_check(pair[side]['compatible'] and pair[side]['version']==host['release']['VERSION_ID'] and pair[side]['kernel'].strip()==host['kernel'].strip(),'CHANGED',side)
                    backup.component_check(sql_catalog(src,remote)==src['logical'],'CHANGED','SQL')
                    backup.component_check(not src['logical'] or not any((job/'logical').glob('*.json')),'SQL','retry')
                    portable_apps(job,s['paths'])
                if not s.get('directDeployment'):
                    prepare_tools(job,src)
            verify_firewall_stage(job,src,dst)
            backup.atomic_json(state,s)
            (job/'manifest').write_text(''.join(p[1:]+'\n' for p in s['paths']))
            missing_units=[]
            for unit in units:
                require(UNIT.fullmatch(unit) and not SYSTEM.match(unit),unit)
                if unit in sql_units and unit.startswith('postgresql@'):continue
                if call('systemctl','show','-p','LoadState','--value',unit).strip()!='loaded':
                    template = re.sub(r'@[^.]+\.', '@.',unit)
                    roots=(Path('/etc/systemd/system'),Path('/usr/lib/systemd/system')) if s.get('directDeployment') else (
                        stage/'etc/systemd/system',stage/'usr/lib/systemd/system')
                    if not any((folder/name).is_file() for name in (unit,template) for folder in roots):
                        missing_units.append(unit)
            application_report(job,units=missing_units)
            if not full:
                check_bindings(src,dst,remote,job,s['paths'])
                if not s.get('directDeployment'):
                    resources(stage,s['paths'])
            if dst.get('ssh_ports'):
                call('sshd','-t')
                require(call('sh','-c',"sshd -T | sed -n 's/^port //p'")==dst['ssh_ports'],'SSH ports changed')
            require(call('cat','/etc/machine-id')==dst['machine'],'Target identity changed')
            if full and api and api['op']=='activate':
                print('Exclusive cutover / cold delta',flush=True)
            else:print(parallel_notice(s,lang),flush=True)
            print(tr('Будут остановлены:','Stop:'),*units)
            if prompt('Остановить прикладные службы на источнике?','Stop application services on source?','STOP')!='STOP':
                return
            require(remote('cat','/etc/machine-id')==s['machine'],'Source changed')
            # Recheck after the potentially long repair pass, before fencing.
            active=source_plan(remote,planned,src,job)
            require(set(active)<=set(units),'Source service started during preparation, retry')
            units=s['units']=active
            sql_units=[u for u in units if SQL_UNIT.fullmatch(u)] if src.get('logical') else []
            s['activeSQLite']=open_sqlite(remote)
            s['affected']=[]
            resume_timer(s['id'],True)
            if full and (s.get('activationRetry') or not s.get('defer',True) or api and api['op']=='activate'):
                s.update(switching=True,releasing=True,source_recovered=False)
            s.update(fenced=True,source_live=False,sourceStopped=False,quiescing=False)
            phase('final')
        try:
            if s['phase'] in ('final','publish','start'):
                require(remote('cat','/etc/machine-id')==s['machine'],'Source changed')
            if s['phase']=='final':
                s['quiescing']=True
                backup.atomic_json(state,s)
                if 'docker_store' in src and remote('systemctl','show','--value','-p','ActiveState','docker').strip()=='active':
                    if not s.get('docker_frozen'):
                        freeze_docker(src,job,remote)
                        backup.atomic_json(job/'source.json',src)
                        s['docker_frozen']=True
                        backup.atomic_json(state,s)
                    stop_containers(remote)
                s['affected']=[u for u in units if u not in sql_units]
                backup.atomic_json(state,s)
                if full:
                    clone_users(remote,s,lambda:backup.atomic_json(state,s))
                control(remote,s['affected'],True,s['id'])
                if src.get('logical'):sql_snapshot(job,src,ssh,peer,False)
                if api:
                    s['sourceStopped']=True
                    backup.atomic_json(state,s)
                loaded = [u for u in units if call('systemctl','show','-p','LoadState','--value',u).strip()=='loaded']
                if management_https():
                    import https_api
                    https_api.isolate(job)
                control(call,target_units(loaded),True,s['id'])
                if full:backup.atomic_json(job/'clone-excludes.json',clone_exclusions(remote,s.get('diskExclusions',[])))
                if s.get('directDeployment'):
                    s['activeSQLite']=open_sqlite(remote)
                    backup.atomic_json(state,s)
                    direct_sync(ssh,peer,job,s['paths'],remote,True)
                    direct_adapt(job,src,dst,s['paths'])
                else:
                    sync(ssh,peer,stage,s['paths'],True)
                if full:s['publishPending']=not s.get('switching')
                # Durable boundary: never re-run the cold copy against a live source.
                phase('publish' if s.get('switching') else 'resume-source')
            if s['phase']=='resume-source':
                resume_source(s,src,remote,phase,'publish')
            if s['phase'] in ('publish','start') and not s.get('source_live') and not s.get('switching'):
                # Resume an in-flight cutover created by older releases.
                resume_source(s,src,remote,phase,s['phase'])
            if s['phase']=='publish':
                if full:
                    require(s['paths']==['/'],'Invalid FULL manifest')
                    require(call('cat','/etc/machine-id')==dst['machine'],'Target identity changed')
                    full_report(job)
                    if 'activeSQLite' not in s:s['activeSQLite']=open_sqlite(remote)
                    s['publishPending']=not s.get('releasing')
                    backup.atomic_json(state,s)
                else:
                    if s.get('directDeployment'):
                        problems=[]
                        direct_adapt(job,src,dst,s['paths'])
                    else:
                        if 'activeSQLite' not in s:
                            s['activeSQLite']=open_sqlite(remote)
                            backup.atomic_json(state,s)
                        problems=clone_sqlite(job,s['activeSQLite'],s['paths'])
                        if problems:raise ValueError(problems[0])
                if not publish_workloads(s,src,dst,enabled,job,phase,api):return
            if s['phase']=='start':
                if sql_units:
                    units=[u for u in units if u not in sql_units]
                    enabled=[u for u in enabled if u not in sql_units]
                for unit in enabled:
                    if unit not in s['enabled'] and call('systemctl','show','-p','LoadState','--value',unit).strip()=='loaded':
                        call('systemctl','enable',unit)
                        s['enabled'].append(unit)
                        backup.atomic_json(state,s)
                # Release only this operation's auxiliary timer/socket guards.
                for unit in set(s.get('enabled',[]))-set(units):
                    (UNIT_DIR/(unit+'.d')/('90-rfs-'+s['id']+'.conf')).unlink(missing_ok=True)
                activate_firewall(job,src,dst,units)
                ensure_access(remote,dst)
                # Keep copied schedules fenced while the destination is unverified.
                schedules = [u for u in units if scheduled(u)]
                cache = Path('/')/WEB_CACHE
                if (stage/WEB_CACHE).is_file():
                    s['cache_before_start'] = cache_status(cache,address_map(src,dst))
                    backup.atomic_json(state,s)
                else:
                    s.pop('cache_before_start',None)
                if api:activity(job,'systemd',str(len(units)))
                review=reviewed_start(job,src,[u for u in units if u not in schedules])
                s['reviewUnits']=review
                view_update(job,reviewUnits=review,verificationIssues=review)
                if full:clone_user_services(job,True)
                if 'runtime' in src:
                    restore_hooks(job,src['runtime']['firewall'])
                if src['docker'] or 'docker.service' in units:
                    docker_ready(call)
                if src['docker'] or 'docker_store' in src:
                    reconcile_docker(call,src,job)
                verify_store(src)
                network(job,src,dst)
                if api:activity(job,'checks')
                if review and 'runtime' in src:
                    issues=runtime_errors(src,dst)
                    owners={unit.removesuffix('.service') for unit in review}
                    related={f'IPv{family} {proto}/{port}' for family,proto,addr,port,processes in src['runtime']['ports']
                             if processes and set(processes)<=owners and int(port) not in (22,2233)}
                    require(set(issues)<=related,'Runtime missing: '+', '.join(issues))
                    view_update(job,verificationIssues=review+issues)
                else:
                    check_runtime(job,src,dst,units)
                if management_https():
                    import https_api
                    https_api.local_health(management_https())
                if 'docker_store' in src:
                    reconcile_docker(call,src,job,False)
                ensure_access(remote,dst)
                require(call('cat','/etc/machine-id')==dst['machine'],'Target identity changed')
                if dst.get('ssh_ports'):
                    call('sshd','-t')
                    require(call('sh','-c',"sshd -T | sed -n 's/^port //p'")==dst['ssh_ports'],'SSH ports changed')
                if schedules:
                    control(call,schedules,False,s['id'])
                if api:
                    refresh_inventory(job,src,dst,remote,stage)
                    checked=not review and 'runtime' in src and not src.get('logical') and not api_read(job/'presentation.json').get('repairRequired')
                    restored_apps=sorted({row['name'] for row in src.get('software',{}).get('rows',[])
                        if row.get('kind')=='application' and re.fullmatch(r'[\w@. +:/-]{1,96}',row.get('name',''),re.ASCII)
                        and any(service.get('name') in units and service.get('name') not in review for service in row.get('services',[]))})
                    result=backup.recovery_result(checked,bool(api_read(job/'presentation.json').get('sqliteWarnings')))
                    view_update(job,accepted=checked,verification=result,restoredApps=restored_apps[:60],restored=sorted(set(units)-set(review))[:100],restoredCount=len(set(units)-set(review)),
                                endpoints=len(src.get('runtime',{}).get('ports',[])) if checked else None,
                                dockerChecked='docker_store' in src,sshChecked=bool(dst.get('verified_ssh')),
                                reportReady=False)
                if s.pop('activationRetry',False):
                    view=api_read(job/'presentation.json')
                    view.pop('originalError',None)
                    view.pop('failedStep',None)
                    backup.atomic_json(job/'presentation.json',view)
                if s.pop('switching',False):s.update(cutover=True,sourceStopped=True,source_live=False)
                phase('done')
        except Exception as error:
            if s['phase'] in ('final','resume-source','publish','start'):
                with (job/'operation.log').open('a') as log:
                    detail = str(error) if isinstance(error,ValueError) else type(error).__name__
                    print(backup.utc(),s['phase'],detail,file=log)
                remember_failure(job,s,error)
                error.recorded=True
                if s['phase']=='final' and s.get('quiescing') is False:
                    s.pop('switching',None)
                    s.pop('releasing',None)
                    s.update(fenced=False,source_recovered=False,source_live=True)
                    phase('ready')
                elif s['phase']!='resume-source':
                    try:recover_source(s,src,remote,phase)
                    except Exception as recovery_error:
                        remember_failure(job,s,recovery_error,True)
            raise
        report = dns_report(src,dst)+'\n'+parallel_notice(s,lang)
        review = job/'review.json'
        references = review_live(job,src,dst)
        backup.atomic_json(review,references)
        if 'cache_before_start' in s:
            current = cache_status(Path('/')/WEB_CACHE,address_map(src,dst))
            report += '\nMTProxyL .web-public-ip (before/after startup): '+s['cache_before_start']+' -> '+current
        if any(path==WEB_CACHE for path,_ in references):
            report += '\nMTProxyL .web-public-ip still references the source. Check DNS and cache after switching.'
        report += f'\nReview IP/interface references: {len(references)}'
        report += ''.join(f'\n/{path}:{number}' for path,number in references[:20])
        if len(references)>20:
            report += '\n'+str(review)
        report += '\nFirewall, NAT and policy snapshots: '+str(job/'network-review.json')
        backup.atomic_json(job/'network-review.json',{k:[src.get(k,''),call('sh','-c',cmd)] for k,cmd in {
            'sets':'ipset list -name 2>/dev/null || true','forward':'iptables -S FORWARD 2>/dev/null || true',
            'nft':'nft list tables 2>/dev/null || true',
            'rules':'ip rule','ufw':'if command -v ufw >/dev/null; then LC_ALL=C ufw status verbose; fi',
            'nat':'if command -v iptables-save >/dev/null; then iptables-save -t nat; fi'}.items()})
        (job/'report.txt').write_text(report)
        if api:view_update(job,reviewCount=len(references),reportReady=True)
        print(report)


if __name__=='__main__':
    if len(sys.argv)==3 and sys.argv[1] in ('--lease-serve','--lease-clean'):
        import shutil
        ident=sys.argv[2]
        if sys.argv[1]=='--lease-serve':serve_lease(ident)
        else:
            lease_cleanup(ident)
            if lease_folder(ident).exists():shutil.rmtree(lease_folder(ident))
        sys.exit(0)
    if len(sys.argv)==3 and sys.argv[1] in ('--expire','--api-run'):
        (api_expire if sys.argv[1]=='--expire' else api_run)(sys.argv[2])
        sys.exit(0)
    auto = sys.argv[2] if len(sys.argv)==3 and sys.argv[1]=='--resume' else None
    if auto:
        require(re.fullmatch('[a-f0-9]{32}',auto),'Invalid operation')
    try:
        action = sys.argv[3] if len(sys.argv)==4 and sys.argv[2]=='--action' else None
        main(sys.argv[1],auto,action)
    except BlockingIOError:
        if not auto:
            raise SystemExit('Миграция уже выполняется' if sys.argv[1]=='ru' else 'Migration already running')
    except ValueError as exc:
        # Only translate menu selection errors. Keep engine diagnostics intact.
        messages = {
            'Existing operation':('Миграция уже существует. Выберите пункт 2 для продолжения.',
                                  'A migration already exists. Choose 2 to resume.'),
            'No operation':('Нет миграции для продолжения или отмены.','No migration to resume or cancel.'),
            'No completed migration':('Нет завершённой миграции.','No completed migration.'),
            'No completed migration to return':('Нет завершённой миграции для возврата.',
                                                'No completed migration to return.'),
            'Host':('Некорректный адрес исходного сервера.','Invalid source server address.')}
        if auto or str(exc) not in messages:
            raise
        raise SystemExit(messages[str(exc)][0 if sys.argv[1]=='ru' else 1]) from None
    except subprocess.CalledProcessError as exc:
        raise SystemExit(f'Command failed (rc={exc.returncode})') from None
