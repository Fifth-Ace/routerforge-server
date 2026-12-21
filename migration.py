"""Cold application migration from a trusted Ubuntu peer."""
import json
import ipaddress
import os
from pathlib import Path, PurePosixPath
import re
import shlex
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
    return subprocess.check_output(args, text=True)


def inventory(cmd):
    from backup import recovery_os
    release = recovery_os(cmd('cat','/etc/os-release'))
    require((release['ID'],release['VERSION_ID'],cmd('uname','-m').strip()) ==
            ('ubuntu','24.04','x86_64'), 'Ubuntu 24.04 x86_64 required')
    return {key: cmd(*args.split()) for key,args in {
        'machine':'cat /etc/machine-id', 'kernel':'uname -r', 'packages':'dpkg-query -W',
        'users':'getent passwd', 'groups':'getent group', 'rules':'ip rule',
        'routes':'ip route show table all',
        'units':'systemctl list-units --type=service,timer,socket --state=active --plain --no-pager'
    }.items()}



UNIT_DIR = Path('/etc/systemd/system')
ROOT = Path('/var/lib/routerforge-server/migration')
SYSTEM = re.compile(r'^(?:ssh|sshd|systemd|network|NetworkManager|ufw|routerforge|dbus|cloud|console|getty|serial-getty|polkit|rsyslog|snapd|apt|unattended-upgrades|accounts-daemon|irqbalance|multipathd|udisks2|ModemManager|qemu-guest-agent|waagent|google|amazon|user|init|lvm2|grub|fwupd|motd|dpkg|fstrim|logrotate|man-db|e2scrub|uuidd|apport|update-notifier|ua|esm|sysstat|rescue|emergency|mount|rpcbind|rpc|nfs|open-vm-tools|tuned|chrony|sssd|auditd|acpid|dhcpcd|netplan|nftables|iptables|console-setup|keyboard-setup|plymouth|setvtrgb|apparmor|kmod|procps|finalrd|ubuntu|wpa_supplicant|zfs)(?:[.@-]|$)')
UNIT = re.compile(r'[A-Za-z0-9][\w.@:-]*\.(service|timer|socket)')
EXCLUDE = ['.ssh','authorized_keys','routerforge-server','routerforge','lost+found',
           '90-rfs-*.conf','*.sock','*.pid','/var/lib/docker/overlay2/*/merged/***']


def rows(text):
    return [line.split(':') for line in text.splitlines() if line]


def packages(text):
    return dict(line.split('\t',1) for line in text.splitlines() if '\t' in line)


def package_plan(src,dst,protected):
    installed = packages(dst['packages'])
    names = []
    alternatives = ({'mtr','mtr-tiny'},{'inetutils-ping','iputils-ping'},{'inetutils-traceroute','traceroute'})
    for name in packages(src['packages']):
        if name in installed or protected(name):
            continue
        if any(name in pair and installed.keys() & pair for pair in alternatives):
            continue
        names.append(name)
    return sorted(names)


def app_units(text):
    return sorted({line.split()[0] for line in text.splitlines() if line.split()
                   and UNIT.fullmatch(line.split()[0]) and not SYSTEM.match(line.split()[0])})


def docker_store(cmd):
    return {key:sorted(set(cmd('docker',*args.split()).split())) for key,args in {
        'images':'image ls -aq --no-trunc','containers':'ps -aq --no-trunc',
        'volumes':'volume ls -q','networks':'network ls --format {{.Name}}'}.items()}


def verify_store(src):
    if 'docker_store' in src:
        actual = docker_store(call)
        for key,expected in src['docker_store'].items():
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


def ipv4_addresses(cmd):
    links = json.loads(cmd('ip','-j','-4','address','show','scope','global'))
    return sorted({a['local'] for link in links for a in link.get('addr_info',[])
                   if a.get('family')=='inet' and ipaddress.IPv4Address(a['local']).is_global})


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


def inspect_host(cmd):
    data = inventory(cmd)
    data['public_ipv4'] = ipv4_addresses(cmd)
    data['packages'] = cmd('dpkg-query','-W',r'-f=${db:Status-Abbrev}${binary:Package}\t${Version}\n')
    data['packages'] = '\n'.join(x[3:] for x in data['packages'].splitlines() if x.startswith('ii '))
    data['enabled'] = cmd('systemctl','list-unit-files','--state=enabled','--no-legend','--no-pager')
    data['active'] = cmd('systemctl','list-units','--state=running,listening,waiting','--type=service,socket,timer',
                         '--plain','--no-legend','--no-pager')
    data['route'] = cmd('sh','-c','ip -4 route get 1.1.1.1 || true')
    data['ufw'] = cmd('sh','-c','if command -v ufw >/dev/null; then LC_ALL=C ufw status verbose; fi')
    data['dkms'] = cmd('sh','-c','if command -v dkms >/dev/null; then dkms status; fi')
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
    data['apps'] = app_units(data['active'])
    data['apps'].extend(u for u in app_units(data['units']) if u not in data['apps'] and
                        u.startswith(('awg-quick@','wg-quick@','openvpn@','openvpn-client@','AntiScan','antiscan')))
    data['mounts'],refs,_,_ = dependency_inputs(cmd,data['apps'])
    data['definitions'] = '\n'.join(refs)
    return data



# Re-read live dependency evidence on resume. Legacy snapshots flattened Docker
# mounts from every container and cannot distinguish active from retired binds.
def dependency_inputs(remote,units):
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
    return list(dict.fromkeys(mounts)),refs,required,optional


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



def discover(src,dst,remote,protected=None):
    if protected is None:
        from backup import protected_package
        protected = protected_package
    missing = package_plan(src,dst,protected)
    files = remote('sh','-c',r"""
find /opt /srv /usr/local /var/www /home /etc/apt/keyrings /etc/apt/sources.list.d /etc/apt/trusted.gpg.d /etc/cron.d /var/spool/cron/crontabs -mindepth 1 -maxdepth 1 -print 2>/dev/null
find /etc/systemd/system -maxdepth 1 \( -name '*.service' -o -name '*.timer' -o -name '*.socket' -o -name '*.d' \) -print
for x in /etc/ipset.conf /root/cert /root/.acme.sh /etc/letsencrypt /etc/ssl/private /etc/docker /etc/containerd /var/lib/docker /var/lib/containerd /etc/amnezia /etc/wireguard /etc/fail2ban /etc/nginx /etc/mysql /etc/postgresql /var/lib/mysql /var/lib/postgresql /var/lib/redis /var/lib/mongodb /var/lib/letsencrypt /etc/iproute2/rt_tables.d; do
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
    for name,version in re.findall(r'(?m)^([\w.-]+)/([\w.+~-]+)',src['dkms']):
        files.append('/usr/src/'+name+'-'+version)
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
    return safe



def retry(action, transient=(255,)):
    for attempt in range(3):
        try:
            return action()
        except subprocess.CalledProcessError as error:
            if error.returncode not in transient or attempt==2:
                raise RuntimeError(f'Transport/command failed (rc={error.returncode})') from None
            print(f'Connection interrupted. Retry {attempt+1}/2',flush=True)
            time.sleep(2**(attempt+1))


def adapt(path,old,new,issues=None,mapping=None):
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
    out = []
    fields = {
        'src':r'listen|listenstream|listendatagram|bind|local_address|listen_address|bind_address|external_ip|public_ip',
        'dev':r'interface|bind_interface|outbound_interface|wan_iface'}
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
        for token,field,value in tokens:
            if not token.search(active):
                continue
            if not re.search(r'(?i)secret|token|password|private.?key|client|peer|credential|://',active):
                line = field.sub(lambda m:m[1]+value,line,count=1)
            if issues is not None and token.search(line.split('#',1)[0]):
                issues.add((str(path),number))
        out.append(line)
    if ''.join(out)!=text:
        path.write_bytes(''.join(out).encode())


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


def verify_sqlite(stage,paths):
    import sqlite3
    for name in paths:
        if name.startswith(('/var/lib/docker','/var/lib/containerd')):
            continue
        base = stage/name[1:]
        if base.is_symlink() or not base.exists():
            continue
        for path in base.rglob('*') if base.is_dir() else [base]:
            if path.suffix.lower() not in ('.sqlite','.db','.sqlite3') or path.is_symlink() or not path.is_file():
                continue
            with path.open('rb') as stream:
                if stream.read(16)!=b'SQLite format 3\0':
                    continue
            db = sqlite3.connect(path.as_uri()+'?mode=ro',uri=True)
            try:
                require(db.execute('PRAGMA quick_check(1)').fetchone()==('ok',),'SQLite integrity: '+str(path))
            finally:
                db.close()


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


def recover_source(s,src,remote,phase):
    # Keep the destination fenced until the next explicit cutover.
    phase('recovering')
    if src['docker'] and call('systemctl','show','--value','-p','ActiveState','docker').strip()=='active':
        running = call('docker','ps','-q','--no-trunc').split()
        containers(call,running,True)
    loaded = [u for u in s['units'] if call('systemctl','show','-p','LoadState','--value',u).strip()=='loaded']
    control(call,loaded,True,s['id'])
    require(remote('cat','/etc/machine-id')==s['machine'],'Source changed')
    control(remote,s['units'],False,s['id'])
    containers(remote,src['docker'],False)
    s.update(fenced=False,docker_frozen=False,source_recovered=True)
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


def restore_acl(src,dst,mapping):
    if not mapping:
        return
    import errno
    maps = {}
    for arg in mapping:
        kind,items = arg.split('=',1)
        maps[{'--usermap':2,'--groupmap':8}[kind]] = dict(
            tuple(map(int,pair.split(':'))) for pair in items.split(','))

    def apply(path):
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
        if dst==Path('/usr/local/bin'):
            args.extend(['--exclude=rfs','--exclude=vps-manager'])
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


def install_packages(job,src,dst):
    import backup
    names = package_plan(src,dst,backup.protected_package)
    versions = packages(src['packages'])
    dkms = bool(src['dkms'] or any(x.endswith('-dkms') for x in versions))
    release = os.uname().release
    if dkms:
        names += ['dkms','linux-headers-'+release]
    if not names:
        return
    def run(argv,**kwargs):
        # APT output can include authenticated repository URLs.
        if argv[0] in ('apt-get','unshare') and not kwargs.get('capture'):
            print('APT / '+argv[0],flush=True)
            kwargs['capture']=True
        return backup.deploy_command(argv,**kwargs)
    run(['apt-get','update'],timeout=600)
    # Pin versions that the target repositories still publish.
    available = {}
    for i in range(0,len(names),100):
        for line in call('apt-cache','madison',*names[i:i+100]).splitlines():
            parts = [v.strip() for v in line.split('|')]
            if len(parts)>1:
                available.setdefault(parts[0],set()).add(parts[1])
    for name in names:
        if name.startswith(('docker-ce','docker.io','containerd','postgresql-','mysql-server','mariadb-server')):
            if available.get(name) and versions.get(name) not in available[name]:
                print('APT candidate differs:',name,flush=True)
    if dkms and not available.get('linux-headers-'+release) and not Path('/lib/modules',release,'build/Makefile').exists():
        run([*backup.APT_RECOVERY_FLAGS,'-y','install','linux-generic','linux-headers-generic'],timeout=3600)
        (job/'reboot').write_text(release)
        return
    pinned = [n+'='+versions[n] if versions.get(n) in available.get(n,()) else n for n in names]
    flags = backup.APT_RECOVERY_FLAGS
    try:
        preview = run([*flags,'-s','install',*pinned],capture=True,timeout=240)
    except backup.Failure:
        # Keep exact versions for stateful runtimes when relaxing unrelated pins.
        pinned = [x if x.startswith(('docker','containerd','postgresql','mysql','mariadb','redis','mongodb'))
                  else x.split('=',1)[0] for x in pinned]
        preview = run([*flags,'-s','install',*pinned],capture=True,timeout=240)
    for line in preview.splitlines():
        require(not line.startswith('Remv '),line)
        if re.match(r'^Inst \S+ \[',line) and backup.protected_package(line.split()[1]):
            raise ValueError(line)
    added = job/'apt-added.json'
    new = {line.split()[1] for line in preview.splitlines() if line.startswith('Inst ') and
           not re.match(r'^Inst \S+ \[',line)}
    backup.atomic_json(added,sorted(new | (set(json.loads(added.read_text())) if added.exists() else set())))
    (job/'apt-preview').write_text(preview)
    # A private mount namespace keeps the system policy intact on interruption.
    policy = job/'deny-start'
    policy.write_text('#!/bin/sh\nexit 101\n')
    policy.chmod(0o755)
    marker = Path('/usr/sbin/policy-rc.d')
    created = not exists(marker)
    if created:
        marker.touch(exist_ok=False)
    try:
        run(['unshare','--mount','--propagation','private','sh','-ec',
             'mount --bind "$1" /usr/sbin/policy-rc.d; shift; exec "$@"','rfs',str(policy),
             *flags,'-y','install',*pinned],timeout=5400)
    finally:
        if created and marker.stat().st_size==0:
            marker.unlink()
    installed = packages(call('dpkg-query','-W',r'-f=${binary:Package}\t${Version}\n'))
    for package in names:
        require(package in installed or package.split(':')[0] in installed,'Missing package '+package)
    backup.atomic_json(job/'version-differences.json',{n:[v,installed.get(n)] for n,v in versions.items()
                        if not backup.protected_package(n) and installed.get(n)!=v})
    if dkms:
        require(Path('/lib/modules',release,'build/Makefile').is_file(),'Kernel headers unavailable')
        for mod,version in re.findall(r'(?m)^([\w.-]+)/([\w.+~-]+)',src['dkms']):
            if Path('/usr/src',mod+'-'+version,'dkms.conf').exists() and not Path('/var/lib/dkms',mod,version).exists():
                run(['dkms','add','-m',mod,'-v',version],timeout=120)
        run(['dkms','autoinstall','-k',release],timeout=1800)
        if 'amneziawg' in src['dkms'].lower() or 'amneziawg-dkms' in versions:
            backup.prepare_awg(backup.awg_action(),run)


def undo_packages(job,dst):
    import backup
    added = job/'apt-added.json'
    if not added.exists():
        return
    original = set(packages(dst['packages']))
    installed = set(call('dpkg-query','-W',r'-f=${db:Status-Abbrev}${binary:Package}\n').splitlines())
    remove = sorted(n for n in json.loads(added.read_text()) if n not in original and
                    not backup.protected_package(n) and 'ii '+n in installed)
    if remove:
        preview = call('apt-get','-s','remove',*remove)
        for line in preview.splitlines():
            if line.startswith(('Remv ','Purg ')):
                require(line.split()[1] in remove,line)
            require(not line.startswith('Inst '),line)
        backup.deploy_command(['apt-get','-y','remove',*remove],timeout=3600)


def worker(ident,operation):
    import backup
    s = json.loads((ROOT/'current.json').read_text())
    require(s['id']==ident and s['phase']==operation,'Stale operation')
    job = ROOT/ident
    src,dst = [json.loads((job/(name+'.json')).read_text()) for name in ('source','target')]
    if operation=='undo':
        restore_files(job)
        accounts = job/'accounts.json'
        if accounts.exists():
            before = json.loads(accounts.read_text())
            for kind,key,command in [('passwd','users','userdel'),('group','groups','groupdel')]:
                current = {row[0] for row in rows(call('getent',kind))}
                created = {row[0] for row in rows(src[key])} - {row[0] for row in rows(before[kind])}
                for name in sorted(current & created):
                    call(command,'--',name)
        undo_packages(job,dst)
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
        for unit in s['units']:
            state = call('systemctl','show','-p','ActiveState','--value',unit).strip()
            require(state in ('inactive','failed'),unit+' still running')
    issues = set()
    mapping_ipv4 = address_map(src,dst)
    for name in s['paths']:
        if name.startswith(('/etc/apt/','/usr/share/keyrings/','/usr/src/'))!=prepare:
            continue
        path = Path(name)
        require(path.parent.resolve()==path.parent,name)
        staged = job/'stage'/name[1:]
        if not exists(staged):
            legacy_required = name in src.get('mounts',[]) or name in (
                '/var/lib/docker','/var/lib/containerd','/var/lib/mysql','/var/lib/postgresql')
            require(prepare or checked or not legacy_required,'Missing data: '+name)
            continue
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
                    adapt(child,src['route'],dst['route'],issues,mapping_ipv4)
            else:
                adapt(staged,src['route'],dst['route'],issues,mapping_ipv4)
        print('Restore',name,flush=True)
        store = name in ('/var/lib/docker','/var/lib/containerd') or name in src.get('mounts',[])[:1]
        if not store and name.startswith(('/opt/','/home/','/srv/','/var/www/')) and staged.is_dir() and not staged.is_symlink():
            require(not path.is_symlink(),name)
            path.mkdir(exist_ok=True,parents=True)
            def mapped(argv,**kwargs):
                if argv[0]=='rsync':
                    verify = ['--checksum'] if s.get('source_recovered') else []
                    argv = [argv[0],*verify,*mapping,*argv[1:]]
                return backup.deploy_command(argv,**kwargs)
            backup.deploy_rsync(staged,path,call=mapped,home=name.startswith('/home/'))
            restore_acl(staged,path,mapping)
            continue
        copy_tree(staged,path,[] if store else mapping,exact=store or name in (
            '/var/lib/mysql','/var/lib/postgresql','/var/lib/redis','/var/lib/mongodb'))
    if prepare:
        extra = [line for line in src.get('legacy','').splitlines() if
                 line.strip().startswith('deb ') and line not in dst.get('sources','') and
                 not re.search(r'(?:ubuntu\.com|/ubuntu/?\s)',line)]
        if extra:
            dest = Path('/etc/apt/sources.list.d/rfs-'+ident+'.list')
            checkpoint(job,dest)
            dest.write_text('\n'.join(extra)+'\n')
            dest.chmod(0o644)
        install_packages(job,src,dst)
        return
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



def migration_lock(root):
    import fcntl
    lock = (root/'migration.lock').open('a')
    fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    return lock


def control(cmd,units,stop,ident):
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
    cmd('systemctl','stop' if stop else 'start',*units)
    restarts = {}
    for delay in ([0] if stop else [2,5,10]):
        time.sleep(delay)
        for unit in units:
            state = cmd('systemctl','show','--value','-p','ActiveState',unit).strip()
            require(state==('inactive' if stop else 'active'),unit+' '+state)
            if not stop and unit.endswith('.service'):
                count = cmd('systemctl','show','--value','-p','NRestarts',unit).strip()
                require(restarts.setdefault(unit,count)==count,unit+' restarting')


def containers(cmd,ids,stop):
    if ids:
        require(all(re.fullmatch('[a-f0-9]{64}',x) for x in ids),'Container ID')
        cmd('docker','stop' if stop else 'start',*ids)
        if not stop:
            time.sleep(10)
        states = cmd('docker','inspect','--format','{{.State.Running}}',*ids).split()
        require(states==[str(not stop).lower()]*len(ids),'Container state mismatch')
        if not stop:
            deadline = time.monotonic()+120
            while True:
                health = cmd('docker','inspect','--format',
                             '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}',*ids).split()
                if len(health)==len(ids) and all(x in ('healthy','running') for x in health):
                    break
                require('starting' in health and time.monotonic()<deadline,'Docker health: '+str(health))
                time.sleep(3)


def sync(ssh,peer,stage,paths,final,repair=False):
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
    if final:
        args.append('--checksum')
    args.extend(['--timeout=120','--stats','--human-readable','--outbuf=L'])
    if not final and repair!='missing':
        import shutil
        def estimate():
            return subprocess.check_output([*(x for x in args if x!='--human-readable'),'--dry-run','--info=progress0',
                peer+':/',str(stage)+'/'],text=True,env={**os.environ,'LC_ALL':'C'})
        stats = retry(estimate,(10,12,30,35,255))
        match = re.search(r'Total transferred file size: ([0-9,]+)',stats)
        if match:
            pending = int(match[1].replace(',',''))
            print(f'Staging: {pending//2**20} MiB pending',flush=True)
            require(shutil.disk_usage(stage).free>pending+256*2**20,'Insufficient staging space')
    def transfer():
        result = subprocess.run([*args,peer+':/',str(stage)+'/'])
        if final or result.returncode!=24:
            result.check_returncode()
    retry(transfer,(10,12,30,35,255))


def network(job,src,dst,undo=False):
    import backup
    journal = job/'network.json'
    applied = json.loads(journal.read_text()) if journal.exists() else []
    if undo:
        for args in reversed(applied):
            if args[0]=='ufw':
                call('ufw','--force','delete',*args[1:])
            elif args[0]=='iptables':
                call(*args[:4],'-D',*args[5:])
            else:
                subprocess.run(['ip',args[1],'del',*args[3:]],check=False)
            applied.pop()
            backup.atomic_json(journal,applied)
        return
    def add(args):
        if args not in applied:
            call(*args)
            applied.append(args)
            backup.atomic_json(journal,applied)
    if 'Status: active' in src['ufw'] and 'Status: active' in call('sh','-c','LC_ALL=C ufw status verbose 2>/dev/null || true'):
        for port in re.findall(r'(?m)^(\d+(?:/(?:tcp|udp))?)\s+ALLOW(?: IN)?\s+Anywhere\s*$',src['ufw']):
            if not re.search(r'(?m)^'+re.escape(port)+r'\s+',dst['ufw']):
                add(['ufw','allow',port])
                require(re.search(r'(?m)^'+re.escape(port)+r'\s+ALLOW',call('env','LC_ALL=C','ufw','status','verbose')),
                        'UFW rule missing: '+port)
    # Only point-to-point tunnel forwarding. Never replace the host's default policy.
    for line in src.get('forward','').splitlines():
        if not re.fullmatch(r'-A FORWARD -[io] (?:tun|awg|wg)[\w.-]* -j ACCEPT',line):
            continue
        if Path('/sys/class/net',line.split()[3]).exists() and line not in call('iptables','-S','FORWARD').splitlines():
            add(['iptables','-w','-t','filter',*line.split()])
    for line in src['nat'].splitlines():
        # Replay tunnel egress only. Do not copy Docker, provider or SSH DNAT chains.
        if not re.fullmatch(r'-A POSTROUTING -s [0-9./]+ -o [\w.-]+ -j MASQUERADE',line):
            continue
        old,new = (re.search(r'\bdev (\S+)',x['route']) for x in (src,dst))
        if old and new:
            line = line.replace(' -o '+old[1]+' ',' -o '+new[1]+' ')
        if line not in call('iptables-save','-t','nat').splitlines():
            add(['iptables','-w','-t','nat',*line.split()])
    for route in src['routes'].splitlines():
        # Restrict policy replay to application tunnel tables, never replace main.
        match = re.fullmatch(r'(default|[\d./]+) dev ((?:tun|awg|wg)[\w.-]*) table (\d+)(?: .*)?',route)
        if match and int(match[3]) not in (0,253,254,255) and Path('/sys/class/net',match[2]).exists():
            if route not in call('ip','route','show','table','all').splitlines():
                add(['ip','route','add',*match[0].split()[:5]])
            for rule in src['rules'].splitlines():
                m = re.fullmatch(r'(\d+):\s+from all fwmark ([\da-fx/]+) lookup '+match[3],rule)
                if m and rule not in call('ip','rule').splitlines():
                    add(['ip','rule','add','priority',m[1],'fwmark',m[2],'lookup',match[3]])



def main(lang,automatic=None):
    import backup
    import software_inventory
    os.umask(0o077)
    root = backup.private_dir(Path('/var/lib/routerforge-server/migration'))
    state = root / 'current.json'
    choice = '2' if automatic else input('1 Start migration / 2 Resume / 3 Cancel / 0 Back > ' if lang == 'en' else
                   '1 Начать миграцию / 2 Продолжить миграцию / 3 Отменить миграцию / 0 Назад > ')
    def prompt(ru,en):
        return input(en if lang=='en' else ru)
    if choice not in ('1','2','3'):
        return
    with migration_lock(root):
        s = json.loads(state.read_text()) if state.exists() else {}
        if automatic:
            if s.get('id')!=automatic or s['phase'] in ('done','cancelled','ready','retry','undo','restart-source'):
                resume_timer(automatic,False)
                return
            if s.get('resume_count',0)>=3:
                resume_timer(automatic,False)
                return
            s['resume_count']=s.get('resume_count',0)+1
            backup.atomic_json(state,s)
        engine = backup.Engine()
        for prior in backup.runs(engine):
            if prior['operation']=='migration' and prior['state'] not in backup.TERMINAL:
                try:
                    follow(engine,prior)
                except ValueError:
                    if prior.get('profile')!=s.get('id'):
                        raise
        s = json.loads(state.read_text()) if state.exists() else {}
        if choice == '1':
            require(not s or s['phase']=='cancelled', 'Existing operation')
            host = prompt('Адрес исходного сервера (root SSH) > ','Trusted root SSH host > ')
            require(re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9.-]*',host), 'Host')
            s = dict(id=uuid.uuid4().hex,host=host,port=int(prompt('Порт [22] > ','Port [22] > ') or 22),
                     key=prompt('Путь к ключу [пароль или стандартный ключ] > ','Key path [password/default] > '),phase='inventory')
        require(s and s['phase']!='cancelled','No operation')
        if not automatic:
            s['resume_count']=0
        job = backup.private_dir(root / s['id'])
        stage = backup.private_dir(job / 'stage')
        print(job)
        if 'names' in s and 'paths' not in s:
            raise ValueError('Legacy operation state requires the matching migration version')

        def phase(value):
            if value!=s.get('phase'):
                s['resume_count']=0
            s['phase'] = value
            backup.atomic_json(state,s)
            labels = {'initial':'Первичная синхронизация','prepare':'Подготовка пакетов и ядра',
                      'ready':'Проверка готовности цели','final':'Остановка и финальная синхронизация',
                      'publish':'Восстановление приложений','start':'Запуск и проверка служб',
                      'recovering':'Возврат служб на источник','retry':'Источник восстановлен, повтор доступен',
                      'undo':'Откат изменений','done':'Миграция завершена','inventory':'Инвентаризация'}
            print(labels.get(value,value) if lang=='ru' else value,flush=True)
            with (job / 'operation.log').open('a') as log:
                print(backup.utc(),value,file=log)
            if value in ('done','cancelled','retry'):
                resume_timer(s['id'],False)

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
        peer = 'root@'+s['host']

        def remote(*args):
            return retry(lambda:call(*ssh,peer,shlex.join(args)))

        if s['phase']=='inventory':
            import shutil
            if not shutil.which('rsync'):
                backup.env_apt_apply(['rsync'])
            src,dst = inspect_host(remote),inspect_host(call)
            require(src['machine'].strip() and src['machine']!=dst['machine'],'Same machine')
            # Keep shared infrastructure running. Cron must be fenced with application writers.
            src['apps'] = [u for u in src['apps'] if u not in dst['apps'] or u.startswith(
                ('cron.', 'docker.', 'containerd.', 'mysql.', 'postgresql', 'redis', 'nginx.', 'apache2.', 'fail2ban.'))]
            require(not dst['docker'],'Target already running containers')
            remote('sh','-c','command -v rsync >/dev/null || (apt-get update && DEBIAN_FRONTEND=noninteractive apt-get --no-remove -y install rsync)')
            dst['software'] = software_inventory.scan()
            src['software'] = remote_inventory(ssh,peer)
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
            paths = discover(src,dst,remote)
            s.update(machine=src['machine'],units=src['apps'],paths=paths)
            print('Source units:',*s['units'])
            print('Paths:',len(paths))
            resume_timer(s['id'],True)
            phase('initial')

        if s['phase'] not in ('final','publish','start','recovering'):
            require(remote('cat','/etc/machine-id')==s['machine'],'Source changed')
        src,dst = [json.loads((job/(name+'.json')).read_text()) for name in ('source','target')]
        units = s['units']
        enabled = sorted(set(app_units(src['enabled']))-set(app_units(dst['enabled'])))
        original = sorted(set(dst['apps']) & set(units))

        if s['phase']=='recovering':
            recover_source(s,src,remote,phase)
            return
        if choice=='3' or s['phase'] in ('undo','restart-source'):
            if prompt('Отбросить изменения на цели и вернуть службы на источник? ROLLBACK > ','Discard target writes and restart source? ROLLBACK > ')!='ROLLBACK':
                return
            if s['phase']!='restart-source':
                if s['phase']!='undo':
                    s['undo_stop']=s['phase'] in ('start','done','publish','retry')
                    phase('undo')
                if s.get('undo_stop'):
                    loaded = [u for u in units if call('systemctl','show','-p','LoadState','--value',u).strip()=='loaded']
                    if src['docker'] and call('systemctl','show','--value','-p','ActiveState','docker').strip()=='active':
                        containers(call,call('docker','ps','-q','--no-trunc').split(),True)
                    control(call,loaded,True,s['id'])
                if s.get('fenced'):
                    control(remote,units,False,s['id'])
                    containers(remote,src['docker'],False)
                    s.update(fenced=False,source_recovered=True)
                    backup.atomic_json(state,s)
                if s.get('undo_stop'):
                    network(job,src,dst,True)
                    for unit in s.get('enabled',[]):
                        if unit in loaded:
                            call('systemctl','disable',unit)
                    s['undo_stop']=False
                    backup.atomic_json(state,s)
                dispatch(s)
                phase('restart-source')
            if s.get('fenced'):
                control(remote,units,False,s['id'])
                containers(remote,src['docker'],False)
            for unit in units:
                guard = UNIT_DIR/(unit+'.d')/('90-rfs-'+s['id']+'.conf')
                guard.unlink(missing_ok=True)
            call('systemctl','daemon-reload')
            if original and (s.get('fenced') or s.get('source_recovered')):
                call('systemctl','start',*original)
            phase('cancelled')
            print('Cleanup finished. Target package, kernel and system changes may remain.')
            return
        if s['phase']=='initial':
            sync(ssh,peer,stage,s['paths'],False)
            phase('prepare')
        if s['phase']=='prepare':
            # Keep newly installed services gated across maintainer scripts and reboots.
            for unit in set(units)-set(dst['apps']):
                guard = UNIT_DIR/(unit+'.d')/('90-rfs-'+s['id']+'.conf')
                guard.parent.mkdir(mode=0o755,exist_ok=True)
                guard.write_text('[Unit]\nConditionPathExists=/run/rfs-'+s['id']+'\n')
            call('systemctl','daemon-reload')
            reboot = job/'reboot'
            if reboot.exists() and reboot.read_text()!=os.uname().release:
                reboot.unlink()
            if not reboot.exists():
                dispatch(s)
            if reboot.exists():
                if not automatic and prompt('Перезагрузить цель и затем продолжить миграцию? REBOOT > ','Reboot target, then resume migration? REBOOT > ')=='REBOOT':
                    call('systemctl','reboot')
                return
            phase('ready')
        if s['phase'] in ('ready','retry'):
            if automatic:
                return
            def repair(paths):
                sync(ssh,peer,stage,paths,False,repair=True)
            s['paths'] = refresh_manifest(src,dst,remote,job,repair,backup.atomic_json)
            if s['phase']=='retry' and s['paths']:
                # Recover missing descendants even when the directory itself survived.
                sync(ssh,peer,stage,s['paths'],False,repair='missing')
            backup.atomic_json(state,s)
            (job/'manifest').write_text(''.join(p[1:]+'\n' for p in s['paths']))
            for unit in units:
                require(UNIT.fullmatch(unit) and not SYSTEM.match(unit),unit)
                if call('systemctl','show','-p','LoadState','--value',unit).strip()!='loaded':
                    template = re.sub(r'@[^.]+\.', '@.',unit)
                    require(any((stage/folder/name).is_file() for name in (unit,template)
                            for folder in ('etc/systemd/system','usr/lib/systemd/system')),
                            'Missing unit on target and stage: '+unit)
            check_bindings(src,dst,remote,job,s['paths'])
            resources(stage,s['paths'])
            if dst.get('ssh_ports'):
                call('sshd','-t')
                require(call('sh','-c',"sshd -T | sed -n 's/^port //p'")==dst['ssh_ports'],'SSH ports changed')
            require(call('cat','/etc/machine-id')==dst['machine'],'Target identity changed')
            print('Stop:',*units)
            if prompt('Остановить прикладные службы на источнике? STOP > ','Stop application services on source? STOP > ')!='STOP':
                return
            resume_timer(s['id'],True)
            s['fenced']=True
            phase('final')
        try:
            if s['phase'] in ('final','publish','start'):
                require(remote('cat','/etc/machine-id')==s['machine'],'Source changed')
            if s['phase']=='final':
                if 'docker_store' in src and remote('systemctl','show','--value','-p','ActiveState','docker').strip()=='active':
                    if not s.get('docker_frozen'):
                        src['docker_store'] = docker_store(remote)
                        src['docker'] = remote('docker','ps','-q','--no-trunc').split()
                        backup.atomic_json(job/'source.json',src)
                        s['docker_frozen']=True
                        backup.atomic_json(state,s)
                    containers(remote,src['docker'],True)
                    require(not remote('docker','ps','-q').strip(),'Docker writers still running')
                control(remote,units,True,s['id'])
                loaded = [u for u in units if call('systemctl','show','-p','LoadState','--value',u).strip()=='loaded']
                control(call,loaded,True,s['id'])
                sync(ssh,peer,stage,s['paths'],True)
                verify_sqlite(stage,s['paths'])
                phase('publish')
            if s['phase']=='publish':
                dispatch(s)
                s['published']=True
                s.setdefault('enabled',[])
                phase('start')
            if s['phase']=='start':
                for unit in units:
                    require(remote('systemctl','show','--value','-p','ActiveState',unit).strip()=='inactive',
                            unit+' restarted on source')
                for unit in enabled:
                    if unit not in s['enabled'] and call('systemctl','show','-p','LoadState','--value',unit).strip()=='loaded':
                        call('systemctl','enable',unit)
                        s['enabled'].append(unit)
                        backup.atomic_json(state,s)
                control(call,units,False,s['id'])
                containers(call,src['docker'],False)
                verify_store(src)
                network(job,src,dst)
                require(call('cat','/etc/machine-id')==dst['machine'],'Target identity changed')
                if dst.get('ssh_ports'):
                    call('sshd','-t')
                    require(call('sh','-c',"sshd -T | sed -n 's/^port //p'")==dst['ssh_ports'],'SSH ports changed')
                phase('done')
        except Exception as error:
            if s['phase'] in ('final','publish','start'):
                with (job/'operation.log').open('a') as log:
                    detail = str(error) if isinstance(error,ValueError) else type(error).__name__
                    print(backup.utc(),s['phase'],detail,file=log)
                recover_source(s,src,remote,phase)
            raise
        report = 'DNS A/AAAA, client endpoints: '+s['host']+' -> '+call('hostname','-I')
        review = job/'review.json'
        references = json.loads(review.read_text()) if review.exists() else []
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
        print(report)


if __name__=='__main__':
    auto = sys.argv[2] if len(sys.argv)==3 and sys.argv[1]=='--resume' else None
    if auto:
        require(re.fullmatch('[a-f0-9]{32}',auto),'Invalid operation')
    try:
        main(sys.argv[1],auto)
    except BlockingIOError:
        if not auto:
            raise SystemExit('Migration already running')
    except subprocess.CalledProcessError as exc:
        raise SystemExit(f'Command failed (rc={exc.returncode})') from None
