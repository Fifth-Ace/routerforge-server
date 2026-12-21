"""Cold application migration from a trusted Ubuntu peer."""
import json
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
    for name in packages(src['packages']):
        if name in installed or protected(name):
            continue
        if name in ('mtr','mtr-tiny') and {'mtr','mtr-tiny'} & installed.keys():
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


def inspect_host(cmd):
    data = inventory(cmd)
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
    data['nat'] = cmd('sh','-c','if command -v iptables-save >/dev/null; then iptables-save -t nat; fi')
    data['apps'] = app_units(data['active'])
    data['apps'].extend(u for u in app_units(data['units']) if u not in data['apps'] and
                        u.startswith(('awg-quick@','wg-quick@','openvpn@','openvpn-client@','AntiScan','antiscan')))
    if data['apps']:
        data['definitions'] = cmd('systemctl','show','-p',
            'FragmentPath,DropInPaths,ExecStart,EnvironmentFiles,WorkingDirectory,StateDirectory,ConfigurationDirectory,ReadWritePaths',
            *data['apps'])
    data['mounts'] = cmd('sh','-c',r'''if systemctl is-active --quiet docker; then
 docker info --format '{{.DockerRootDir}}'
 docker ps -aq | xargs -r docker inspect --format '{{range .Mounts}}{{println .Source}}{{end}}'
fi''').splitlines()
    return data


def discover(src,dst,remote,protected=None):
    if protected is None:
        from backup import protected_package
        protected = protected_package
    missing = package_plan(src,dst,protected)
    files = remote('sh','-c',r"""
find /opt /srv /usr/local /var/www /home /etc/apt/keyrings /etc/apt/sources.list.d /etc/apt/trusted.gpg.d /etc/cron.d /var/spool/cron/crontabs -mindepth 1 -maxdepth 1 -print 2>/dev/null
find /etc/systemd/system -maxdepth 1 \( -name '*.service' -o -name '*.timer' -o -name '*.socket' -o -name '*.d' \) -print
for x in /root/cert /root/.acme.sh /etc/letsencrypt /etc/ssl/private /etc/docker /etc/containerd /var/lib/docker /var/lib/containerd /etc/amnezia /etc/wireguard /etc/fail2ban /etc/nginx /etc/mysql /etc/postgresql /var/lib/mysql /var/lib/postgresql /var/lib/redis /var/lib/mongodb /var/lib/letsencrypt /etc/iproute2/rt_tables.d; do
  if test -e "$x"; then echo "$x"; fi
done
true""").splitlines()
    files.extend(src['mounts'])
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


def adapt(path,old,new):
    if path.is_symlink() or not path.is_file() or path.stat().st_size>4*1024*1024:
        return
    if path.suffix not in ('.conf','.cfg','.ini','.service','.sh','.json','.yaml','.yml','.env','.rules','.network','.toml','.local') or 'log' in path.parts:
        return
    raw = path.read_bytes()
    if b'\0' in raw:
        return
    try:
        text = raw.decode()
    except UnicodeError:
        return
    out = []
    for line in text.splitlines(True):
        if re.search(r'(?i)\b(listen|bind|interface|dev|local|address|src|snat|dnat|postup|postdown|execstart|ip|iptables|nft|external_ip|public_ip)\b',line) and not line.lstrip().startswith(('#',';')):
            for key in ('src','dev'):
                a,b = (re.search(r'\b'+key+r' (\S+)',r) for r in (old,new))
                if a and b:
                    line = re.sub(r'(?<![\w.-])'+re.escape(a[1])+r'(?![\w.-])',lambda _:b[1],line)
        out.append(line)
    if ''.join(out)!=text:
        path.write_bytes(''.join(out).encode())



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
            args.append('--delete')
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
    run = backup.deploy_command
    run(['apt-get','update'],timeout=600)
    # Pin versions that the target repositories still publish.
    available = {}
    for i in range(0,len(names),100):
        for line in call('apt-cache','madison',*names[i:i+100]).splitlines():
            parts = [v.strip() for v in line.split('|')]
            if len(parts)>1:
                available.setdefault(parts[0],set()).add(parts[1])
    if dkms and not available.get('linux-headers-'+release) and not Path('/lib/modules',release,'build/Makefile').exists():
        run([*backup.APT_RECOVERY_FLAGS,'-y','install','linux-generic','linux-headers-generic'],timeout=3600)
        (job/'reboot').write_text(release)
        return
    pinned = [n+'='+versions[n] if versions.get(n) in available.get(n,()) else n for n in names]
    flags = backup.APT_RECOVERY_FLAGS
    try:
        preview = run([*flags,'-s','install',*pinned],capture=True,timeout=240)
    except backup.Failure:
        pinned = names
        preview = run([*flags,'-s','install',*names],capture=True,timeout=240)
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
    for name in s['paths']:
        if name.startswith(('/etc/apt/','/usr/share/keyrings/','/usr/src/'))!=prepare:
            continue
        path = Path(name)
        require(path.parent.resolve()==path.parent,name)
        staged = job/'stage'/name[1:]
        if not exists(staged):
            require(name not in ('/var/lib/docker','/var/lib/containerd','/var/lib/mysql','/var/lib/postgresql')
                    and name not in src.get('mounts',[]),'Missing data: '+name)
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
                    adapt(child,src['route'],dst['route'])
            else:
                adapt(staged,src['route'],dst['route'])
        print('Restore',name,flush=True)
        store = name in ('/var/lib/docker','/var/lib/containerd') or name in src.get('mounts',[])[:1]
        if not store and name.startswith(('/opt/','/home/','/srv/','/var/www/')) and staged.is_dir() and not staged.is_symlink():
            require(not path.is_symlink(),name)
            path.mkdir(exist_ok=True,parents=True)
            def mapped(argv,**kwargs):
                if argv[0]=='rsync':
                    argv = [argv[0],*mapping,*argv[1:]]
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
    for delay in ([0] if stop else [2,5,10]):
        time.sleep(delay)
        for unit in units:
            state = cmd('systemctl','show','--value','-p','ActiveState',unit).strip()
            require(state==('inactive' if stop else 'active'),unit+' '+state)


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


def sync(ssh,peer,stage,paths,final):
    # Rebuild the manifest for the cold pass so vanished files are not replayed.
    manifest = stage.parent/'manifest'
    manifest.write_text(''.join(p[1:]+'\n' for p in paths))
    args = ['rsync','-aHAXSrR','--numeric-ids','--partial','--delete','--info=progress2',
            '--ignore-missing-args','--files-from='+str(manifest),'-e',shlex.join(ssh)]
    args.extend('--exclude='+p for p in EXCLUDE)
    args.extend(['--exclude=/usr/local/bin/rfs','--exclude=/usr/local/bin/vps-manager',
                 '--exclude=/etc/ssl/private/ssl-cert-snakeoil.key','--exclude=/home/*/.gnupg'])
    if final:
        args.append('--checksum')
    result = subprocess.run([*args,peer+':/',str(stage)+'/'])
    require(result.returncode==0 or (not final and result.returncode==24),'rsync '+str(result.returncode))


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
    if 'Status: active' in src['ufw'] and 'Status: active' in dst['ufw']:
        for port in re.findall(r'(?m)^(\d+(?:/(?:tcp|udp))?)\s+ALLOW(?: IN)?\s+Anywhere\s*$',src['ufw']):
            if not re.search(r'(?m)^'+re.escape(port)+r'\s+',dst['ufw']):
                add(['ufw','allow',port])
                require(re.search(r'(?m)^'+re.escape(port)+r'\s+ALLOW',call('env','LC_ALL=C','ufw','status','verbose')),
                        'UFW rule missing: '+port)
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



def main(lang):
    import backup
    import software_inventory
    os.umask(0o077)
    root = backup.private_dir(Path('/var/lib/routerforge-server/migration'))
    state = root / 'current.json'
    choice = input('1 Start migration / 2 Resume / 3 Cancel / 0 Back > ' if lang == 'en' else
                   '1 Начать миграцию / 2 Продолжить миграцию / 3 Отменить миграцию / 0 Назад > ')
    def prompt(ru,en):
        return input(en if lang=='en' else ru)
    if choice not in ('1','2','3'):
        return
    with migration_lock(root):
        engine = backup.Engine()
        for prior in backup.runs(engine):
            if prior['operation']=='migration' and prior['state'] not in backup.TERMINAL:
                follow(engine,prior)
        s = json.loads(state.read_text()) if state.exists() else {}
        if choice == '1':
            require(not s or s['phase']=='cancelled', 'Existing operation')
            host = prompt('Адрес исходного сервера (root SSH) > ','Trusted root SSH host > ')
            require(re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9.-]*',host), 'Host')
            s = dict(id=uuid.uuid4().hex,host=host,port=int(prompt('Порт [22] > ','Port [22] > ') or 22),
                     key=prompt('Путь к ключу [пароль или стандартный ключ] > ','Key path [password/default] > '),phase='inventory')
        require(s and s['phase']!='cancelled','No operation')
        job = backup.private_dir(root / s['id'])
        stage = backup.private_dir(job / 'stage')
        print(job)
        if 'names' in s and 'paths' not in s:
            raise ValueError('Legacy operation state requires the matching migration version')

        def phase(value):
            s['phase'] = value
            backup.atomic_json(state,s)
            print(value,flush=True)
            with (job / 'operation.log').open('a') as log:
                print(backup.utc(),value,file=log)

        phase(s['phase'])
        if choice=='3' and s['phase'] in ('inventory','initial'):
            phase('cancelled')
            return
        ssh = ['ssh','-p',str(s['port']),'-o','ControlMaster=auto','-o','ControlPersist=60',
               '-S',str(job / 'ssh')]
        if s['key']:
            ssh.extend(['-i',s['key']])
        peer = 'root@'+s['host']

        def remote(*args):
            return call(*ssh,peer,shlex.join(args))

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
            probe = Path(software_inventory.__file__).read_text()
            src['software'] = json.loads(subprocess.check_output([*ssh,peer,'python3 -B -'],
                text=True,input=probe.split("if __name__==")[0]+'\nprint(json.dumps(scan()))\n'))
            backup.atomic_json(job/'source.json',src)
            backup.atomic_json(job/'target.json',dst)
            paths = discover(src,dst,remote)
            s.update(machine=src['machine'],units=src['apps'],paths=paths)
            print('Source units:',*s['units'])
            print('Paths:',*paths)
            phase('initial')

        require(remote('cat','/etc/machine-id')==s['machine'],'Source changed')
        src,dst = [json.loads((job/(name+'.json')).read_text()) for name in ('source','target')]
        units = s['units']
        enabled = sorted(set(app_units(src['enabled']))-set(app_units(dst['enabled'])))
        original = sorted(set(dst['apps']) & set(units))

        if choice=='3' or s['phase'] in ('undo','restart-source'):
            if prompt('Отбросить изменения на цели и вернуть службы на источник? ROLLBACK > ','Discard target writes and restart source? ROLLBACK > ')!='ROLLBACK':
                return
            if s['phase']!='restart-source':
                if s['phase']!='undo':
                    s['undo_stop']=s['phase'] in ('start','done','publish')
                    phase('undo')
                if s.get('undo_stop'):
                    loaded = [u for u in units if call('systemctl','show','-p','LoadState','--value',u).strip()=='loaded']
                    if src['docker'] and call('systemctl','show','--value','-p','ActiveState','docker').strip()=='active':
                        containers(call,src['docker'],True)
                    control(call,loaded,True,s['id'])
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
            if original and s.get('fenced'):
                call('systemctl','start',*original)
            phase('cancelled')
            return
        if s['phase']=='initial':
            sync(ssh,peer,stage,s['paths'],False)
            phase('prepare')
        if s['phase']=='prepare':
            # Keep newly installed services gated across maintainer scripts and reboots.
            for unit in set(units)-set(dst['apps']):
                guard = UNIT_DIR/(unit+'.d')/('90-rfs-'+s['id']+'.conf')
                guard.parent.mkdir(exist_ok=True)
                guard.write_text('[Unit]\nConditionPathExists=/run/rfs-'+s['id']+'\n')
            call('systemctl','daemon-reload')
            reboot = job/'reboot'
            if reboot.exists() and reboot.read_text()!=os.uname().release:
                reboot.unlink()
            if not reboot.exists():
                dispatch(s)
            if reboot.exists():
                if prompt('Перезагрузить цель и затем продолжить миграцию? REBOOT > ','Reboot target, then resume migration? REBOOT > ')=='REBOOT':
                    call('systemctl','reboot')
                return
            phase('ready')
        if s['phase']=='ready':
            print('Stop:',*units)
            if prompt('Остановить прикладные службы на источнике? STOP > ','Stop application services on source? STOP > ')!='STOP':
                return
            s['fenced']=True
            phase('final')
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
            s['paths'] = discover(src,dst,remote)
            sync(ssh,peer,stage,s['paths'],True)
            phase('publish')
        if s['phase']=='publish':
            dispatch(s)
            s['published']=True
            s['enabled']=[]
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
        report = 'DNS A/AAAA, client endpoints: '+s['host']+' -> '+call('hostname','-I')
        report += '\nOld route: '+src.get('route','')+'\nNew route: '+dst.get('route','')
        report += '\nSource policy rules\n'+src.get('rules','')+'\nTarget policy rules\n'+call('ip','rule')
        report += '\nSource NAT\n'+src.get('nat','')+'\nTarget NAT\n'+call(
            'sh','-c','if command -v iptables-save >/dev/null; then iptables-save -t nat; fi')
        report += '\nSource firewall\n'+src['ufw']+'\nTarget firewall\n'+call(
            'sh','-c','if command -v ufw >/dev/null; then LC_ALL=C ufw status verbose; fi')
        (job/'report.txt').write_text(report)
        print(report)


if __name__=='__main__':
    main(sys.argv[1])
