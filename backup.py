#!/usr/bin/env python3
"""RFS backup engine: local or mounted Restic repositories. No service changes."""
import argparse
import contextlib
import datetime as dt
import fcntl
import getpass
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import uuid
import sqlite3
import socket
import time
import urllib.parse
import signal

ROOT = Path('/var/lib/routerforge-server/backup-engine')
ID = re.compile(r'[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}\Z')
SNAPSHOT = re.compile(r'[0-9a-f]{64}\Z')
EXCLUDED = ('/dev', '/proc', '/sys', '/run', '/tmp', '/var/tmp', '/mnt', '/media', '/lost+found', '/swapfile', '/swap.img')

class Failure(Exception):
    pass

class Cancelled(Failure):
    pass

def need(ok, message):
    if not ok:
        raise Failure(message)

def within(path, root):
    return path == root or root in path.parents

def absolute(value):
    need(isinstance(value, str) and value.startswith('/') and not any(c in value for c in '\n\r\x00*?[]\\'), 'INVALID_PATH')
    p = Path(value)
    need(str(p) == value and p == p.resolve(), 'PATH_MUST_BE_CANONICAL')
    return p

def private_dir(path):
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    st = path.lstat()
    need(stat.S_ISDIR(st.st_mode) and st.st_uid == os.geteuid() and st.st_mode & 0o077 == 0, 'PRIVATE_DIRECTORY_REQUIRED')
    return path

def atomic_json(path, data):
    fd, temp = tempfile.mkstemp(dir=path.parent, prefix='.rfs-')
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
            f.write('\n'); f.flush(); os.fsync(f.fileno())
        os.replace(temp, path)
    finally:
        if os.path.exists(temp): os.unlink(temp)

def utc():
    return dt.datetime.now(dt.timezone.utc).isoformat()

class Engine:
    def __init__(self, root=ROOT, restic=None):
        self.root = private_dir(root)
        self.profiles = private_dir(root / 'profiles')
        self.restores = private_dir(root / 'restores')
        self.jobs = private_dir(root / 'jobs')
        self.tasks = private_dir(root / 'tasks')
        self.runs = private_dir(root / 'runs')
        self.capture = root.with_name(root.name + '-capture')
        self.restic = restic or shutil.which('restic')

    @contextlib.contextmanager
    def lock(self):
        fd = os.open(self.root / 'engine.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            try: fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError: raise Failure('BACKUP_ENGINE_BUSY') from None
            yield
        finally: os.close(fd)

    def profile_path(self, name):
        need(ID.fullmatch(name), 'INVALID_PROFILE_ID')
        return self.profiles / name

    def profile(self, name):
        p = self.profile_path(name)
        need(p.is_dir() and not p.is_symlink(), 'PROFILE_NOT_FOUND')
        with (p / 'profile.json').open(encoding='utf-8') as f: spec = json.load(f)
        need(spec['id'] == name, 'INVALID_PROFILE')
        return spec

    def list_profiles(self):
        return [self.profile(p.name) for p in sorted(self.profiles.iterdir()) if ID.fullmatch(p.name) and (p / 'profile.json').is_file()]

    def destination(self, spec):
        if spec.get('backend', 'local') != 'local':
            return remote_repository(spec['backend'], spec['repository'])
        nas_ensure(self,spec)
        repo = absolute(spec['repository'])
        mount = spec.get('mount')
        if mount:
            mp = absolute(mount)
            need(mp != Path('/') and os.path.ismount(mp) and within(repo, mp) and repo != mp, 'REQUIRED_MOUNT_UNAVAILABLE')
            need(repo.stat().st_dev == mp.stat().st_dev, 'REPOSITORY_MOUNT_CHANGED')
        need(repo.is_dir(), 'REPOSITORY_UNAVAILABLE')
        return repo

    def run(self, spec, *args, capture=False, check=True):
        need(self.restic, 'RESTIC_NOT_INSTALLED: install explicitly with apt install restic')
        repo = self.destination(spec)
        pw = self.profile_path(spec['id']) / 'password'
        st = pw.lstat()
        need(stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid() and st.st_mode & 0o077 == 0, 'INVALID_PASSWORD_FILE')
        # Do not inherit RESTIC_* overrides or shell commands from the environment.
        env = {k:v for k,v in os.environ.items() if not k.startswith(('RESTIC_', 'AWS_', 'SSH_'))}
        env['RESTIC_PASSWORD_FILE'] = str(pw)
        options = []
        if spec.get('backend') == 's3':
            env.update(credentials(self.profile_path(spec['id']) / 'credentials.json'))
            env['AWS_EC2_METADATA_DISABLED'] = 'true'
        elif spec.get('backend') == 'sftp':
            options = ['-o', 'sftp.args=-oBatchMode=yes -oStrictHostKeyChecking=yes']
        cmd = [self.restic, '--repo', str(repo), '--no-cache', *options, *args]
        res = subprocess.run(cmd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE if capture else None, text=True, check=False)
        if check: need(res.returncode == 0, 'RESTIC_EXIT_' + str(res.returncode))
        return res

    def add(self, name, repository, mount, password, initialize, backend='local', secret=None):
        p = self.profile_path(name)
        need(not p.exists(), 'PROFILE_ALREADY_EXISTS')
        if backend != 'local':
            return self.add_remote(name, repository, mount, password, initialize, backend, secret)
        repo = absolute(repository)
        need(repo != Path('/') and not within(repo, self.root) and not within(self.root, repo) and not within(repo, self.capture) and not within(self.capture, repo), 'INVALID_REPOSITORY_LOCATION')
        for old in self.list_profiles():
            if old.get('backend', 'local') != 'local': continue
            r = absolute(old['repository'])
            need(not within(repo, r) and not within(r, repo), 'OVERLAPPING_REPOSITORIES')
        need(mount or not any(within(repo, Path(x)) for x in ('/mnt', '/media')), 'MOUNT_REQUIRED_FOR_NAS_PATH')
        spec = {'id': name, 'repository': str(repo), 'mount': str(absolute(mount)) if mount else None}
        if mount:
            mp = absolute(mount)
            need(mp != Path('/') and os.path.ismount(mp) and within(repo, mp) and repo != mp, 'REQUIRED_MOUNT_UNAVAILABLE')
        need(repo.is_dir(), 'CREATE_REPOSITORY_DIRECTORY_FIRST')
        need(password and '\n' not in password and '\r' not in password, 'INVALID_PASSWORD')
        if initialize: need(not any(repo.iterdir()), 'INIT_REQUIRES_EMPTY_DIRECTORY')
        private_dir(p)
        try:
            fd = os.open(p / 'password', os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            with os.fdopen(fd, 'w', encoding='utf-8') as f: f.write(password + '\n')
            self.run(spec, 'init' if initialize else 'snapshots', *([] if initialize else ['--json']), capture=True)
            atomic_json(p / 'profile.json', spec)
        except BaseException:
            # Never remove repository contents, including a partially initialized repo.
            (p / 'password').unlink(missing_ok=True)
            p.rmdir()
            raise
        return spec

    def add_remote(self, name, repository, mount, password, initialize, backend, secret):
        need(mount is None, 'REMOTE_MOUNT_NOT_SUPPORTED')
        repo = remote_repository(backend, repository)
        need(not any(x['repository'] == repo for x in self.list_profiles()), 'REPOSITORY_ALREADY_REGISTERED')
        need(password and '\n' not in password and '\r' not in password, 'INVALID_PASSWORD')
        need((backend == 's3') == (secret is not None), 'S3_CREDENTIALS_REQUIRED')
        data = credentials(secret) if secret else None
        p = private_dir(self.profile_path(name))
        spec = {'id': name, 'repository': repo, 'backend': backend, 'mount': None}
        try:
            fd = os.open(p / 'password', os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            with os.fdopen(fd, 'w', encoding='utf-8') as f: f.write(password + '\n')
            if data is not None: atomic_json(p / 'credentials.json', data)
            self.run(spec, 'init' if initialize else 'snapshots', *([] if initialize else ['--json']), capture=True)
            atomic_json(p / 'profile.json', spec)
        except BaseException:
            (p / 'credentials.json').unlink(missing_ok=True)
            (p / 'password').unlink(missing_ok=True)
            p.rmdir()
            raise
        return spec

    def busy(self):
        try:
            with self.lock(): return False
        except Failure: return True

    def plan(self, mode, paths):
        excludes = [Path(p) for p in EXCLUDED] + [self.root, self.capture]
        for profile in self.list_profiles():
            if profile.get('backend','local')=='local':
                repo=absolute(profile['repository']); excludes.append(repo)
                if profile.get('mount'): excludes.append(repo.with_name(repo.name+'.routerforge-rff'))
        if mode == 'system':
            need(not paths, 'SYSTEM_MODE_TAKES_NO_PATHS')
            sources = [Path('/')]
        elif mode == 'config':
            need(not paths, 'CONFIG_MODE_TAKES_NO_PATHS')
            sources = [Path('/etc')]
        else:
            need(mode == 'files' and paths, 'SELECT_SOURCE_PATHS')
            sources = [absolute(p) for p in paths]
            need(all(source != Path('/') for source in sources), 'USE_SYSTEM_MODE_FOR_ROOT')
        for source in sources:
            need(not any(within(source, x) for x in excludes), 'EXCLUDED_SOURCE')
        need(all(p.exists() for p in sources), 'SOURCE_NOT_FOUND')
        return {'mode': mode, 'sources': [str(p) for p in sources], 'excludes': sorted({str(p) for p in excludes}), 'consistency': 'live-filesystem', 'one_file_system': True}

    @contextlib.contextmanager
    def job(self, kind, profile):
        ident = uuid.uuid4().hex
        file = self.jobs / (ident + '.json')
        data = {'id': ident, 'kind': kind, 'profile': profile, 'state': 'running', 'started': utc()}
        atomic_json(file, data)
        print('JOB: ' + ident, flush=True)
        try:
            yield data
            data['state'] = 'success'
        except BaseException as e:
            data['state'] = 'cancelled' if isinstance(e,Cancelled) else 'failed'; data['error'] = str(e) if isinstance(e, Failure) else type(e).__name__
            raise
        finally:
            data['finished'] = utc(); atomic_json(file, data)

    def backup(self, spec, mode, paths, plan=None, task_tag=None):
        plan = plan or self.plan(mode, paths)
        with self.job('backup', spec['id']) as data:
            data['plan'] = plan
            args = ['backup', '--json', '--one-file-system', '--tag', 'rfs-' + mode, '--tag', 'rfs-job-' + data['id']]
            for p in plan['excludes']: args.extend(['--exclude', p])
            print('PHASE: RESTIC BACKUP',flush=True)
            self.run(spec, *args, '--', *plan['sources'])
            # A partial backup (restic exit 3) is a failure, never a successful job.
            found = json.loads(self.run(spec, 'snapshots', '--tag', 'rfs-job-' + data['id'], '--json', capture=True).stdout)
            need(isinstance(found, list) and len(found) == 1 and SNAPSHOT.fullmatch(found[0]['id']), 'SNAPSHOT_NOT_VERIFIED')
            if task_tag:
                # Exit 3 can leave a partial snapshot. Only successful snapshots get the retention tag.
                print('PHASE: COMMIT SUCCESSFUL SNAPSHOT',flush=True)
                self.run(spec,'tag','--add',task_tag,found[0]['id'])
                found = json.loads(self.run(spec,'snapshots','--tag','rfs-job-'+data['id'],'--json',capture=True).stdout)
                need(isinstance(found,list) and len(found)==1 and SNAPSHOT.fullmatch(found[0]['id']) and task_tag in found[0].get('tags',[]),'TASK_SNAPSHOT_NOT_VERIFIED')
            data['snapshot'] = found[0]['id']
            print('SNAPSHOT: ' + data['snapshot'], flush=True)
            return data['snapshot']

    def restore(self, spec, snapshot):
        need(SNAPSHOT.fullmatch(snapshot), 'EXACT_FULL_SNAPSHOT_ID_REQUIRED')
        with self.job('restore', spec['id']) as data:
            target = private_dir(self.restores / data['id'])
            data['target'] = str(target); data['snapshot'] = snapshot
            self.run(spec, 'restore', snapshot, '--target', str(target), '--verify')
            print('RESTORED_TO: ' + str(target), flush=True)
            return str(target)

    def check(self, spec):
        with self.job('check', spec['id']): self.run(spec, 'check', '--read-data')

    def history(self):
        records = []; active = self.busy()
        for path in self.jobs.glob('*.json'):
            with path.open(encoding='utf-8') as f: rec = json.load(f)
            if rec['state'] == 'running' and not active: rec['state'] = 'interrupted'
            records.append(rec)
        return sorted(records, key=lambda x:x['started'], reverse=True)[:100]

# W4.9B: bounded task definitions, explicit remote credentials and systemd jobs.
APP = '/opt/routerforge-server/backup.py'
RUN_ID = re.compile(r'[0-9a-f]{32}\Z')
DB = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,62}\Z')
INTERVAL = {'hourly': 3600, 'daily': 86400, 'weekly': 604800}
TERMINAL = {'success', 'failed', 'cancelled', 'interrupted'}


def remote_repository(backend, value):
    need(isinstance(value, str) and len(value) <= 512 and not any(c.isspace() or ord(c)<32 for c in value), 'INVALID_REMOTE_REPOSITORY')
    if backend == 'sftp':
        # Host is a root-configured SSH alias; never accept arbitrary SSH options.
        need(re.fullmatch(r'sftp:[A-Za-z0-9][A-Za-z0-9.-]{0,127}:/[A-Za-z0-9_./-]+', value), 'INVALID_SFTP_REPOSITORY')
        path = value.split(':', 2)[2]
        need('//' not in path and Path(path).as_posix() == path and '..' not in Path(path).parts and path != '/', 'INVALID_SFTP_PATH')
    elif backend == 's3':
        need(value.startswith('s3:https://'), 'S3_HTTPS_REQUIRED')
        u = urllib.parse.urlsplit(value[3:])
        need(u.scheme == 'https' and u.hostname and not u.username and not u.password and not u.query and not u.fragment, 'INVALID_S3_ENDPOINT')
        need(re.fullmatch(r'[A-Za-z0-9.-]+(?::[0-9]{1,5})?', u.netloc) and (u.port is None or 0 < u.port < 65536), 'INVALID_S3_ENDPOINT')
        need(re.fullmatch(r'/[A-Za-z0-9_./-]+', u.path) and '//' not in u.path and Path(u.path).as_posix() == u.path and '..' not in Path(u.path).parts, 'INVALID_S3_BUCKET_PATH')
    else: raise Failure('INVALID_BACKEND')
    return value


def read_json(path, limit=65536, private=False):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as f:
        st = os.fstat(f.fileno())
        need(stat.S_ISREG(st.st_mode) and st.st_size <= limit, 'INVALID_JSON_FILE')
        if private: need(st.st_uid == os.geteuid() and st.st_mode & 0o077 == 0, 'PRIVATE_FILE_REQUIRED')
        data = f.read(limit + 1)
    need(len(data) <= limit, 'JSON_SIZE_LIMIT')
    return json.loads(data, object_pairs_hook=unique_pairs)


def unique_pairs(pairs):
    data={}
    for key,value in pairs:
        need(key not in data,'DUPLICATE_JSON_FIELD'); data[key]=value
    return data


def credentials(path):
    data = read_json(path, 16384, private=True)
    required = {'AWS_ACCESS_KEY_ID', 'AWS_SECRET_ACCESS_KEY'}
    optional = {'AWS_SESSION_TOKEN', 'AWS_DEFAULT_REGION', 'AWS_REGION'}
    need(isinstance(data, dict) and required <= set(data) <= required | optional, 'INVALID_S3_CREDENTIALS')
    need(all(isinstance(v, str) and 0 < len(v) <= 4096 and not any(c in v for c in '\n\r\x00') for v in data.values()), 'INVALID_S3_CREDENTIALS')
    return data


def task_path(e, name):
    need(isinstance(name, str) and ID.fullmatch(name), 'INVALID_TASK_ID')
    return e.tasks / (name + '.json')


def task_get(e, name):
    p = task_path(e, name)
    need(p.is_file(), 'TASK_NOT_FOUND')
    t = read_json(p, private=True)
    need(t['id'] == name and RUN_ID.fullmatch(t['identity']), 'INVALID_TASK_STATE')
    return t


def tasks(e):
    return [task_get(e, p.stem) for p in sorted(e.tasks.glob('*.json'))]


def string_list(value, limit=64):
    need(isinstance(value, list) and len(value) <= limit and all(isinstance(x, str) and len(x) <= 1024 for x in value) and len(set(value)) == len(value), 'INVALID_TASK_LIST')
    return value


def task_save(e, raw):
    keys = {'id','profile','mode','paths','sqlite','postgresql','mysql','schedule','retention'}
    need(isinstance(raw, dict) and {'id','profile','mode'} <= set(raw) <= keys, 'INVALID_TASK_FIELDS')
    name = raw['id']; p = task_path(e, name)
    need(isinstance(raw['profile'], str), 'INVALID_PROFILE_ID')
    spec = e.profile(raw['profile']); e.destination(spec)
    mode = raw['mode']; need(mode in ('files','config','system','applications'), 'INVALID_TASK_MODE')
    paths = string_list(raw.get('paths', [])); dbs = string_list(raw.get('sqlite', []), 32)
    pg = string_list(raw.get('postgresql', []), 32); my = string_list(raw.get('mysql', []), 32)
    need(all(DB.fullmatch(x) for x in pg + my), 'INVALID_DATABASE_NAME')
    if mode == 'config': need(not paths, 'CONFIG_MODE_TAKES_NO_PATHS')
    if mode == 'system':
        for path in paths: need(absolute(path) != Path('/') and os.path.ismount(path), 'EXTRA_SYSTEM_SOURCE_MUST_BE_MOUNT')
    if mode in ('files','applications'): need(paths or dbs or pg or my, 'EMPTY_TASK')
    for path in paths + dbs: e.plan('files', [path])
    for path in dbs: need(absolute(path).is_file(), 'SQLITE_SOURCE_NOT_FILE')
    schedule = raw.get('schedule', 'manual'); need(schedule in ('manual', *INTERVAL), 'INVALID_SCHEDULE')
    retention = raw.get('retention', {'last': 1})
    need(isinstance(retention, dict) and set(retention) <= {'last','hourly','daily','weekly','monthly'} and type(retention.get('last')) is int and retention['last'] >= 1 and all(type(v) is int and 0 <= v <= 10000 for v in retention.values()), 'INVALID_RETENTION')
    old = task_get(e, name) if p.exists() else None
    # Changing source or repository creates a fresh retention namespace.
    result = {'id':name,'profile':raw['profile'],'mode':mode,'paths':paths,'sqlite':dbs,'postgresql':pg,'mysql':my,'schedule':schedule,'retention':retention}
    selection = ('profile','mode','paths','sqlite','postgresql','mysql')
    same = old and all(old.get(k) == result[k] for k in selection)
    result['identity'] = old['identity'] if same else uuid.uuid4().hex
    result['schedule_since'] = old['schedule_since'] if same and old['schedule'] == schedule else time.time()
    atomic_json(p, result)
    return result


def sqlite_copy(source, target):
    need(absolute(source).is_file(), 'SQLITE_SOURCE_NOT_FILE')
    deadline = time.monotonic() + 1800
    def progress(status, remaining, total):
        need(time.monotonic() < deadline, 'SQLITE_BACKUP_TIMEOUT')
    with contextlib.closing(sqlite3.connect(Path(source).as_uri() + '?mode=ro', uri=True, timeout=5)) as src:
        with contextlib.closing(sqlite3.connect(target)) as dst:
            src.backup(dst, pages=256, progress=progress, sleep=0.1)
            need(dst.execute('PRAGMA quick_check').fetchall() == [('ok',)], 'SQLITE_INTEGRITY_FAILED')


def dump_database(kind, name, target):
    need(DB.fullmatch(name), 'INVALID_DATABASE_NAME')
    # Use local authentication configured by the administrator. Never place passwords in argv.
    if kind == 'postgresql':
        cmd = ['/usr/sbin/runuser','-u','postgres','--','/usr/bin/pg_dump','--no-password','--format=custom','--dbname',name]
    else:
        exe = shutil.which('mysqldump') or shutil.which('mariadb-dump')
        need(exe, 'MYSQL_DUMP_NOT_INSTALLED')
        cmd = [exe,'--single-transaction','--quick','--routines','--events','--triggers','--databases','--',name]
    env = {'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','HOME':'/root','LC_ALL':'C.UTF-8'}
    if kind == 'postgresql': env['HOME']='/var/lib/postgresql'
    with target.open('wb') as out:
        r = subprocess.run(cmd, stdout=out, stdin=subprocess.DEVNULL, env=env, timeout=3600)
    need(r.returncode == 0 and target.stat().st_size > 0, 'DATABASE_DUMP_FAILED_' + kind)


def system_inventory():
    commands = {
        'disks': ['lsblk','-J','-o','NAME,PATH,SIZE,TYPE,FSTYPE,UUID,PARTUUID,MOUNTPOINTS'],
        'mounts': ['findmnt','-J','-o','TARGET,SOURCE,FSTYPE'],
        'packages': ['dpkg-query','-W','-f=${binary:Package}\\t${Version}\\n'],
        'units': ['systemctl','list-unit-files','--no-pager','--no-legend','--type=service'],
        'manual_packages': ['apt-mark','showmanual'],
    }
    result = {'host': socket.gethostname(), 'captured_at': utc(), 'commands': {}, 'os_release': Path('/etc/os-release').read_text() if Path('/etc/os-release').is_file() else ''}
    for key, argv in commands.items():
        try:
            r = subprocess.run(argv, capture_output=True, text=True, timeout=20, stdin=subprocess.DEVNULL)
            result['commands'][key] = {'ok':r.returncode == 0 and len(r.stdout) <= 4*1024*1024, 'output':r.stdout[:4*1024*1024] if r.returncode == 0 else '', 'exit':r.returncode}
        except (OSError, subprocess.SubprocessError): result['commands'][key] = {'ok':False,'output':''}
    result['docker']=docker_inventory()
    return result


def docker_inventory():
    exe=shutil.which('docker')
    if not exe or not Path('/var/run/docker.sock').exists(): return {'available':False}
    def call(*args):
        try:
            r=subprocess.run([exe,'--host','unix:///var/run/docker.sock',*args],capture_output=True,text=True,timeout=15,stdin=subprocess.DEVNULL)
            if r.returncode==0 and len(r.stdout)<=1024*1024: return r.stdout.splitlines()
        except (OSError,subprocess.SubprocessError): pass
        return None
    fmt='{{.Names}}\t{{.Image}}\t{{.Status}}\t{{.Label "com.docker.compose.project"}}\t{{.Label "com.docker.compose.project.config_files"}}'
    raw=call('ps','-a','--format',fmt); names=call('volume','ls','-q')
    if raw is None or names is None: return {'available':False,'error':'DOCKER_INVENTORY_UNAVAILABLE'}
    containers=[]
    for line in raw[:128]:
        fields=line.split('\t')
        if len(fields)==5: containers.append(dict(zip(('name','image','status','compose_project','compose_files'),fields)))
    volumes=[]
    valid=[name for name in names[:128] if re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}',name)]
    volume_ok=True
    if valid:
        rows=call('volume','inspect','--format','{{.Name}}\t{{.Driver}}\t{{.Mountpoint}}',*valid)
        volume_ok=rows is not None
        for line in rows or []:
            fields=line.split('\t')
            if len(fields)==3: volumes.append(dict(zip(('name','driver','mountpoint'),fields)))
    return {'available':True,'containers':containers,'volumes':volumes,'volume_inspection_ok':volume_ok,'truncated':len(raw)>128 or len(names)>128,'consistency':'live-files-only; database dumps are separate'}


def application_inventory():
    candidates = {'nginx':['/etc/nginx','/var/www'], 'docker':['/etc/docker','/var/lib/docker/volumes'], 'postgresql':['/etc/postgresql'], 'mysql':['/etc/mysql'], 'routerforge-server':['/opt/routerforge-server','/etc/routerforge-server'], 'hermes':['/home/hermes/.hermes'], 'x-ui':['/etc/x-ui','/usr/local/x-ui']}
    result=[{'id':k,'paths':[p for p in paths if Path(p).exists()]} for k,paths in candidates.items() if any(Path(p).exists() for p in paths)]
    docker=docker_inventory()
    if docker.get('available'):
        row=next((x for x in result if x['id']=='docker'),None)
        if row is None: row={'id':'docker','paths':[]}; result.append(row)
        row['inventory']=docker
    return result


def task_backup(e, t):
    spec = e.profile(t['profile']); e.destination(spec)
    mode = t['mode']; paths = t['paths']
    if mode in ('config','system'):
        plan = e.plan(mode, [])
        if mode == 'system':
            for path in paths:
                need(os.path.ismount(path), 'SYSTEM_MOUNT_UNAVAILABLE')
                plan['sources'] += e.plan('files',[path])['sources']
    elif paths: plan = e.plan('files', paths)
    else:
        # Derive the same exclusion set even for a DB-only backup.
        plan = e.plan('system', []); plan['sources'] = []
    plan['mode'] = mode
    for source in t['sqlite']: e.plan('files',[source])
    capture_needed = mode == 'system' or bool(t['sqlite'] or t['postgresql'] or t['mysql'])
    if not capture_needed: return e.backup(spec, mode, paths, plan, 'rfs-task-' + t['identity'])
    private_dir(e.capture)
    stage = e.capture / t['identity']
    if stage.exists() or stage.is_symlink():
        private_dir(stage); shutil.rmtree(stage)
    private_dir(stage)
    try:
        manifest = {'task':t['id'],'created_at':utc(),'databases':[], 'consistency':'per-database; other files live', 'restore_note':'Use logical database dumps, not live physical database files. MySQL transaction consistency requires transactional tables and no concurrent DDL.'}
        if mode == 'system':
            print('PHASE: SYSTEM INVENTORY',flush=True)
            atomic_json(stage/'system-inventory.json', system_inventory())
            atomic_json(stage/'backup-config.json', {'profiles':e.list_profiles(),'tasks':tasks(e)})
        for i, source in enumerate(t['sqlite']):
            print('PHASE: SQLITE CAPTURE %d/%d' % (i+1,len(t['sqlite'])),flush=True)
            name = 'sqlite-%03d.db' % i; sqlite_copy(source,stage/name)
            manifest['databases'].append({'type':'sqlite','source':source,'file':name})
            plan['excludes'].extend(source + suffix for suffix in ('','-wal','-shm','-journal'))
        for kind in ('postgresql','mysql'):
            for i, db in enumerate(t[kind]):
                name = '%s-%03d.%s' % (kind,i,'dump' if kind=='postgresql' else 'sql')
                print('PHASE: %s CAPTURE %d/%d' % (kind.upper(),i+1,len(t[kind])),flush=True)
                dump_database(kind,db,stage/name)
                manifest['databases'].append({'type':kind,'database':db,'file':name})
        atomic_json(stage/'manifest.json',manifest)
        plan['excludes'].remove(str(e.capture))
        # Only the current private staging directory can be captured. Credentials remain under e.root.
        plan['excludes'].extend(str(p) for p in e.capture.iterdir() if p != stage)
        plan['sources'].append(str(stage)); plan['excludes'] = sorted(set(plan['excludes']))
        plan['consistency'] = manifest['consistency']
        return e.backup(spec, mode, paths, plan, 'rfs-task-' + t['identity'])
    finally: shutil.rmtree(stage)


def retention(e, t, apply=False, capture=False):
    spec = e.profile(t['profile'])
    args = ['forget','--tag','rfs-task-'+t['identity'],'--host',socket.gethostname(),'--group-by','host,paths']
    for k,v in sorted(t['retention'].items()):
        if v: args += ['--keep-'+k,str(v)]
    if not apply: args.append('--dry-run')
    # No prune, no automatic deletion. Only explicitly tagged snapshots of this task/host.
    return e.run(spec,*args, capture=True).stdout if capture else e.run(spec,*args)


def unit_name(ident):
    need(isinstance(ident,str) and RUN_ID.fullmatch(ident), 'INVALID_RUN_ID')
    return 'rfs-backup-' + ident + '.service'


def run_path(e, ident):
    unit_name(ident); return e.runs / (ident+'.json')


def run_get(e, ident):
    p = run_path(e,ident); need(p.is_file(),'RUN_NOT_FOUND')
    return read_json(p,private=True)


def unit_active(ident):
    r = subprocess.run(['/usr/bin/systemctl','show',unit_name(ident),'--property=ActiveState','--value'],capture_output=True,text=True,timeout=10)
    need(r.returncode == 0 or r.stdout.strip() == 'inactive', 'SYSTEMD_STATUS_UNAVAILABLE')
    return r.stdout.strip() in ('activating','active','reloading','deactivating')


def run_status(e, ident, log=False):
    r = run_get(e,ident)
    if r['state'] not in TERMINAL and time.time()-r['created_epoch'] > 30 and not unit_active(ident):
        r['state']='interrupted'
        if r['operation']=='portable-export': (e.runs/(ident+'.rff-key')).unlink(missing_ok=True)
    if log:
        path=e.runs/(ident+'.log')
        if path.is_file():
            with path.open('rb') as f:
                f.seek(max(0,path.stat().st_size-16384)); r['log_tail']=f.read(16384).decode('utf-8','replace')
        else: r['log_tail']=''
        for line in reversed(r['log_tail'].replace('\r','\n').splitlines()):
            try: event=json.loads(line)
            except ValueError: continue
            if isinstance(event,dict) and event.get('message_type') in ('status','summary'):
                r['progress']={k:event[k] for k in ('message_type','percent_done','total_files','files_done','total_bytes','bytes_done','seconds_elapsed','seconds_remaining','snapshot_id') if k in event}; break
    return r


def runs(e):
    data = [run_get(e,p.stem) for p in e.runs.glob('*.json') if RUN_ID.fullmatch(p.stem)]
    return sorted(data,key=lambda x:x['created_epoch'],reverse=True)


def start(e, operation, name, snapshot=None, scheduled=False, portable=None):
    need(operation in ('backup','check','restore','portable-export'), 'INVALID_OPERATION')
    with e.lock():
        for r in runs(e):
            if r['state'] not in TERMINAL:
                need(run_status(e,r['id'])['state'] in TERMINAL, 'BACKUP_ENGINE_BUSY')
        t = task_get(e,name) if operation=='backup' else None
        profile = t['profile'] if t else name
        spec = e.profile(profile); e.destination(spec)
        need(e.restic, 'RESTIC_NOT_INSTALLED')
        if operation in ('restore','portable-export'): need(isinstance(snapshot,str) and SNAPSHOT.fullmatch(snapshot),'EXACT_FULL_SNAPSHOT_ID_REQUIRED')
        if operation=='portable-export':
            need(isinstance(portable,dict),'RFF_EXPORT_REQUEST_REQUIRED')
            storage=portable['storage']; compression=portable['compression']; key=portable['key']
            rff_validate_export(name,snapshot,compression,key,storage)
            rff_dependencies(); rff_catalog(e,storage,create=True)
        ident=uuid.uuid4().hex
        data={'id':ident,'operation':operation,'profile':profile,'task':t,'snapshot':snapshot,'scheduled':scheduled,'state':'queued','created_epoch':time.time(),'created':utc()}
        file=run_path(e,ident); log=e.runs/(ident+'.log')
        fd=os.open(log,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600); os.close(fd)
        secret=e.runs/(ident+'.rff-key')
        try:
            if operation=='portable-export':
                data.update(storage=storage,compression=compression,encrypted=key is not None)
                if key is not None:
                    # Only the private worker consumes this file. Never put the key in run JSON or logs.
                    fd=os.open(secret,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
                    with os.fdopen(fd,'w',encoding='ascii') as f: f.write(key)
            atomic_json(file,data)
            subprocess.run(['/usr/bin/systemd-run','--quiet','--unit='+unit_name(ident),'--property=Type=exec','--property=KillMode=control-group','--property=TimeoutStopSec=30s','--property=StandardOutput=append:'+str(log),'--property=StandardError=append:'+str(log),'/usr/bin/python3','-B',APP,'execute',ident],check=True,timeout=20,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
        except BaseException:
            secret.unlink(missing_ok=True)
            data['state']='failed'; data['error']='WORKER_START_FAILED'; atomic_json(file,data); raise
        return data


def execute(e, ident):
    # systemd-run returns after exec, then the launching process releases the engine lock.
    deadline=time.monotonic()+30
    while True:
        try:
            with e.lock():
                data=run_get(e,ident); need(data['state']=='queued','RUN_NOT_QUEUED')
                data['state']='running'; data['started']=utc(); atomic_json(run_path(e,ident),data)
                try:
                    if data['operation']=='backup': data['result_snapshot']=task_backup(e,data['task'])
                    elif data['operation']=='check': e.check(e.profile(data['profile']))
                    elif data['operation']=='restore': data['result_target']=e.restore(e.profile(data['profile']),data['snapshot'])
                    elif data['operation']=='portable-export':
                        secret=e.runs/(ident+'.rff-key')
                        try: key=secret.read_text(encoding='ascii') if data['encrypted'] else None
                        finally: secret.unlink(missing_ok=True)
                        result=rff_export(e,data['profile'],data['snapshot'],data['compression'],key,data['encrypted'],data['storage'],locked=True)
                        data['result_archive']=result['id']
                    else: raise Failure('INVALID_OPERATION')
                    data['state']='success'
                except BaseException as exc:
                    data['state']='cancelled' if isinstance(exc,Cancelled) else 'failed'; data['error']=str(exc) if isinstance(exc,(Failure,RFFError)) else type(exc).__name__; raise
                finally:
                    if data['operation']=='portable-export': (e.runs/(ident+'.rff-key')).unlink(missing_ok=True)
                    data['finished']=utc(); atomic_json(run_path(e,ident),data)
                return
        except Failure as exc:
            if str(exc) != 'BACKUP_ENGINE_BUSY' or time.monotonic() >= deadline: raise
            time.sleep(.2)


def cancel(e, ident):
    data=run_get(e,ident)
    need(data['state'] not in TERMINAL,'RUN_ALREADY_FINISHED')
    need(unit_active(ident),'RUN_NOT_ACTIVE')
    subprocess.run(['/usr/bin/systemctl','stop',unit_name(ident)],check=True,timeout=45,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
    data=run_get(e,ident)
    if data['operation']=='portable-export': (e.runs/(ident+'.rff-key')).unlink(missing_ok=True)
    if data['state'] not in TERMINAL:
        data['state']='cancelled'; data['finished']=utc(); atomic_json(run_path(e,ident),data)
    return data


def tick(e):
    if e.busy(): return {'state':'busy'}
    history=runs(e); now=time.time()
    for t in tasks(e):
        if t['schedule']=='manual': continue
        last=max([t['schedule_since']]+[r['created_epoch'] for r in history if r['scheduled'] and r['task'] and r['task']['identity']==t['identity']])
        if now-last>=INTERVAL[t['schedule']]: return start(e,'backup',t['id'],scheduled=True)
    return {'state':'idle'}


def scheduler(enable):
    base=Path('/etc/systemd/system'); service=base/'rfs-backup-scheduler.service'; timer=base/'rfs-backup-scheduler.timer'
    files={service:'[Unit]\nDescription=RouterForge Server backup scheduler\n[Service]\nType=oneshot\nExecStart=/usr/bin/python3 -B '+APP+' tick\n',timer:'[Unit]\nDescription=RouterForge Server backup scheduler timer\n[Timer]\nOnCalendar=*-*-* *:*:00\nPersistent=true\n[Install]\nWantedBy=timers.target\n'}
    if enable:
        need(Path(APP).is_file(),'INSTALL_RFS_FIRST')
        for p,body in files.items():
            if p.exists() or p.is_symlink(): need(not p.is_symlink() and p.read_text()==body,'SCHEDULER_UNIT_CONFLICT')
        for p,body in files.items():
            if not p.exists():
                fd=os.open(p,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o644)
                with os.fdopen(fd,'w') as f: f.write(body)
        subprocess.run(['/usr/bin/systemctl','daemon-reload'],check=True,timeout=30)
        subprocess.run(['/usr/bin/systemctl','enable','--now',timer.name],check=True,timeout=30)
    else:
        need(timer.is_file() and not timer.is_symlink() and timer.read_text()==files[timer],'SCHEDULER_NOT_OWNED')
        subprocess.run(['/usr/bin/systemctl','disable','--now',timer.name],check=True,timeout=30)
    return {'enabled':enable}


# W4.11 managed NAS. All network storage is mounted on the server, not the router.
NAS_MOUNTS = Path('/mnt/routerforge-server')
NAS_HOST = r'[A-Za-z0-9][A-Za-z0-9.-]{0,252}'
NAS_PART = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}\Z')


def nas_validate(spec):
    backend=spec['backend']; source=spec['repository']; folder=spec['mount']; secret=spec['credentials']
    need(backend in ('smb','nfs') and isinstance(source,str) and isinstance(folder,str), 'NAS_SPEC_INVALID')
    # No mount flags, traversal, credentials or shell syntax in the source.
    if backend=='smb':
        need(re.fullmatch(r'//'+NAS_HOST+r'/[A-Za-z0-9_$][A-Za-z0-9_.$-]{0,127}',source) is not None,'NAS_SMB_SOURCE_INVALID')
        need(isinstance(secret,dict) and set(secret)=={'username','password','domain'},'NAS_SMB_CREDENTIALS_REQUIRED')
        for k,v in secret.items():
            need(isinstance(v,str) and len(v)<=1024 and all(ord(c)>=32 and ord(c)!=127 for c in v),'NAS_CREDENTIAL_INVALID')
        need(bool(secret['username']) and bool(secret['password']),'NAS_SMB_CREDENTIALS_REQUIRED')
        need(not any(c in secret['username']+secret['domain'] for c in '\\,='),'NAS_CREDENTIAL_INVALID')
    else:
        need(re.fullmatch(NAS_HOST+r':/(?:[A-Za-z0-9_.-]+/)*[A-Za-z0-9_.-]+',source) is not None and not any(p in ('.','..') for p in source.split('/')),'NAS_NFS_SOURCE_INVALID')
        need(secret is None,'NAS_NFS_CREDENTIALS_UNSUPPORTED')
    need(0<len(folder)<=384 and all(NAS_PART.fullmatch(x) and x not in ('.','..') for x in folder.split('/')),'NAS_FOLDER_INVALID')
    return {'backend':backend,'source':source,'folder':folder}


def nas_state(e,name):
    need(ID.fullmatch(name) is not None,'INVALID_PROFILE_ID')
    return e.root/'nas'/name


def nas_mount_info(target):
    # /proc mountinfo identifies the exact mountpoint and filesystem source,
    # even when an unrelated local filesystem exists at its old path.
    def decode(v):return re.sub(r'\\([0-7]{3})',lambda m:chr(int(m.group(1),8)),v)
    found=[]
    for line in Path('/proc/self/mountinfo').read_text(encoding='utf-8').splitlines():
        left,sep,right=line.partition(' - ')
        if not sep:continue
        l=left.split();r=right.split()
        if len(l)>=6 and len(r)>=3 and decode(l[4])==str(target):found.append((r[0],decode(r[1])))
    need(len(found)<=1,'NAS_STACKED_MOUNT')
    return found[0] if found else None


def nas_mount(e,name,record):
    state=nas_state(e,name); target=NAS_MOUNTS/name
    backend=record['backend']; source=record['source']
    expected_type=('cifs','smb3') if backend=='smb' else ('nfs','nfs4')
    private_dir(NAS_MOUNTS)
    current=nas_mount_info(target)
    if current:
        need(current[0] in expected_type and current[1]==source,'NAS_MOUNT_IDENTITY_CHANGED')
        return target
    private_dir(target)
    need(not any(target.iterdir()),'NAS_MOUNTPOINT_NOT_EMPTY')
    helper='/usr/sbin/mount.cifs' if backend=='smb' else '/usr/sbin/mount.nfs'
    need(Path(helper).is_file(),'NAS_DEPENDENCY_MISSING: install NAS support in RFS')
    opts='nosuid,nodev,noexec'
    if backend=='smb':
        pw=state/'smb.credentials'; st=pw.lstat()
        need(stat.S_ISREG(st.st_mode) and st.st_uid==os.geteuid() and st.st_mode&0o077==0,'NAS_CREDENTIAL_FILE_INVALID')
        opts+=',vers=3.0,credentials='+str(pw)
    else: opts+=',vers=4,proto=tcp'
    result=subprocess.run(['/usr/bin/mount','-t','cifs' if backend=='smb' else 'nfs','-o',opts,'--',source,str(target)],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=40)
    need(result.returncode==0,'NAS_MOUNT_FAILED')
    current=nas_mount_info(target)
    need(current is not None and current[0] in expected_type and current[1]==source,'NAS_MOUNT_IDENTITY_CHANGED')
    return target


def nas_ensure(e,spec):
    state=nas_state(e,spec['id']); file=state/'mount.json'
    if not file.exists():
        need(not spec.get('nas'),'NAS_PROFILE_STATE_MISSING'); return
    record=read_json(file,private=True)
    # Only the exact registered local path may use a managed mount.
    target=NAS_MOUNTS/spec['id']; repo=target/record['folder']
    need(spec.get('mount')==str(target) and spec['repository']==str(repo),'NAS_PROFILE_MISMATCH')
    nas_mount(e,spec['id'],record)


def nas_add(e,spec):
    name=spec['id']; record=nas_validate(spec); target=NAS_MOUNTS/name
    need(not e.profile_path(name).exists(),'PROFILE_ALREADY_EXISTS')
    state=nas_state(e,name); private_dir(state.parent)
    # A previous interrupted operation is explicit, never overwritten silently.
    need(not state.exists() and nas_mount_info(target) is None,'NAS_PROFILE_ALREADY_EXISTS_OR_PENDING')
    private_dir(state)
    atomic_json(state/'mount.json',record)
    if record['backend']=='smb':
        c=spec['credentials']; fd=os.open(state/'smb.credentials',os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,'w',encoding='utf-8') as f:
            f.write('username='+c['username']+'\npassword='+c['password']+'\n')
            if c['domain']:f.write('domain='+c['domain']+'\n')
    try:
        nas_mount(e,name,record)
        repo=target/record['folder']
        need(repo.resolve()==repo,'NAS_REPOSITORY_SYMLINK')
        if spec['initialize']:repo.mkdir(parents=True,exist_ok=True)
        need(repo.is_dir(),'NAS_REPOSITORY_NOT_FOUND')
        result=e.add(name,str(repo),str(target),spec['password'],spec['initialize'])
        # The existing local profile works unchanged. The mount record is authoritative.
        result['nas']=record;atomic_json(e.profile_path(name)/'profile.json',result)
        return result
    except BaseException:
        # Never delete files on NAS; keep the mount record if any mount survives.
        if not e.profile_path(name).exists():
            info=nas_mount_info(target)
            types=('cifs','smb3') if record['backend']=='smb' else ('nfs','nfs4')
            if info and info[0] in types and info[1]==record['source']:
                # Normal unmount only, never force or lazy. Remote files are untouched.
                try:subprocess.run(['/usr/bin/umount','--',str(target)],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=20)
                except (OSError,subprocess.SubprocessError):pass
        if nas_mount_info(target) is None and not e.profile_path(name).exists():
            (state/'smb.credentials').unlink(missing_ok=True);(state/'mount.json').unlink(missing_ok=True);state.rmdir()
        raise


def nas_cli(e,a):
    need(sys.stdin.isatty(),'NAS_TTY_REQUIRED')
    pw=getpass.getpass('Restic password: ')
    if a.initialize:need(pw==getpass.getpass('Repeat Restic password: '),'PASSWORD_MISMATCH')
    secret=None
    if a.backend=='smb':
        secret={'username':input('SMB username: '),'password':getpass.getpass('SMB password: '),'domain':input('SMB domain (optional): ')}
    return profile_add_rpc(e,{'id':a.profile,'repository':a.source,'mount':a.folder,'backend':a.backend,'password':pw,'initialize':a.initialize,'credentials':secret})


def profile_add_rpc(e, spec):
    fields={'id','repository','mount','backend','password','initialize','credentials'}
    need(isinstance(spec,dict) and set(spec)==fields,'INVALID_PROFILE_FIELDS')
    name=spec['id']; repo=spec['repository']; mount=spec['mount']; backend=spec['backend']; pw=spec['password']; init=spec['initialize']; secret=spec['credentials']
    need(isinstance(name,str) and ID.fullmatch(name) and isinstance(repo,str) and 0<len(repo)<=1024 and (mount is None or isinstance(mount,str) and len(mount)<=1024),'INVALID_PROFILE_SPEC')
    need(backend in ('local','sftp','s3','smb','nfs') and type(init) is bool and isinstance(pw,str) and 0<len(pw)<=1024 and not any(ord(c)<32 for c in pw),'INVALID_PROFILE_SPEC')
    if backend in ('smb','nfs'):
        with e.lock():return nas_add(e,spec)
    need((isinstance(secret,dict) if backend=='s3' else secret is None),'INVALID_S3_CREDENTIALS')
    with e.lock():
        if secret is None: return e.add(name,repo,mount,pw,init,backend)
        with tempfile.TemporaryDirectory(prefix='.credentials-',dir=e.root) as tmp:
            file=Path(tmp)/'credentials.json'; atomic_json(file,secret); credentials(file)
            return e.add(name,repo,mount,pw,init,backend,file)


def scheduler_status():
    path=Path('/etc/systemd/system/rfs-backup-scheduler.timer')
    service=Path('/etc/systemd/system/rfs-backup-scheduler.service')
    # Never act on an unowned systemd unit or infer enabled from mere presence.
    if not path.exists() and not path.is_symlink() and not service.exists() and not service.is_symlink():
        return {'enabled':False,'active':False,'installed':False}
    enabled=subprocess.run(['/usr/bin/systemctl','is-enabled','rfs-backup-scheduler.timer'],capture_output=True,text=True,timeout=10)
    active=subprocess.run(['/usr/bin/systemctl','is-active','rfs-backup-scheduler.timer'],capture_output=True,text=True,timeout=10)
    return {'enabled':enabled.returncode==0,'active':active.returncode==0,'installed':True}


def rpc(e, req):
    need(isinstance(req,dict) and isinstance(req.get('action'),str),'INVALID_RPC_REQUEST')
    action=req['action']
    fields={'capabilities':set(),'portable-list':set(),'profiles':set(),'tasks':set(),'inventory':set(),'runs':set(),'history':set(),'snapshots':{'profile'},'run':{'id'},'start':{'task'},'check':{'profile'},'restore':{'profile','snapshot'},'cancel':{'id'},'task-save':{'spec'},'profile-add':{'spec'},'scheduler-status':set(),'scheduler-set':{'enabled'},'retention-preview':{'task'}}
    if action=='portable-export-start':
        need(set(req)=={'action','profile','snapshot','compression','key','storage'},'INVALID_RPC_ACTION_OR_FIELDS')
        rff_validate_export(req['profile'],req['snapshot'],req['compression'],req['key'],req['storage'])
        return start(e,'portable-export',req['profile'],req['snapshot'],portable={k:req[k] for k in ('compression','key','storage')})
    if action=='portable-list':
        need(set(req) in ({'action'},{'action','storage'}),'INVALID_RPC_ACTION_OR_FIELDS')
        return rff_list(e,req.get('storage','server'))
    need(action in fields and set(req)==fields[action]|{'action'},'INVALID_RPC_ACTION_OR_FIELDS')
    if action=='profile-add': return profile_add_rpc(e,req['spec'])
    if action=='task-save':
        with e.lock(): return task_save(e,req['spec'])
    if action=='scheduler-set':
        need(type(req['enabled']) is bool,'INVALID_SCHEDULER_STATE')
        with e.lock(): scheduler(req['enabled'])
        return scheduler_status()
    need(all(isinstance(v,str) and len(v)<=128 for v in req.values()),'INVALID_RPC_VALUE')
    if action=='capabilities': return {'schema':1,'portable_rff':2,'portable_storage':1,'portable_ready':rff_ready(),'configuration':1,'nas_management':1,'nas_tools':{'smb':Path('/usr/sbin/mount.cifs').is_file(),'nfs':Path('/usr/sbin/mount.nfs').is_file()},'backends':['local','sftp','s3','smb','nfs'],'operations':['backup','check','restore','portable-export'],'task_modes':['files','config','system','applications'],'bare_metal_restore':False,'restic_available':bool(e.restic)}
    if action=='scheduler-status': return scheduler_status()
    if action=='retention-preview':
        with e.lock(): return {'preview':retention(e,task_get(e,req['task']),capture=True),'applied':False}
    if action=='profiles': return e.list_profiles()
    if action=='tasks': return tasks(e)
    if action=='inventory': return application_inventory()
    if action=='history': return e.history()
    if action=='snapshots':
        with e.lock(): return json.loads(e.run(e.profile(req['profile']),'snapshots','--json',capture=True).stdout)
    if action=='runs': return [run_status(e,r['id']) for r in runs(e)[:30]]
    if action=='run': return run_status(e,req['id'],True)
    if action=='start': return start(e,'backup',req['task'])
    if action=='check': return start(e,'check',req['profile'])
    if action=='restore': return start(e,'restore',req['profile'],req['snapshot'])
    if action=='cancel': return cancel(e,req['id'])
    raise Failure('INVALID_RPC_ACTION')


def watch(e, ident):
    previous=None
    while True:
        result=run_status(e,ident,True)
        lines=result.get('log_tail','').replace('\r','\n').strip().splitlines()
        event={'id':ident,'state':result['state'],'progress':result.get('progress'),'last_line':lines[-1] if lines else ''}
        if event != previous: print(json.dumps(event,ensure_ascii=False),flush=True); previous=event
        if result['state'] in TERMINAL:
            output(result)
            need(result['state']=='success','WORKER_'+result['state'].upper())
            return
        time.sleep(2)


"""Server RFF V2 wire codec. Server payload is deliberately distinct from Entware.

The record format matches RF RFF V2, including header binding, HKDF expansion,
64 KiB records and mandatory terminal record. Streams carry compressed bytes;
caller is responsible for Zstandard and payload type validation.
"""
import hashlib
import hmac
import os
import struct

RFF_MAGIC = b'RFRFF\n'
ENVELOPE_MAGIC = b'RFUB-ENC-1\n'
CHUNK = 65536
PROFILES = {'fast': 2, 'balanced': 6, 'maximum': 17}
SERVER_PAYLOAD = b'RF-SERVER-SNAPSHOT-v1\n'

class RFFError(ValueError):
    pass

def require(ok, code):
    if not ok:
        raise RFFError(code)

def exact(stream, n):
    data = bytearray()
    while len(data) < n:
        part = stream.read(n - len(data))
        if not part:
            raise RFFError('RFF_TRUNCATED')
        data.extend(part)
    return bytes(data)

def write_all(stream, data):
    view = memoryview(data)
    while view:
        n = stream.write(view)
        require(isinstance(n, int) and 0 < n <= len(view), 'RFF_WRITE_FAILED')
        view = view[n:]

def protection(key, header, binding, encrypted):
    if not encrypted:
        require(key is None, 'RFF_KEY_UNEXPECTED')
        return None
    require(isinstance(key, str) and len(key) == 64, 'RFF_KEY_INVALID')
    try:
        raw = bytes.fromhex(key)
    except ValueError:
        raise RFFError('RFF_KEY_INVALID') from None
    require(len(raw) == 32, 'RFF_KEY_INVALID')
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError:
        raise RFFError('RFF_CRYPTO_UNAVAILABLE: python3-cryptography required') from None
    prk = hmac.digest(header[len(ENVELOPE_MAGIC):], raw, 'sha256')
    derived = hmac.digest(prk, b'RouterForge UBR v1 AES-256-GCM\x01' + binding, 'sha256')
    return AESGCM(derived)

def params(header, seq, size):
    require(seq < 2**64, 'RFF_RECORD_LIMIT')
    index = struct.pack('>Q', seq)
    return b'\0' * 4 + index, header + index + struct.pack('>I', size)

def encode(source, destination, profile='balanced', key=None, *, encrypted=True):
    require(profile in PROFILES, 'RFF_PROFILE_INVALID')
    require(type(encrypted) is bool, 'RFF_PROTECTION_INVALID')
    binding = RFF_MAGIC + bytes((2, 1, PROFILES[profile], int(encrypted)))
    header = ENVELOPE_MAGIC + os.urandom(32)
    cipher = protection(key, header, binding, encrypted)
    write_all(destination, binding + header)
    total = seq = 0
    while True:
        data = bytearray()
        while len(data) < CHUNK:
            part = source.read(CHUNK - len(data))
            if not part:
                break
            data.extend(part)
        plain = bytes(data)
        nonce, aad = params(header, seq, len(plain))
        if cipher is None:
            record = plain + hashlib.sha256(binding + aad + plain).digest()
        else:
            record = cipher.encrypt(nonce, plain, aad)
        write_all(destination, struct.pack('>I', len(plain)))
        write_all(destination, record)
        if not plain:
            return total
        total += len(plain)
        seq += 1

def decode(source, destination, key=None):
    binding = exact(source, len(RFF_MAGIC) + 4)
    require(binding.startswith(RFF_MAGIC), 'RFF_MAGIC_INVALID')
    version, compression, level, encrypted = binding[len(RFF_MAGIC):]
    require(version == 2 and compression == 1 and level in PROFILES.values() and encrypted in (0, 1), 'RFF_HEADER_INVALID')
    header = exact(source, len(ENVELOPE_MAGIC) + 32)
    require(header.startswith(ENVELOPE_MAGIC), 'RFF_ENVELOPE_INVALID')
    cipher = protection(key, header, binding, bool(encrypted))
    overhead = 16 if cipher is not None else 32
    total = seq = 0
    short = False
    while True:
        size = struct.unpack('>I', exact(source, 4))[0]
        require(size <= CHUNK and (not short or size == 0), 'RFF_RECORD_SIZE_INVALID')
        record = exact(source, size + overhead)
        nonce, aad = params(header, seq, size)
        if cipher is None:
            plain, digest = record[:size], record[size:]
            require(hmac.compare_digest(digest, hashlib.sha256(binding + aad + plain).digest()), 'RFF_INTEGRITY_FAILED')
        else:
            from cryptography.exceptions import InvalidTag
            try:
                plain = cipher.decrypt(nonce, record, aad)
            except InvalidTag:
                raise RFFError('RFF_KEY_OR_INTEGRITY_FAILED') from None
        if size == 0:
            require(source.read(1) == b'', 'RFF_TRAILING_BYTES')
            return {'version': 2, 'profile': next(k for k, v in PROFILES.items() if v == level), 'encrypted': bool(encrypted), 'compressed_bytes': total}
        write_all(destination, plain)
        total += size
        seq += 1
        short = size < CHUNK

"""RFS portable snapshot catalog (no live-system extraction)."""
import getpass
import json
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import uuid

# When embedded in backup.py, the codec above supplies encode/decode/require.
MARKER = 'RF-SERVER-SNAPSHOT-v1.json'
RFF_ID = re.compile(r'[0-9a-f]{32}\Z')
RFF_SNAPSHOT = re.compile(r'[0-9a-f]{64}\Z')


def rff_storage_valid(storage):
    return isinstance(storage,str) and (storage=='server' or storage.startswith('nas:') and ID.fullmatch(storage[4:]) is not None)


def rff_catalog(engine, storage='server', create=True):
    require(rff_storage_valid(storage),'RFF_STORAGE_INVALID')
    if storage=='server':
        directory = engine.root / 'portable'
        if create: directory.mkdir(mode=0o700, exist_ok=True)
        if not directory.exists() and not directory.is_symlink(): return directory
        st = directory.lstat()
        require(stat.S_ISDIR(st.st_mode) and st.st_uid == os.geteuid() and st.st_mode & 0o077 == 0, 'RFF_PRIVATE_CATALOG_REQUIRED')
        return directory
    # Use the registered NAS mount; never put portable archives inside Restic's repository.
    # The sibling stays on the same share, including after reattaching it on another VPS.
    spec=engine.profile(storage[4:])
    require(spec.get('backend','local')=='local' and spec.get('mount'),'RFF_NAS_PROFILE_REQUIRED')
    repo=engine.destination(spec)
    mount=Path(spec['mount'])
    directory=repo.with_name(repo.name+'.routerforge-rff')
    require(within(directory,mount) and directory!=mount and directory.resolve()==directory,'RFF_NAS_PATH_INVALID')
    require(not directory.is_symlink(),'RFF_NAS_PATH_INVALID')
    if create: directory.mkdir(mode=0o700,exist_ok=True)
    if directory.exists():
        require(directory.is_dir() and directory.stat().st_dev==repo.stat().st_dev,'RFF_NAS_MOUNT_CHANGED')
    return directory


def rff_validate_export(profile,snapshot,compression,key,storage):
    require(isinstance(profile,str) and ID.fullmatch(profile) and isinstance(snapshot,str) and RFF_SNAPSHOT.fullmatch(snapshot) and isinstance(compression,str) and compression in PROFILES and rff_storage_valid(storage),'RFF_EXPORT_REQUEST_INVALID')
    require(key is None or isinstance(key,str),'RFF_KEY_INVALID')
    protection(key, ENVELOPE_MAGIC+b'\0'*32,b'',key is not None)


def rff_dependencies():
    require(shutil.which('zstd') and shutil.which('tar'), 'RFF_DEPENDENCIES_REQUIRED: zstd and GNU tar')

def rff_ready():
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        return bool(shutil.which('zstd') and shutil.which('tar'))
    except ImportError:
        return False


def rff_stop(process):
    if process is not None:
        if process.poll() is None:
            process.kill()
        process.wait()


def rff_pack(stage, output, profile, key, encrypted):
    rff_dependencies()
    require(profile in PROFILES, 'RFF_PROFILE_INVALID')
    # Check key before starting potentially expensive subprocesses.
    protection(key, ENVELOPE_MAGIC + b'\0'*32, b'', encrypted)
    tar = zstd = None
    try:
        tar = subprocess.Popen(['tar','--format=pax','--numeric-owner','--acls','--xattrs','--xattrs-include=*','--sparse','-C',str(stage),'-cf','-',MARKER,'payload'], stdout=subprocess.PIPE)
        zstd = subprocess.Popen(['zstd','-q','-'+str(PROFILES[profile]),'--zstd=wlog=20','-T1','-c'], stdin=tar.stdout, stdout=subprocess.PIPE)
        tar.stdout.close()
        with zstd.stdout:
            total = encode(zstd.stdout, output, profile, key, encrypted=encrypted)
        require(zstd.wait() == 0 and tar.wait() == 0, 'RFF_CAPTURE_FAILED')
        return total
    finally:
        rff_stop(zstd); rff_stop(tar)


class RFFCopyReader:
    def __init__(self, source, copy):
        self.source, self.copy = source, copy
    def read(self, n):
        data = self.source.read(n)
        if data:
            write_all(self.copy, data)
        return data


def rff_verify(source, archive_copy, work, key):
    # Decode and inspect the tar stream without a second full on-disk copy.
    import tarfile
    import threading
    rff_dependencies()
    result=[]; failure=[]
    process=subprocess.Popen(['zstd','-q','-d','--memory=16MB','-c'],stdin=subprocess.PIPE,stdout=subprocess.PIPE)
    def inspect_tar():
        try:
            with process.stdout, tarfile.open(fileobj=process.stdout,mode='r|') as tar:
                marker=tar.next()
                require(marker is not None and marker.name==MARKER and marker.isfile() and marker.size<=65536,'RFF_NOT_SERVER_SNAPSHOT')
                raw=tar.extractfile(marker).read(65537)
                meta=json.loads(raw,object_pairs_hook=unique_pairs)
                require(isinstance(meta,dict) and set(meta)=={'type','snapshot','time','paths'} and meta['type']=='server-restic-snapshot-v1' and isinstance(meta['snapshot'],str) and RFF_SNAPSHOT.fullmatch(meta['snapshot']) and isinstance(meta['time'],str) and isinstance(meta['paths'],list) and all(isinstance(p,str) for p in meta['paths']), 'RFF_MANIFEST_INVALID')
                root=tar.next(); require(root is not None and root.name=='payload' and root.isdir(),'RFF_NOT_SERVER_SNAPSHOT')
                while True:
                    member=tar.next()
                    if member is None: break
                    # No live extraction, and no path outside the payload namespace.
                    parts=member.name.split('/')
                    tar.members.clear()
                    require(parts[0]=='payload' and len(parts)>1 and all(x not in ('','.','..') for x in parts),'RFF_PAYLOAD_PATH_INVALID')
                # tarfile stops at the zero terminator; drain to physical EOF so
                # the Zstd process and authenticated record stream must finish.
                while process.stdout.read(65536): pass
                result.append(meta)
        except BaseException as exc:
            failure.append(exc)
    worker=threading.Thread(target=inspect_tar,daemon=True); worker.start()
    try:
        with process.stdin:
            fmt=decode(RFFCopyReader(source,archive_copy),process.stdin,key)
        worker.join(); require(process.wait()==0,'RFF_ZSTD_INVALID')
        if failure: raise RFFError('RFF_TAR_INVALID') from failure[0]
        require(len(result)==1,'RFF_TAR_INVALID')
        return {'format':fmt,'snapshot':result[0]}
    finally:
        rff_stop(process); worker.join()


class RFFArchiveWriter:
    def __init__(self, stream):
        self.stream=stream; self.digest=hashlib.sha256(); self.size=0
    def write(self,data):
        n=self.stream.write(data)
        if n: self.digest.update(memoryview(data)[:n]); self.size+=n
        return n


def rff_commit(catalog, work, details, writer, storage='server'):
    ident=uuid.uuid4().hex; entry=work/'entry'; archive=entry/'archive.rff'
    require(archive.stat().st_size==writer.size,'RFF_ARCHIVE_SIZE_CHANGED')
    details=dict(details,id=ident,bytes=writer.size,sha256=writer.digest.hexdigest(),storage=storage)
    atomic_json(entry/'metadata.json',details)
    # One atomic rename of an entirely completed directory on its destination.
    entry.rename(catalog/ident)
    return details


def rff_export(engine, profile, snapshot, compression, key, encrypted, storage='server', locked=False):
    rff_validate_export(profile,snapshot,compression,key,storage)
    require(encrypted==(key is not None),'RFF_KEY_INVALID')
    rff_dependencies()
    # Existing systemd worker already holds the engine lock. CLI/stream take it here.
    with (contextlib.nullcontext() if locked else engine.lock()):
        catalog=rff_catalog(engine,storage)
        local=rff_catalog(engine)
        # Restored plaintext is staged privately on the VPS, never in the NAS catalogue.
        with tempfile.TemporaryDirectory(prefix='.stage-',dir=local) as stage_tmp, tempfile.TemporaryDirectory(prefix='.export-',dir=catalog) as tmp:
            work=Path(tmp); stage=Path(stage_tmp); payload=stage/'payload'; payload.mkdir()
            spec=engine.profile(profile)
            snapshots=json.loads(engine.run(spec,'snapshots',snapshot,'--json',capture=True).stdout)
            require(isinstance(snapshots,list) and len(snapshots)==1 and snapshots[0]['id']==snapshot,'RFF_SNAPSHOT_NOT_FOUND')
            meta={'type':'server-restic-snapshot-v1','snapshot':snapshot,'time':snapshots[0]['time'],'paths':snapshots[0]['paths']}
            raw=json.dumps(meta,ensure_ascii=False).encode('utf-8')
            require(len(raw)<=65536,'RFF_MANIFEST_TOO_LARGE')
            (stage/MARKER).write_bytes(raw)
            print('PHASE: RESTIC VERIFIED RESTORE',file=sys.stderr,flush=True)
            engine.run(spec,'restore',snapshot,'--target',str(payload),'--verify',capture=True)
            print('PHASE: RFF V2 PACK',file=sys.stderr,flush=True)
            entry=work/'entry'; entry.mkdir(mode=0o700)
            with os.fdopen(os.open(entry/'archive.rff',os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),'wb') as out:
                writer=RFFArchiveWriter(out); total=rff_pack(stage,writer,compression,key,encrypted)
                out.flush(); os.fsync(out.fileno())
            return rff_commit(catalog,work,{'snapshot':meta,'format':{'version':2,'profile':compression,'encrypted':encrypted,'compressed_bytes':total}},writer,storage)


def rff_import(engine, source, key, storage='server'):
    with engine.lock():
        catalog=rff_catalog(engine,storage)
        with tempfile.TemporaryDirectory(prefix='.import-',dir=catalog) as tmp:
            work=Path(tmp); entry=work/'entry'; entry.mkdir(mode=0o700)
            with os.fdopen(os.open(entry/'archive.rff',os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),'wb') as out:
                writer=RFFArchiveWriter(out); details=rff_verify(source,writer,work,key)
                out.flush(); os.fsync(out.fileno())
            return rff_commit(catalog,work,details,writer,storage)


def rff_entry(engine, ident, storage='server'):
    require(isinstance(ident,str) and RFF_ID.fullmatch(ident),'RFF_ID_INVALID')
    path=rff_catalog(engine,storage,create=False)/ident/'archive.rff'
    require(path.is_file() and not path.is_symlink() and not path.parent.is_symlink(),'RFF_ARCHIVE_NOT_FOUND')
    info=path.parent/'metadata.json'
    require(info.is_file() and not info.is_symlink(),'RFF_ARCHIVE_NOT_FOUND')
    meta=json.loads(info.read_text(encoding='utf-8'))
    require(meta.get('id')==ident and type(meta.get('bytes')) is int and meta['bytes']>0 and isinstance(meta.get('sha256'),str) and RFF_SNAPSHOT.fullmatch(meta['sha256']),'RFF_CATALOG_INVALID')
    return path,dict(meta,storage=storage)


def rff_download(engine, ident, destination, storage='server'):
    path,meta=rff_entry(engine,ident,storage); digest=hashlib.sha256(); total=0
    with path.open('rb') as src:
        while True:
            block=src.read(1024*1024)
            if not block: break
            digest.update(block); total+=len(block); write_all(destination,block)
    require(total==meta['bytes'] and hmac.compare_digest(digest.hexdigest(),meta['sha256']),'RFF_DOWNLOAD_CHANGED')
    destination.flush()


def rff_list(engine, storage='server'):
    catalog=rff_catalog(engine,storage,create=False)
    if not catalog.exists(): return []
    result=[]
    for path in sorted(catalog.iterdir()):
        if RFF_ID.fullmatch(path.name) and not path.is_symlink() and (path/'archive.rff').is_file():
            _,record=rff_entry(engine,path.name,storage)
            result.append(record)
    return result


def rff_key(a, required):
    if a.key_file:
        require(not getattr(a,'unencrypted',False),'RFF_KEY_UNEXPECTED')
        st=a.key_file.lstat()
        require(stat.S_ISREG(st.st_mode) and st.st_uid==os.geteuid() and st.st_mode & 0o077==0,'RFF_PRIVATE_KEY_FILE_REQUIRED')
        with a.key_file.open('r',encoding='ascii') as f:
            value=f.read(67).rstrip('\r\n')
        require(len(value)==64,'RFF_KEY_INVALID')
        return value
    if required:
        require(sys.stdin.isatty(),'RFF_KEY_FILE_OR_TTY_REQUIRED')
        return getpass.getpass('RFF key (64 hex characters): ')
    return None


def rff_parser(sub):
    a=sub.add_parser('portable-export'); a.add_argument('profile'); a.add_argument('snapshot'); a.add_argument('--compression',choices=tuple(PROFILES),default='balanced'); a.add_argument('--unencrypted',action='store_true'); a.add_argument('--key-file',type=Path)
    a=sub.add_parser('portable-import'); a.add_argument('file',help='Use - for binary stdin'); a.add_argument('--key-file',type=Path)
    a=sub.add_parser('portable-download'); a.add_argument('id')
    sub.add_parser('portable-list'); sub.add_parser('portable-stream')
    for command in ('portable-export','portable-import','portable-download','portable-list'):
        sub.choices[command].add_argument('--storage',default='server',help='server or nas:<registered profile>')


def rff_dispatch(engine,a):
    if a.command=='portable-export':
        print(json.dumps(rff_export(engine,a.profile,a.snapshot,a.compression,rff_key(a,not a.unencrypted),not a.unencrypted,a.storage),ensure_ascii=False))
    elif a.command=='portable-import':
        key=rff_key(a,False)
        if a.file=='-':
            result=rff_import(engine,sys.stdin.buffer,key,a.storage)
        else:
            with open(a.file,'rb') as src: result=rff_import(engine,src,key,a.storage)
        print(json.dumps(result,ensure_ascii=False))
    elif a.command=='portable-download': rff_download(engine,a.id,sys.stdout.buffer,a.storage)
    elif a.command=='portable-list': print(json.dumps(rff_list(engine,a.storage),ensure_ascii=False))
    elif a.command=='portable-stream':
        def stop(signum,frame): raise Cancelled('RFF_CANCELLED')
        signal.signal(signal.SIGTERM,stop); signal.signal(signal.SIGHUP,stop)
        rff_stream(engine,sys.stdin.buffer,sys.stdout.buffer)
    else: return False
    return True


def rff_stream(engine, source, destination):
    # One bounded JSON line followed by exactly size bytes for import.
    raw=source.readline(4097)
    require(0<len(raw)<=4096 and raw.endswith(b'\n'), 'RFF_STREAM_REQUEST_INVALID')
    req=json.loads(raw,object_pairs_hook=unique_pairs)
    require(isinstance(req,dict), 'RFF_STREAM_REQUEST_INVALID')
    action=req.get('action')
    fields={'portable-export':{'action','profile','snapshot','compression','key'},
            'portable-import':{'action','size','key'},
            'portable-download':{'action','id'}}
    require(isinstance(action,str) and action in fields and set(req) in (fields[action],fields[action]|{'storage'}), 'RFF_STREAM_REQUEST_INVALID')
    storage=req.get('storage','server'); require(rff_storage_valid(storage),'RFF_STORAGE_INVALID')
    def message(obj):
        data=json.dumps(obj,ensure_ascii=True,separators=(',',':')).encode()+b'\n'
        require(len(data)<=4096,'RFF_STREAM_RESPONSE_INVALID')
        write_all(destination,data); destination.flush()
    if action=='portable-download':
        ident=req['id']; require(isinstance(ident,str) and RFF_ID.fullmatch(ident),'RFF_ID_INVALID')
        path,meta=rff_entry(engine,ident,storage)
        with path.open('rb') as f:
            size=os.fstat(f.fileno()).st_size
            require(meta['bytes']==size and isinstance(meta.get('sha256'),str),'RFF_DOWNLOAD_CHANGED')
            digest=hashlib.sha256()
            message({'size':size})
            remaining=size
            while remaining:
                block=f.read(min(remaining,1024*1024))
                require(bool(block),'RFF_DOWNLOAD_TRUNCATED')
                digest.update(block); write_all(destination,block); remaining-=len(block)
            require(not f.read(1) and hmac.compare_digest(digest.hexdigest(),meta['sha256']),'RFF_DOWNLOAD_CHANGED')
        destination.flush(); return
    key=req['key']; require(key is None or isinstance(key,str),'RFF_KEY_INVALID')
    if action=='portable-export':
        require(isinstance(req['profile'],str) and ID.fullmatch(req['profile']) and isinstance(req['snapshot'],str) and RFF_SNAPSHOT.fullmatch(req['snapshot']) and isinstance(req['compression'],str) and req['compression'] in PROFILES,'RFF_STREAM_REQUEST_INVALID')
        require(source.read(1)==b'','RFF_TRAILING_BYTES')
        result=rff_export(engine,req['profile'],req['snapshot'],req['compression'],key,key is not None,storage)
    else:
        size=req['size']; require(type(size) is int and 0<size<=2**53-1,'RFF_STREAM_SIZE_INVALID')
        class Sized:
            remaining=size
            def read(self,n):
                if self.remaining==0:
                    require(source.read(1)==b'','RFF_TRAILING_BYTES'); return b''
                data=source.read(min(n,self.remaining))
                require(bool(data),'RFF_TRUNCATED')
                self.remaining-=len(data); return data
        result=rff_import(engine,Sized(),key,storage)
    message({'id':result['id'],'bytes':result['bytes']})

def extended_parser(sub):
    rff_parser(sub)
    a=sub.add_parser('nas-add'); a.add_argument('profile'); a.add_argument('backend',choices=['smb','nfs']); a.add_argument('source'); a.add_argument('folder'); a.add_argument('--initialize',action='store_true')
    sub.add_parser('inventory'); sub.add_parser('tasks'); sub.add_parser('runs'); sub.add_parser('tick'); sub.add_parser('rpc')
    a=sub.add_parser('task-save'); a.add_argument('file',type=Path)
    a=sub.add_parser('task-run'); a.add_argument('task'); a.add_argument('--watch',action='store_true')
    a=sub.add_parser('retention'); a.add_argument('task'); a.add_argument('--apply',action='store_true')
    for cmd in ('run','cancel','execute','watch'):
        a=sub.add_parser(cmd); a.add_argument('id')
    for cmd in ('start-check','start-restore'):
        a=sub.add_parser(cmd); a.add_argument('profile'); a.add_argument('--watch',action='store_true')
        if cmd=='start-restore': a.add_argument('snapshot')
    a=sub.add_parser('scheduler'); a.add_argument('mode',choices=['enable','disable'])


def extended_dispatch(e,a):
    if rff_dispatch(e,a): return True
    c=a.command
    if c=='nas-add': output(nas_cli(e,a))
    elif c=='inventory': output(application_inventory())
    elif c=='tasks': output(tasks(e))
    elif c=='runs': output([run_status(e,r['id']) for r in runs(e)[:30]])
    elif c=='run': output(run_status(e,a.id,True))
    elif c=='cancel': output(cancel(e,a.id))
    elif c in ('task-run','start-check','start-restore'):
        if c=='task-run': result=start(e,'backup',a.task)
        elif c=='start-check': result=start(e,'check',a.profile)
        else: result=start(e,'restore',a.profile,a.snapshot)
        output(result)
        if a.watch: watch(e,result['id'])
    elif c=='watch': watch(e,a.id)
    elif c=='execute':
        def stop(signum, frame): raise Cancelled('RUN_CANCELLED')
        signal.signal(signal.SIGTERM,stop)
        execute(e,a.id)
    elif c=='tick': output(tick(e))
    elif c=='scheduler': output(scheduler(a.mode=='enable'))
    elif c=='task-save':
        with e.lock(): output(task_save(e,read_json(a.file)))
    elif c=='retention':
        with e.lock(): retention(e,task_get(e,a.task),a.apply)
    elif c=='rpc':
        try:
            raw=sys.stdin.buffer.read(32769); need(0<len(raw)<=32768,'RPC_REQUEST_SIZE')
            response={'ok':True,'result':rpc(e,json.loads(raw,object_pairs_hook=unique_pairs))}
        except (Failure,OSError,ValueError,TypeError,KeyError,subprocess.SubprocessError) as exc:
            response={'ok':False,'error':str(exc) if isinstance(exc,(Failure,RFFError)) else type(exc).__name__}
        encoded=json.dumps(response,ensure_ascii=False)
        need(len(encoded.encode())<=256*1024,'RPC_RESPONSE_SIZE'); print(encoded)
    else: return False
    return True

def output(obj): print(json.dumps(obj, ensure_ascii=False, indent=2))

def parser():
    p = argparse.ArgumentParser(description='RFS Backup Engine / local, mounted, SFTP or S3 repository')
    sub = p.add_subparsers(dest='command', required=True)
    sub.add_parser('profiles'); sub.add_parser('history'); sub.add_parser('status')
    for cmd in ['init','attach']:
        a=sub.add_parser(cmd); a.add_argument('profile'); a.add_argument('repository'); a.add_argument('--mount'); a.add_argument('--password-file', type=Path); a.add_argument('--backend', choices=['local','sftp','s3'], default='local'); a.add_argument('--credentials-file', type=Path)
    for cmd in ['plan','create']:
        a=sub.add_parser(cmd); a.add_argument('profile'); a.add_argument('mode', choices=['files','config','system']); a.add_argument('paths', nargs='*')
    for cmd in ['snapshots','check','restore']:
        a=sub.add_parser(cmd); a.add_argument('profile')
        if cmd == 'restore': a.add_argument('snapshot')
    extended_parser(sub)
    return p

def main():
    a=parser().parse_args()
    need(os.geteuid() == 0, 'ROOT_REQUIRED')
    e=Engine()
    if extended_dispatch(e, a): return
    if a.command == 'history': output(e.history()); return
    if a.command=='status': output({'restic_available':bool(e.restic),'profiles':len(e.list_profiles()),'system_mode':'live-root-filesystem','bare_metal_restore':False,'busy':e.busy()}); return
    if a.command=='profiles': output(e.list_profiles()); return
    with e.lock():
        if a.command in ('init','attach'):
            need(a.backend != 'local' or a.credentials_file is None, 'LOCAL_CREDENTIALS_NOT_SUPPORTED')
            if a.password_file:
                st=a.password_file.lstat(); need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_mode & 0o077==0,'PRIVATE_PASSWORD_FILE_REQUIRED')
                password=a.password_file.read_text(encoding='utf-8').rstrip('\r\n')
            else:
                need(sys.stdin.isatty(),'PASSWORD_FILE_OR_TTY_REQUIRED'); password=getpass.getpass('Repository password: ')
                if a.command=='init': need(password==getpass.getpass('Repeat password: '),'PASSWORD_MISMATCH')
            output(e.add(a.profile,a.repository,a.mount,password,a.command=='init',a.backend,a.credentials_file)); return
        spec=e.profile(a.profile)
        if a.command=='plan': e.destination(spec); output(e.plan(a.mode,a.paths))
        elif a.command=='create': e.backup(spec,a.mode,a.paths)
        elif a.command=='snapshots': output(json.loads(e.run(spec,'snapshots','--json',capture=True).stdout))
        elif a.command=='check': e.check(spec)
        elif a.command=='restore': e.restore(spec,a.snapshot)
    print('STATE: PASS',flush=True)

if __name__=='__main__':
    try: main()
    except (Failure,OSError,ValueError,KeyError,subprocess.SubprocessError,sqlite3.Error) as exc:
        print('STATE: FAIL / '+str(exc),file=sys.stderr); sys.exit(1)
    except KeyboardInterrupt:
        print('STATE: FAIL / INTERRUPTED',file=sys.stderr); sys.exit(130)
