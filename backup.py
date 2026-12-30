#!/usr/bin/env python3
"""RFS backup engine: local or mounted Restic repositories. No service changes."""
import argparse
import base64
import hashlib
import contextlib
import datetime as dt
import fcntl
import getpass
import json
import os
from pathlib import Path, PurePosixPath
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
MANAGED_SWAP = '/var/lib/routerforge-server/swap/swapfile'
SWAP_FILES = ('/swapfile', '/swap.img')
SWAP_CONTROL = (MANAGED_SWAP, str(PurePosixPath(MANAGED_SWAP).parent), '/etc/sysctl.d/99-routerforge-swap.conf')
EXCLUDED = ('/dev', '/proc', '/sys', '/run', '/tmp', '/var/tmp', '/mnt', '/media', '/lost+found') + SWAP_FILES + SWAP_CONTROL
RECOVERY_RSYNC = ('rsync', '-aHAXS', '--numeric-ids')
SQLITE_SUFFIXES = ('.db', '.sqlite', '.sqlite3', '.db3')
SQLITE_HEADER = b'SQLite format 3\0'

class Failure(Exception):
    pass

class Cancelled(Failure):
    pass

def need(ok, message):
    if not ok:
        raise Failure(message)

def within(path, root):
    return path == root or root in path.parents

def linux_path(value):
    return re.sub(r'\\([0-7]{3})', lambda m: chr(int(m[1], 8)), value)


def active_swap(swaps):
    entries = {}
    for line in swaps.splitlines():
        fields = line.rsplit(None, 4)
        if len(fields) >= 5 and fields[-4] in ('file', 'partition'):
            entries[linux_path(fields[0])] = fields[-4]
    return entries


def swap_files(swaps, fstab):
    files = set(SWAP_FILES)
    files.update(path for path, kind in active_swap(swaps).items() if kind == 'file')
    for line in fstab.splitlines():
        fields = line.split()
        if len(fields) >= 3 and fields[2] == 'swap' and fields[0].startswith('/'):
            files.add(linux_path(fields[0]))
    return {path for path in files if path != '/' and path.startswith('/') and
            str(PurePosixPath(path)) == path and '..' not in PurePosixPath(path).parts}


def read_swap_file(path):
    try:
        return path.read_text(errors='surrogateescape')
    except FileNotFoundError:
        return ''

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
        need(not direct_profile(spec),'RESTIC_REPOSITORY_REQUIRED')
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
            if spec.get('sftp'):
                p=self.profile_path(spec['id'])
                alias=str(repo).split(':',2)[1]
                env=sftp_env(p,env)
                options=['-o','sftp.command=ssh -F '+str(p/'sftp-config')+' -s '+alias+' sftp']
            else:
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
        excludes.extend(Path(p) for p in swap_files(read_swap_file(Path('/proc/swaps')),
                                                   read_swap_file(Path('/etc/fstab'))))
        for profile in self.list_profiles():
            if profile.get('backend','local')=='local':
                repo=absolute(profile['repository']); excludes.append(repo)
                if not direct_profile(profile):excludes.append(repo.with_name(repo.name+'.routerforge-rff'))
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
RECOVERY_PHASES=['recovery-download','recovery-hash','recovery-inspect','recovery-extract']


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
    keys = {'id','profile','mode','paths','sqlite','postgresql','mysql','schedule','retention','format','compression','encrypted','key','max_age_days'}
    need(isinstance(raw, dict) and {'id','profile','mode'} <= set(raw) <= keys, 'INVALID_TASK_FIELDS')
    name = raw['id']; p = task_path(e, name)
    need(isinstance(raw['profile'], str), 'INVALID_PROFILE_ID')
    spec = e.profile(raw['profile']); e.destination(spec)
    fmt=raw.get('format','restic');need(fmt in ('restic','rff'),'INVALID_BACKUP_FORMAT')
    need(fmt=='rff' or not set(raw)&{'compression','encrypted','key','max_age_days'},'RFF_TASK_FIELDS_UNEXPECTED')
    need(direct_supported(spec) if fmt=='rff' else not direct_profile(spec),'BACKUP_STORAGE_FORMAT_UNSUPPORTED')
    mode = raw['mode']; need(mode in ('files','config','system','applications','full'), 'INVALID_TASK_MODE')
    need(mode!='full' or fmt=='rff','FULL_SERVER_REQUIRES_RFF')
    paths = string_list(raw.get('paths', [])); dbs = string_list(raw.get('sqlite', []), 32)
    pg = string_list(raw.get('postgresql', []), 32); my = string_list(raw.get('mysql', []), 32)
    need(all(DB.fullmatch(x) for x in pg + my), 'INVALID_DATABASE_NAME')
    if mode == 'config': need(not paths, 'CONFIG_MODE_TAKES_NO_PATHS')
    if mode == 'full': need(not paths,'FULL_SERVER_TAKES_NO_PATHS')
    if mode == 'system':
        for path in paths: need(absolute(path) != Path('/') and os.path.ismount(path), 'EXTRA_SYSTEM_SOURCE_MUST_BE_MOUNT')
    if mode in ('files','applications'): need(paths or dbs or pg or my, 'EMPTY_TASK')
    for path in paths + dbs: e.plan('files', [path])
    for path in dbs: need(absolute(path).is_file(), 'SQLITE_SOURCE_NOT_FILE')
    schedule = raw.get('schedule', 'manual'); need(schedule in ('manual', *INTERVAL), 'INVALID_SCHEDULE')
    retention = raw.get('retention', {'last': 7 if fmt=='rff' else 1})
    need(isinstance(retention, dict) and set(retention) <= {'last','hourly','daily','weekly','monthly'} and type(retention.get('last')) is int and retention['last'] >= (0 if fmt=='rff' else 1) and all(type(v) is int and 0 <= v <= 10000 for v in retention.values()), 'INVALID_RETENTION')
    old = task_get(e, name) if p.exists() else None
    # Changing source or repository creates a fresh retention namespace.
    result = {'id':name,'profile':raw['profile'],'mode':mode,'paths':paths,'sqlite':dbs,'postgresql':pg,'mysql':my,'schedule':schedule,'retention':retention}
    selection = ('profile','mode','paths','sqlite','postgresql','mysql')
    same = old and old.get('format','restic')==fmt and all(old.get(k) == result[k] for k in selection)
    if old and 'enabled' in old: result['enabled']=old['enabled']
    result['identity'] = old['identity'] if same else uuid.uuid4().hex
    result['schedule_since'] = old['schedule_since'] if same and old['schedule'] == schedule else time.time()
    if fmt=='rff':
        compression=raw.get('compression','balanced');encrypted=raw.get('encrypted',False);days=raw.get('max_age_days',0)
        need(compression in PROFILES and type(encrypted) is bool and type(days) is int and 0<=days<=36500 and set(retention)=={'last'},'INVALID_RFF_TASK_SETTINGS')
        result.update(format='rff',compression=compression,encrypted=encrypted,max_age_days=days)
        key=raw.get('key');need(encrypted or key is None,'RFF_KEY_UNEXPECTED')
        if encrypted:
            if key is None:
                need(same and old.get('encrypted'),'RFF_KEY_REQUIRED');key=direct_task_key(e,old)
            protection(key,ENVELOPE_MAGIC+b'\0'*32,b'',True)
            path=direct_key_path(e,result);tmp=path.with_name('.'+uuid.uuid4().hex)
            sftp_private(tmp,key);os.replace(tmp,path)
    atomic_json(p, result)
    if fmt=='rff' and not result['encrypted'] and same and old.get('encrypted'):
        direct_key_path(e,result).unlink(missing_ok=True)
    return result


def sqlite_open_paths(remote=None):
    # Capture evidence before quiescing applications. Only paths cross SSH.
    script = r"""
import glob,json,os,stat,sys
paths=set()
seen=set()
suffixes=tuple(sys.argv[1:])
for fd in glob.iglob('/proc/[0-9]*/fd/*'):
    try:p=os.readlink(fd)
    except OSError:continue
    for suffix in ('-wal','-shm','-journal'):
        if p.endswith(suffix):p=p[:-len(suffix)]
    if p in seen or not p.startswith('/') or not p.lower().endswith(suffixes):continue
    seen.add(p)
    try:
        with os.fdopen(os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as db:
            if stat.S_ISREG(os.fstat(db.fileno()).st_mode) and db.read(16)==b'SQLite format 3\0':paths.add(p)
    except OSError:continue
print(json.dumps(sorted(paths)))
"""
    args = ('-I', '-S', '-c', script, *SQLITE_SUFFIXES)
    result = remote('python3', *args) if remote else subprocess.check_output(
        (sys.executable, *args), text=True, timeout=60)
    return json.loads(result)


def sqlite_check(conn):
    conn.execute('PRAGMA trusted_schema=OFF')
    if conn.execute('PRAGMA quick_check(1)').fetchone() != ('ok',):
        return 'quick_check'
    conn.execute('SELECT count(*) FROM sqlite_schema').fetchone()
    return None


def sqlite_snapshot_check(path, work=None):
    """Check a staged DB, recovering any sidecars only in private storage."""
    sidecars = [Path(str(path) + suffix) for suffix in ('-wal', '-journal')]
    try:
        with contextlib.ExitStack() as stack:
            if work is not None and any(os.path.lexists(p) for p in sidecars):
                scratch = Path(stack.enter_context(tempfile.TemporaryDirectory(dir=work)))
                for item in (path, *sidecars):
                    if not os.path.lexists(item):
                        continue
                    if item.is_symlink() or not item.is_file():
                        return 'invalid sidecar'
                    shutil.copyfile(item, scratch / item.name)
                uri = (scratch / path.name).as_uri() + '?mode=rw'
            else:
                uri = path.as_uri() + '?mode=ro&immutable=1'
            conn = stack.enter_context(contextlib.closing(sqlite3.connect(uri, uri=True)))
            return sqlite_check(conn)
    except sqlite3.DatabaseError as exc:
        code = getattr(exc, 'sqlite_errorcode', 0) & 255
        if code in (sqlite3.SQLITE_IOERR, sqlite3.SQLITE_FULL, sqlite3.SQLITE_CANTOPEN):
            raise
        return getattr(exc, 'sqlite_errorname', 'SQLite error')


def sqlite_copy(source, target):
    need(absolute(source).is_file(), 'SQLITE_SOURCE_NOT_FILE')
    deadline = time.monotonic() + 1800
    def progress(status, remaining, total):
        need(time.monotonic() < deadline, 'SQLITE_BACKUP_TIMEOUT')
    with contextlib.closing(sqlite3.connect(Path(source).as_uri() + '?mode=ro', uri=True, timeout=5)) as src:
        with contextlib.closing(sqlite3.connect(target)) as dst:
            src.backup(dst, pages=256, progress=progress, sleep=0.1)
            need(sqlite_check(dst) is None, 'SQLITE_INTEGRITY_FAILED')


def logical_dump_command(kind,name,mysql=None,remote=False):
    need(DB.fullmatch(name), 'INVALID_DATABASE_NAME')
    if kind=='postgresql':
        return ['runuser' if remote else '/usr/sbin/runuser','-u','postgres','--',
                'pg_dump' if remote else '/usr/bin/pg_dump','--no-password','--format=custom','--dbname',name]
    need(kind=='mysql','DEPLOY_DATABASE_KIND_INVALID')
    exe=mysql or shutil.which('mysqldump') or shutil.which('mariadb-dump')
    need(exe,'MYSQL_DUMP_NOT_INSTALLED')
    return [exe,'--single-transaction','--quick','--routines','--events','--triggers','--databases','--',name]


def dump_database(kind, name, target):
    # Keep both capture adapters on the format consumed by env_database_restore.
    cmd=logical_dump_command(kind,name)
    env = {'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','HOME':'/root','LC_ALL':'C.UTF-8'}
    if kind == 'postgresql': env['HOME']='/var/lib/postgresql'
    with target.open('wb') as out:
        r = subprocess.run(cmd, stdout=out, stdin=subprocess.DEVNULL, env=env, timeout=3600)
    need(r.returncode == 0 and target.stat().st_size > 0, 'DATABASE_DUMP_FAILED_' + kind)


FAILED_SERVICES=['systemctl','list-units','--state=failed','--type=service','--plain','--no-legend','--no-pager','--full']
SYSTEMD_START_PROPERTIES='ActiveState,ConditionResult,Type,Result,ExecMainStatus,ExecMainStartTimestampMonotonic'


def systemd_properties(output):
    return dict(line.split('=',1) for line in output.splitlines() if '=' in line)


def systemd_oneshot_completed(data):
    started=data.get('ExecMainStartTimestampMonotonic','').lstrip('0')
    return (data.get('ConditionResult')!='no' and data.get('Type')=='oneshot' and
            data.get('Result')=='success' and data.get('ExecMainStatus')=='0' and started.isascii() and started.isdecimal())


def systemd_unit_ready(name,data):
    state=data.get('ActiveState')
    return data.get('ConditionResult')!='no' and (state=='active' or
            state=='inactive' and name.endswith('.service') and systemd_oneshot_completed(data))


def verify_started_unit(name,call):
    output=call(['systemctl','show','-p',SYSTEMD_START_PROPERTIES,name],capture=True,timeout=20)
    need(systemd_unit_ready(name,systemd_properties(output)),'DEPLOY_UNIT_NOT_ACTIVE')


def service_failures(output):
    if not isinstance(output,str) or len(output)>1024*1024:return None
    names=set()
    for line in output.splitlines():
        fields=line.split()
        if not fields:continue
        if len(fields)<3 or fields[2]!='failed':return None
        if ENV_UNIT.fullmatch(fields[0]):names.add(fields[0])
    return names


def service_snapshot(call):
    try:return service_failures(call(FAILED_SERVICES,capture=True,timeout=5))
    except (Failure,OSError,UnicodeError,subprocess.SubprocessError):return None


def service_comparison(items,inventory,current,before=None):
    # Compare observations only. An identical unit name doesn't prove an identical cause.
    commands=inventory.get('commands')
    entry=commands.get('failed_services') if isinstance(commands,dict) else None
    names=entry.get('names') if isinstance(entry,dict) and entry.get('ok') is True else None
    source=set(names) if isinstance(names,list) and all(isinstance(n,str) and ENV_UNIT.fullmatch(n) for n in names) else None
    monitored={x['name'] for x in items if x['kind'] in ('unit','unit-definition','unit-activate')}
    monitored.update(x['service'] for x in items if x.get('timer') and x.get('service'))
    def select(names):return sorted(names & monitored) if names is not None else None
    return dict(source=select(source),before=select(before),current=select(current),monitored=len(monitored))


VPN_NAME = re.compile(r'^(?:awg|tun|tap|wg|xray|tailscale|zt|vpn|amnezia|veth|docker|br-|virbr|cni|flannel|podman|vxlan|gre|sit|ip6tnl|lo$)',re.I)
VPN_KIND = {'tun','tap','wireguard','amneziawg','veth','vxlan','gre','ipip','sit','ip6tnl','gretap'}


def network_links(rows):
    if not isinstance(rows,list):raise ValueError('Invalid iproute2 link list')
    for row in rows:
        if not isinstance(row,dict):
            continue
        name = row.get('ifname')
        info = row.get('linkinfo')
        flags = row.get('flags')
        yield (name if isinstance(name,str) else '',
               info.get('info_kind') if isinstance(info,dict) else None,
               flags if isinstance(flags,list) else [],row)


def public_addresses(links,version):
    import ipaddress
    result = set()
    for name,kind,flags,link in network_links(links):
        if VPN_NAME.match(name) or (isinstance(kind,str) and kind in VPN_KIND):
            continue
        if 'LOOPBACK' in flags or 'POINTOPOINT' in flags:
            continue
        entries = link.get('addr_info')
        if not isinstance(entries,list):
            continue
        for item in entries:
            # iproute2 may open an object before filtering by scope, leaving {}.
            # Neither a peer nor the link-layer address identifies this host.
            if not isinstance(item,dict) or not isinstance(item.get('local'),str):
                continue
            if item.get('family') not in (None,'inet' if version==4 else 'inet6'):
                continue
            if item.get('scope','global')!='global' or any(item.get(k) for k in ('temporary','tentative','dadfailed','deprecated')):
                continue
            try:
                addr = ipaddress.ip_address(item['local'])
            except ValueError:
                continue
            if addr.version==version and addr.is_global and not addr.is_multicast:
                result.add(str(addr))
    return sorted(result)


def container_health(running,health,paused=False,restarting=False):
    if paused:return 'failed'
    if restarting or health=='starting':return 'waiting'
    return 'ready' if running and health in (None,'healthy') else 'failed'


def docker_health_line(line):
    fields=line.split()
    if len(fields)!=2:return 'failed'
    status,health=fields
    return container_health(status=='running',None if health=='none' else health,
                            status=='paused',status=='restarting')


def source_running(inventory):
    record=inventory.get('commands',{}).get('running_services',{})
    if not isinstance(record,dict) or record.get('ok') is not True:return None
    names=record.get('names')
    if isinstance(names,list) and all(isinstance(n,str) and ENV_UNIT.fullmatch(n) for n in names):
        return set(names)
    return None


def system_inventory():
    commands = {
        'disks': ['lsblk','-J','-o','NAME,PATH,SIZE,TYPE,FSTYPE,UUID,PARTUUID,MOUNTPOINTS'],
        'mounts': ['findmnt','-J','-o','TARGET,SOURCE,FSTYPE'],
        'packages': ['dpkg-query','-W','-f=${binary:Package}\\t${Version}\\n'],
        'units': ['systemctl','list-unit-files','--no-pager','--no-legend','--type=service'],
        'manual_packages': ['apt-mark','showmanual'],
        'dkms':['dkms','status'],
        'failed_services':FAILED_SERVICES,
        'running_services':['systemctl','list-units','--type=service','--state=running','--no-legend','--plain','--no-pager','--full'],
        'timers':['systemctl','list-unit-files','--type=timer','--no-legend','--no-pager'],
        'addresses':['ip','-j','-d','address','show'],
        'routes4':['ip','-j','-4','route','show','table','all'],
        'routes6':['ip','-j','-6','route','show','table','all'],
        'rules4':['ip','-j','-4','rule','show'],
        'rules6':['ip','-j','-6','rule','show'],
        'listeners':['ss','-H','-lntup'],
        'dependencies':['dpkg-query','-W','-f=${binary:Package}\\t${Depends}\\t${Pre-Depends}\\n'],
    }
    result = {'host': socket.gethostname(), 'captured_at': utc(), 'commands': {}, 'os_release': Path('/etc/os-release').read_text() if Path('/etc/os-release').is_file() else ''}
    for key, argv in commands.items():
        try:
            r = subprocess.run(argv, capture_output=True, text=True, timeout=20, stdin=subprocess.DEVNULL)
            result['commands'][key] = {'ok':r.returncode == 0 and len(r.stdout) <= 4*1024*1024, 'output':r.stdout[:4*1024*1024] if r.returncode == 0 else '', 'exit':r.returncode}
        except (OSError, UnicodeError, subprocess.SubprocessError): result['commands'][key] = {'ok':False,'output':''}
    # Store only relevant service names and state, never unit descriptions.
    record=result['commands']['failed_services']
    names=service_failures(record['output']) if record['ok'] else None
    record.update(ok=names is not None,output='',names=sorted(names or ()))
    record=result['commands']['running_services']
    rows=[line.split() for line in record['output'].splitlines() if line.strip()]
    valid=record['ok'] and all(len(r)>=4 and r[2:4]==['active','running'] for r in rows)
    record.update(ok=valid,output='',names=sorted({r[0] for r in rows if ENV_UNIT.fullmatch(r[0])}) if valid else [])
    record=result['commands']['addresses']
    if record['ok']:
        try:
            links=json.loads(record['output'])
            result['public_addresses']={str(v):public_addresses(links,v) for v in (4,6)}
        except ValueError:record['ok']=False
    linger=Path('/var/lib/systemd/linger')
    try:result['linger']=sorted(p.name for p in linger.iterdir() if p.is_file())
    except FileNotFoundError:result['linger']=[]
    except OSError:result['linger']=None
    result['kernel']=os.uname().release
    result['machine']=os.uname().machine
    try:
        runtime=archive_runtime(recovery_probe)
        if len(json.dumps(runtime))<=2*1024*1024:result['recovery_runtime']=runtime
    except (Failure,OSError,ValueError,ImportError,subprocess.SubprocessError):
        result['recovery_runtime']=None
    result['python_abi']=sys.implementation.cache_tag
    result['libc']=os.confstr('CS_GNU_LIBC_VERSION')
    # Keep a declarative DKMS inventory in RFF metadata.  Kernel build
    # artifacts are intentionally not treated as portable; recovery rebuilds
    # selected sources for the target kernel instead.
    try:
        import migration
        def probe(*args):
            return subprocess.check_output(args,text=True,stderr=subprocess.PIPE,errors='replace')
        source_rows=migration.probe_dkms_sources(probe)
        source=dict(kernel=result['kernel'],dkms=result['commands']['dkms'].get('output',''),
                    dkms_modules=source_rows,dkms_loaded=migration.parse_loaded_modules(
                        subprocess.check_output(['sh','-c','cat /proc/modules 2>/dev/null || true'],
                                                text=True,stderr=subprocess.PIPE,errors='replace')))
        result['dkms_sources']=source_rows
        result['dkms_required']=migration.dkms_requirements(source)
        result['dkms_selection_error']=''
    except (Failure,OSError,ValueError,ImportError,RuntimeError,subprocess.SubprocessError) as exc:
        result['dkms_sources']=[]
        result['dkms_required']=[]
        result['dkms_selection_error']=str(exc)[:160]
    result['dkms_headers']=[str(p.parent.parent.relative_to('/lib/modules'))
                            for p in Path('/lib/modules').glob('*/build/Makefile') if p.is_file()]
    result['dkms_boot_kernel']=''
    for link in (Path('/vmlinuz'),Path('/boot/vmlinuz')):
        try:
            target=link.resolve(strict=True)
            if target.name.startswith('vmlinuz-'):
                result['dkms_boot_kernel']=target.name[len('vmlinuz-'):];break
        except OSError:continue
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
    networks=[];network_ids=call('network','ls','-q')
    if network_ids is not None and 0<len(network_ids)<=128:
        for raw_network in call('network','inspect','--format','{{json .}}',*network_ids) or []:
            try:
                obj=json.loads(raw_network)
                row={k:obj.get(k) for k in ('Name','Id','Driver','Scope','EnableIPv6','Internal','Ingress','ConfigOnly')}
                # Retain supported settings only. Never copy arbitrary driver secrets.
                try:row['Options']=bridge_options(obj)
                except Failure:
                    row.update(Options={},UnsupportedOptions=True)
                ipam=obj.get('IPAM') or {};pool=[]
                for config in ipam.get('Config') or []:
                    if not isinstance(config,dict):continue
                    pool.append({**{k:config.get(k) for k in ('Subnet','Gateway')},'UnsupportedOptions':any(bool(v) for k,v in config.items() if k not in ('Subnet','Gateway'))})
                row['IPAM']={'Driver':ipam.get('Driver'),'Options':bool(ipam.get('Options')),'Config':pool};networks.append(row)
            except (ValueError,TypeError,AttributeError):continue
    return {'available':True,'containers':containers,'volumes':volumes,'networks':networks,'volume_inspection_ok':volume_ok,'truncated':len(raw)>128 or len(names)>128,'consistency':'live-files-only; database dumps are separate'}


def application_inventory():
    candidates = {'nginx':['/etc/nginx','/var/www'], 'docker':['/etc/docker','/var/lib/docker/volumes'], 'postgresql':['/etc/postgresql'], 'mysql':['/etc/mysql'], 'routerforge-server':['/opt/routerforge-server','/etc/routerforge-server'], 'hermes':['/home/hermes/.hermes'], 'x-ui':['/etc/x-ui','/usr/local/x-ui']}
    result=[{'id':k,'paths':[p for p in paths if Path(p).exists()]} for k,paths in candidates.items() if any(Path(p).exists() for p in paths)]
    docker=docker_inventory()
    if docker.get('available'):
        row=next((x for x in result if x['id']=='docker'),None)
        if row is None: row={'id':'docker','paths':[]}; result.append(row)
        row['inventory']=docker
    return result


def full_server_plan(e, mountinfo=None):
    """Root filesystem plus distinct local block-backed mounts (and ZFS).

    Remote, virtual, duplicate and backup-destination mounts are not sources.
    Existing 'system' tasks retain their explicitly selected source policy.
    """
    plan=e.plan('system',[])
    excludes=[Path(x) for x in plan['excludes']]
    storage_mounts=[Path(p['mount']) for p in e.list_profiles() if p.get('backend','local')=='local' and p.get('mount')]
    excludes.extend(storage_mounts)
    plan['excludes']=sorted({str(x) for x in excludes})
    mountinfo=Path('/proc/self/mountinfo').read_text(encoding='utf-8') if mountinfo is None else mountinfo
    rows=[]
    for line in mountinfo.splitlines():
        left,sep,right=line.partition(' - ')
        l=left.split();r=right.split()
        if sep and len(l)>=6 and len(r)>=3:
            rows.append((Path(linux_path(l[4])),l[2],linux_path(l[3]),r[0],linux_path(r[1])))
    # The root must be present in mountinfo; do not silently make a partial plan.
    need(any(row[0]==Path('/') for row in rows),'FULL_SERVER_ROOT_MOUNT_MISSING')
    selected=[]; skipped=[]; seen={(dev,fsroot) for target,dev,fsroot,fstype,source in rows if target==Path('/')}
    for target,dev,fsroot,fstype,source in sorted(rows,key=lambda x:(len(x[0].parts),str(x[0]))):
        if target==Path('/'):continue
        reason=None
        if any(within(target,x) for x in storage_mounts):reason='backup-destination'
        elif any(within(target,x) for x in excludes if x not in (Path('/mnt'),Path('/media'))):reason='excluded'
        elif fstype in ('squashfs','iso9660','udf') or source.startswith('/dev/loop'):reason='mounted-image'
        elif not (source.startswith('/dev/') or fstype=='zfs'):reason='not-local-disk'
        elif fsroot!='/' and fstype not in ('btrfs','zfs'):reason='bind-subtree'
        elif (dev,fsroot) in seen:reason='duplicate-filesystem'
        if reason:
            skipped.append({'target':str(target),'reason':reason});continue
        # Keep the canonical-path contract for real selected local filesystems.
        need(target.is_absolute() and target!=Path('/'),'FULL_SERVER_MOUNT_INVALID')
        selected.append(str(target));seen.add((dev,fsroot))
    plan.update(mode='full',sources=['/',*selected],local_mounts=selected,
                mount_boundaries=sorted({str(row[0]) for row in rows if row[0]!=Path('/')}),
                skipped_mounts=skipped)
    return plan


def sqlite_candidates(plan,notes):
    # Only real local application trees. Never follow links or enter an
    # excluded repository, nested mount, Docker layer or remote filesystem.
    boundaries=set(plan.get('mount_boundaries',()))
    mounts=set(plan.get('local_mounts',()))
    excludes=set(plan['excludes'])
    def problem(_):notes.add('SQLite: incomplete directory scan')
    blocked=boundaries-mounts
    for base in ('/etc','/opt','/home','/root','/srv','/usr/local','/var/www','/var/lib'):
        folder=Path(base)
        if folder.resolve()!=folder or not folder.is_dir():continue
        if any(str(x) in excludes or str(x) in blocked for x in (folder,*folder.parents)):continue
        for parent,dirs,files in os.walk(base,onerror=problem):
            dirs[:]=[d for d in dirs if os.path.join(parent,d) not in excludes and os.path.join(parent,d) not in blocked and os.path.join(parent,d) not in ('/var/lib/containerd','/var/lib/docker/overlay2','/var/lib/docker/buildkit','/var/lib/docker/image')]
            for leaf in files:
                if not leaf.lower().endswith(SQLITE_SUFFIXES):continue
                path=os.path.join(parent,leaf)
                if path in excludes or path in boundaries:continue
                try:
                    st=os.lstat(path)
                    if not stat.S_ISREG(st.st_mode) or st.st_size<100:continue
                    with open(path,'rb') as src:
                        if src.read(len(SQLITE_HEADER))!=SQLITE_HEADER:continue
                    absolute(path)
                    if st.st_nlink!=1:notes.add('SQLite: linked database retained as files');continue
                    yield path
                except (Failure,OSError):notes.add('SQLite: database scan incomplete')


def local_sql(kind,notes):
    if kind=='postgresql':
        if not Path('/run/postgresql').is_dir() and not Path('/var/lib/postgresql').is_dir():return []
        cmd=['/usr/sbin/runuser','-u','postgres','--','/usr/bin/psql','-X','-w','-At','-d','postgres','-c','SELECT datname FROM pg_database WHERE datallowconn AND NOT datistemplate']
    else:
        if not Path('/run/mysqld').is_dir() and not Path('/var/lib/mysql').is_dir():return []
        cmd=[shutil.which('mysql') or shutil.which('mariadb') or 'mysql','--protocol=socket','-N','-B','-e','SHOW DATABASES']
    try:
        r=subprocess.run(cmd,capture_output=True,text=True,timeout=25,stdin=subprocess.DEVNULL,env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','HOME':'/root','LC_ALL':'C.UTF-8'})
        if r.returncode:raise Failure('DATABASE_LIST_FAILED')
        names=[]
        for name in r.stdout.splitlines():
            if name.lower() in (('postgres','template0','template1') if kind=='postgresql' else ('mysql','sys','performance_schema','information_schema')):continue
            if DB.fullmatch(name):names.append(name)
            else:notes.add(kind+': unsupported database name')
        return sorted(set(names))
    except (Failure,OSError,UnicodeError,subprocess.SubprocessError):
        notes.add(kind+': local database discovery unavailable')
        return []


def auto_databases(t,plan,stage,manifest):
    notes=set()
    active=set(sqlite_open_paths())
    for kind in ('sqlite','postgresql','mysql'):
        candidates=sqlite_candidates(plan,notes) if kind=='sqlite' else local_sql(kind,notes)
        i=len(t[kind])
        for source in candidates:
            if source in t[kind]:continue
            if i>=1024:
                need(kind!='sqlite' or source not in active,'SQLITE_ACTIVE_CAPTURE_LIMIT / '+source)
                notes.add(kind+': capture limit reached')
                continue
            name='%s-%03d.%s'%(kind,i,{'sqlite':'db','postgresql':'dump','mysql':'sql'}[kind]);i+=1
            dst=stage/name
            entry=dict(type=kind,file=name,automatic=True)
            try:
                if kind=='sqlite':
                    st=os.stat(source,follow_symlinks=False)
                    sqlite_copy(source,dst)
                    entry.update(source=source,uid=st.st_uid,gid=st.st_gid,mode=st.st_mode&0o777)
                    plan['excludes'].extend(source+x for x in ('','-wal','-shm','-journal'))
                else:
                    dump_database(kind,source,dst);entry['database']=source
                    try:entry['db_grants']=env_db_grants(kind,source)
                    except (Failure,OSError,ValueError,subprocess.SubprocessError):print('WARNING: DB grants unavailable',flush=True)
                manifest['databases'].append(entry)
            except Cancelled:raise
            except (Failure,OSError,sqlite3.Error,subprocess.SubprocessError):
                dst.unlink(missing_ok=True)
                if kind=='sqlite' and source in active:
                    raise Failure('SQLITE_ACTIVE_CAPTURE_FAILED / '+source) from None
                notes.add(kind+': automatic dump failed')
                print('WARNING: AUTO DATABASE FAILED /',kind,source,flush=True)
    manifest['capture_warnings']=sorted(notes)
    for note in sorted(notes):print('WARNING:',note,flush=True)
    print('DATABASE CAPTURE /',len(manifest['databases']),'WARNINGS /',len(notes),flush=True)
    plan['capture_warnings']=len(notes)


def materialize_sqlite(root,manifest_path):
    manifest=deploy_inside(root,'/'+manifest_path)
    content=json.loads(deploy_read(root,'/'+manifest_path))
    for db in content.get('databases',[]):
        if db.get('type')!='sqlite' or db.get('automatic') is not True:continue
        need(re.fullmatch(r'sqlite-[0-9]{3,}\.db',db['file']),'DEPLOY_SQLITE_MANIFEST_INVALID')
        src=deploy_inside(root,'/'+str(manifest.parent.relative_to(root))+'/'+db['file'])
        dst=deploy_inside(root,db['source'])
        need(src.is_file() and dst.parent.is_dir() and not deploy_exists(dst),'DEPLOY_SQLITE_TARGET_INVALID')
        for k in ('uid','gid'):need(type(db[k]) is int and 0<=db[k]<4294967295,'DEPLOY_SQLITE_OWNER_INVALID')
        need(sqlite_snapshot_check(src) is None,'DEPLOY_SQLITE_INTEGRITY_FAILED')
        with src.open('rb') as reader,dst.open('xb') as writer:shutil.copyfileobj(reader,writer,1024*1024)
        os.chown(dst,db['uid'],db['gid']);dst.chmod(db['mode']&0o777)


def task_backup(e, t, queued_key=None):
    spec = e.profile(t['profile'])
    if t.get('format')=='rff': RFFProgress(spec.get('backend')=='sftp').begin('prepare')
    e.destination(spec)
    mode = t['mode']; paths = t['paths']
    if mode=='full':
        plan=full_server_plan(e)
        print('PHASE: FULL SERVER / '+', '.join(plan['sources']),flush=True)
    elif mode in ('config','system'):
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
    capture_needed = mode in ('system','full') or bool(t['sqlite'] or t['postgresql'] or t['mysql'])
    sink=lambda p:direct_backup(e,t,p,queued_key) if t.get('format')=='rff' else e.backup(spec,mode,paths,p,'rfs-task-'+t['identity'])
    if not capture_needed: return sink(plan)
    private_dir(e.capture)
    stage = e.capture / t['identity']
    if stage.exists() or stage.is_symlink():
        private_dir(stage); shutil.rmtree(stage)
    private_dir(stage)
    try:
        manifest = {'task':t['id'],'created_at':utc(),'databases':[], 'consistency':'per-database; other files live', 'restore_note':'Use logical database dumps, not live physical database files. MySQL transaction consistency requires transactional tables and no concurrent DDL.'}
        if mode in ('system','full'):
            if mode=='full':
                manifest['scope']={'mode':'full','sources':plan['sources'][:], 'excludes':plan['excludes'][:], 'skipped_mounts':plan['skipped_mounts'], 'atomic_snapshot':False,'bare_metal_restore':False}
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
                database={'type':kind,'database':db,'file':name}
                try:database['db_grants']=env_db_grants(kind,db)
                except (Failure,OSError,ValueError):print('WARNING: DB grants unavailable',flush=True)
                manifest['databases'].append(database)
        if mode=='full' and '/' in plan['sources'] and t.get('format')=='rff':auto_databases(t,plan,stage,manifest)
        atomic_json(stage/'manifest.json',manifest)
        plan['excludes'].remove(str(e.capture))
        # Only the current private staging directory can be captured. Credentials remain under e.root.
        plan['excludes'].extend(str(p) for p in e.capture.iterdir() if p != stage)
        plan['sources'].append(str(stage)); plan['excludes'] = sorted(set(plan['excludes']))
        plan['consistency'] = manifest['consistency']
        return sink(plan)
    finally: shutil.rmtree(stage)


def retention(e, t, apply=False, capture=False):
    if t.get('format')=='rff':
        need(not apply,'RFF_ROTATION_RUNS_AFTER_SUCCESS');return direct_rotation_preview(e,t)['preview']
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


def recovery_result(verified,warnings=False):
    return 'partial' if not verified else 'warnings' if warnings else 'success'


def unit_active(ident):
    r = subprocess.run(['/usr/bin/systemctl','show',unit_name(ident),'--property=ActiveState','--value'],capture_output=True,text=True,timeout=10)
    need(r.returncode == 0 or r.stdout.strip() == 'inactive', 'SYSTEMD_STATUS_UNAVAILABLE')
    return r.stdout.strip() in ('activating','active','reloading','deactivating')


def observed_run_state(run):
    state=run['state']
    if state not in TERMINAL and time.time()-run['created_epoch']>30 and not unit_active(run['id']):
        return 'interrupted'
    return state


@contextlib.contextmanager
def target_deploy_lock(e,operation):
    if operation not in ('recovery-deploy','swap-size'):
        yield
        return
    # Live Migrator may dispatch this engine while holding the target
    # lock. Acquire the shared target lock before the engine lock.
    import migration
    root=private_dir(e.root.parent/'migration')
    try:
        lock=migration.recovery_target_lock(root)
    except BlockingIOError:
        raise Failure('BACKUP_ENGINE_BUSY') from None
    with lock:
        state=migration.api_read(root/'current.json')
        need(not state.get('fenced') or state.get('phase') in ('done','cancelled','returned'),'BACKUP_ENGINE_BUSY')
        task=migration.api_read(root/'api.json')
        need(task.get('op')=='check' or not migration.api_task_active(task),'BACKUP_ENGINE_BUSY')
        yield


def recovery_space(folder,required):
    available=shutil.disk_usage(folder).free
    require(available>required,f'RECOVERY_INSUFFICIENT_SPACE / {required} / {available}')


def recovery_precheck(work,stage,meta):
    # Older archives carry only the compressed size. Always check the scanned size again.
    size=meta['bytes']
    extra=meta.get('required_stage_bytes')
    if type(extra) is not int or extra<=0:extra=0
    if work.stat().st_dev==stage.stat().st_dev:recovery_space(work,size+extra)
    else:
        recovery_space(work,size)
        if extra:recovery_space(stage,extra)


def cleanup_stage(e,ident):
    # Called only by the worker under the exclusive engine lock.
    root,_,_=deploy_stage(e,ident)
    folder=root.parent
    for line in Path('/proc/self/mountinfo').read_text().splitlines():
        mount=line.split()[4]
        need(mount!=str(folder) and not mount.startswith(str(folder)+'/'),'RECOVERY_STAGE_MOUNTED')
    row=run_get(e,ident)
    before=shutil.disk_usage(e.restores).free
    print('RECOVERY / CLEANUP / '+ident,flush=True)
    shutil.rmtree(folder)
    row['recovery']['stage']=None
    row.pop('result_target',None)
    row['removed_at']=utc()
    atomic_json(run_path(e,ident),row)
    return max(0,shutil.disk_usage(e.restores).free-before)


def run_status(e, ident, log=False):
    r = run_get(e,ident)
    if r.get('operation')=='recovery-stage' and (r.get('recovery') or {}).get('stage'):
        stage=Path(r['recovery']['stage'])
        if stage.parent.parent!=e.restores or not stage.is_dir():r['recovery']['stage']=None
    state=observed_run_state(r)
    if state=='interrupted' and r['state']!=state:
        r['state']=state
        r['interrupted_at']=utc()
        (e.runs/(ident+'.rff-key')).unlink(missing_ok=True)
    if log:
        path=e.runs/(ident+'.log')
        if path.is_file():
            with path.open('rb') as f:
                f.seek(max(0,path.stat().st_size-16384)); r['log_tail']=f.read(16384).decode('utf-8','replace')
        else: r['log_tail']=''
        for line in reversed(r['log_tail'].replace('\r','\n').splitlines()):
            try: event=json.loads(line)
            except ValueError: continue
            if isinstance(event,dict) and event.get('message_type')=='rff_progress':
                phases=event.get('phases');started=event.get('phase_started')
                if phases not in (RFFProgress(False).phases,RFFProgress(True).phases,RECOVERY_PHASES,DEPLOY_PHASES,DEPLOY_PHASES_V1) or event.get('phase') not in phases or type(started) not in (int,float) or not 0<started<=time.time()+60:continue
                fields=('message_type','phase','phases','phase_started','entries','copy_files','archive_bytes','bytes_done','total_bytes','rate_bytes','archive_size','rotation_warnings','integrity_warnings','step','durations','files_done','total_files','items_total','item','detail_steps')
                progress={k:event[k] for k in fields if k in event}
                end=time.time()
                terminal_time=r.get('finished') or r.get('interrupted_at')
                if r['state'] in TERMINAL and terminal_time:
                    try: end=dt.datetime.fromisoformat(terminal_time.replace('Z','+00:00')).timestamp()
                    except (ValueError,TypeError): pass
                if r.get('phase_times'):progress['durations']=r['phase_times']
                progress['phase_seconds']=max(0,int(end-progress['phase_started']))
                progress['run_seconds']=max(0,int(end-r['created_epoch']))
                r['progress']=progress;break
            if isinstance(event,dict) and event.get('message_type') in ('status','summary'):
                r['progress']={k:event[k] for k in ('message_type','percent_done','total_files','files_done','total_bytes','bytes_done','seconds_elapsed','seconds_remaining','snapshot_id') if k in event}; break
    return r


def runs(e):
    data = [run_get(e,p.stem) for p in e.runs.glob('*.json') if RUN_ID.fullmatch(p.stem)]
    return sorted(data,key=lambda x:x['created_epoch'],reverse=True)


def start(e, operation, name, snapshot=None, scheduled=False, portable=None):
    target_jobs=('dependency-install','recovery-deploy','recovery-cleanup','migration','swap-size')
    need(operation in ('backup','check','restore','portable-export','recovery-stage',*target_jobs), 'INVALID_OPERATION')
    with target_deploy_lock(e,operation),e.lock():
        lifecycle_idle(e)
        t = task_get(e,name) if operation=='backup' else None
        profile = t['profile'] if t else name
        spec = e.profile(profile) if operation not in ('recovery-stage',*target_jobs) else None
        if t:
            need(t.get('enabled',True),'TASK_PAUSED')
            need(spec.get('enabled',True),'STORAGE_PAUSED')
        if operation=='migration':
            need(re.fullmatch('[a-f0-9]{32}',name) and snapshot in ('prepare','publish','undo'),'INVALID_MIGRATION')
        elif operation=='dependency-install':
            need(name in DEPENDENCY_PACKAGES,'DEPENDENCY_UNSUPPORTED')
        elif operation=='swap-size':
            need(snapshot=='auto' or type(snapshot) is int and snapshot>0,'SWAP_INVALID_SIZE')
        elif operation=='recovery-cleanup':
            deploy_stage(e,snapshot)
        elif operation=='recovery-deploy':
            need(isinstance(portable,dict) and set(portable)=={'digest','items'},'DEPLOY_REQUEST_INVALID')
            deploy_selection(deploy_plan(e,snapshot),portable['digest'],portable['items'])
        elif operation=='recovery-stage':
            need(isinstance(portable,dict) and set(portable)=={'storage','key'},'RECOVERY_REQUEST_INVALID')
            storage=portable['storage'];key=portable['key']
            need(rff_storage_valid(storage) and isinstance(snapshot,str) and RFF_ID.fullmatch(snapshot),'RECOVERY_REQUEST_INVALID')
            need(key is None or isinstance(key,str) and re.fullmatch(r'[a-fA-F0-9]{64}',key),'RFF_KEY_INVALID')
            if storage.startswith('nas:'): e.profile(storage[4:])
            rff_dependencies()
        else: e.destination(spec)
        if operation in target_jobs:pass
        elif operation=='recovery-stage' or t and t.get('format')=='rff':rff_dependencies()
        else:
            need(not direct_profile(spec),'RESTIC_REPOSITORY_REQUIRED')
            need(e.restic,'RESTIC_NOT_INSTALLED')
        if operation in ('restore','portable-export'): need(isinstance(snapshot,str) and SNAPSHOT.fullmatch(snapshot),'EXACT_FULL_SNAPSHOT_ID_REQUIRED')
        if operation=='portable-export':
            need(isinstance(portable,dict),'RFF_EXPORT_REQUEST_REQUIRED')
            storage=portable['storage']; compression=portable['compression']; key=portable['key']
            rff_validate_export(name,snapshot,compression,key,storage)
            rff_dependencies()
            if not remote_rff(e,storage):rff_catalog(e,storage,create=True)
        ident=uuid.uuid4().hex
        data={'id':ident,'operation':operation,'profile':profile,'task':t,'snapshot':snapshot,'scheduled':scheduled,'state':'queued','created_epoch':time.time(),'created':utc()}
        if operation=='recovery-deploy':data.update(deploy_digest=portable['digest'],deploy_items=portable['items'])
        file=run_path(e,ident); log=e.runs/(ident+'.log')
        fd=os.open(log,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600); os.close(fd)
        secret=e.runs/(ident+'.rff-key')
        try:
            if operation in ('portable-export','recovery-stage'):
                data.update(storage=storage,encrypted=key is not None)
                if operation=='portable-export':data['compression']=compression
                if key is not None:
                    # Only the private worker consumes this file. Never put the key in run JSON or logs.
                    fd=os.open(secret,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
                    with os.fdopen(fd,'w',encoding='ascii') as f: f.write(key)
            if t and t.get('format')=='rff' and t.get('encrypted'):
                sftp_private(secret,direct_task_key(e,t))
            atomic_json(file,data)
            subprocess.run(['/usr/bin/systemd-run','--quiet','--unit='+unit_name(ident),'--property=Type=exec','--property=KillMode=control-group','--property=TimeoutStopSec=30s','--property=StandardOutput=append:'+str(log),'--property=StandardError=append:'+str(log),'/usr/bin/python3','-B',APP,'execute',ident],check=True,timeout=20,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
        except BaseException:
            secret.unlink(missing_ok=True)
            data['state']='failed'; data['error']='WORKER_START_FAILED'; atomic_json(file,data); raise
        return data


def execute(e, ident):
    # systemd-run returns after exec, then the launching process releases the engine lock.
    operation=run_get(e,ident)['operation']
    deadline=time.monotonic()+30
    while True:
        try:
            with target_deploy_lock(e,operation),e.lock():
                data=run_get(e,ident); need(data['state']=='queued','RUN_NOT_QUEUED')
                RFFProgress.reset_worker()
                data['state']='running'; data['started']=utc(); atomic_json(run_path(e,ident),data)
                try:
                    if data['operation']=='backup':
                        if data['task'].get('format')=='rff' and data['task'].get('encrypted'):
                            secret=e.runs/(ident+'.rff-key');key=secret.read_text(encoding='ascii');secret.unlink()
                            result=task_backup(e,data['task'],key)
                        else:result=task_backup(e,data['task'])
                        if data['task'].get('format')=='rff':data.update(result_archive=result,storage='nas:'+data['profile'])
                        else:data['result_snapshot']=result
                    elif data['operation']=='dependency-install': install_dependency(data['profile'])
                    elif data['operation']=='swap-size':
                        import swap_manager
                        try:data['swap']=swap_manager.SwapManager().change('size',data['snapshot'])
                        except swap_manager.Failure as exc:raise Failure(str(exc)) from exc
                    elif data['operation']=='migration':
                        import migration
                        import backup as engine_module
                        try:
                            migration.worker(data['profile'],data['snapshot'])
                        except (ValueError,engine_module.Failure) as exc:
                            raise Failure(str(exc)) from exc
                    elif data['operation']=='recovery-cleanup':data['freed_bytes']=cleanup_stage(e,data['snapshot'])
                    elif data['operation']=='recovery-deploy': deploy_execute(e,data)
                    elif data['operation']=='check': e.check(e.profile(data['profile']))
                    elif data['operation']=='restore': data['result_target']=e.restore(e.profile(data['profile']),data['snapshot'])
                    elif data['operation']=='portable-export':
                        secret=e.runs/(ident+'.rff-key')
                        try: key=secret.read_text(encoding='ascii') if data['encrypted'] else None
                        finally: secret.unlink(missing_ok=True)
                        result=rff_export(e,data['profile'],data['snapshot'],data['compression'],key,data['encrypted'],data['storage'],locked=True)
                        data['result_archive']=result['id']
                    elif data['operation']=='recovery-stage':
                        secret=e.runs/(ident+'.rff-key')
                        try: key=secret.read_text(encoding='ascii') if data['encrypted'] else None
                        finally: secret.unlink(missing_ok=True)
                        result=recovery_prepare(e,data['snapshot'],data['storage'],key,True,locked=True)
                        data['recovery']={k:result[k] for k in ('archive','source_os','target_os','source_host','entries','logical_bytes','estimated_data_bytes','device_nodes','database_dumps','os_compatible','archive_sha256','stage','live_apply')}
                        data['recovery'].update(archive_time=result.get('archive_time'),archive_bytes=result.get('archive_bytes'))
                        data['result_target']=result['stage']
                    else: raise Failure('INVALID_OPERATION')
                    data['state']='success'
                except BaseException as exc:
                    data['state']='cancelled' if isinstance(exc,Cancelled) else 'failed'; data['error']=str(exc) if isinstance(exc,(Failure,RFFError)) else type(exc).__name__; raise
                finally:
                    (e.runs/(ident+'.rff-key')).unlink(missing_ok=True)
                    timing=RFFProgress.finish_worker()
                    if timing:data['phase_times']=timing
                    data['finished']=utc(); atomic_json(run_path(e,ident),data)
                return
        except Failure as exc:
            if str(exc) != 'BACKUP_ENGINE_BUSY' or time.monotonic() >= deadline: raise
            time.sleep(.2)


def cancel(e, ident):
    data=run_get(e,ident)
    need(data['state'] not in TERMINAL,'RUN_ALREADY_FINISHED')
    need(data['operation']!='dependency-install','DEPENDENCY_INSTALL_NOT_CANCELLABLE')
    need(data['operation'] not in ('recovery-deploy','recovery-cleanup','migration','swap-size'),'DEPLOY_NOT_CANCELLABLE')
    need(unit_active(ident),'RUN_NOT_ACTIVE')
    subprocess.run(['/usr/bin/systemctl','stop',unit_name(ident)],check=True,timeout=45,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
    data=run_get(e,ident)
    (e.runs/(ident+'.rff-key')).unlink(missing_ok=True)
    if data['state'] not in TERMINAL:
        data['state']='cancelled'; data['finished']=utc(); atomic_json(run_path(e,ident),data)
    return data


def tick(e):
    if e.busy(): return {'state':'busy'}
    history=runs(e); now=time.time()
    for t in tasks(e):
        if t['schedule']=='manual' or not t.get('enabled',True) or not e.profile(t['profile']).get('enabled',True): continue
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
        result=direct_local_add(e,name,str(repo),str(target),spec['initialize']) if spec.get('format')=='rff' else e.add(name,str(repo),str(target),spec['password'],spec['initialize'])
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


# Managed SFTP: private per-profile SSH configuration; no global SSH changes.
def sftp_endpoint(spec):
    need(isinstance(spec,dict), 'SFTP_ENDPOINT_INVALID')
    host=spec.get('host'); port=spec.get('port')
    need(isinstance(host,str) and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.-]{0,252}',host) and '..' not in host and not host.endswith('.'), 'SFTP_HOST_INVALID')
    need(type(port) is int and 1<=port<=65535, 'SFTP_PORT_INVALID')
    return host.lower(),port


def sftp_keys(spec):
    host,port=sftp_endpoint(spec)
    need(shutil.which('ssh-keyscan') is not None, 'SFTP_OPENSSH_CLIENT_REQUIRED')
    try:
        p=subprocess.run(['ssh-keyscan','-T','5','-p',str(port),'-t','ed25519,ecdsa,rsa',host],capture_output=True,text=True,timeout=18)
    except subprocess.TimeoutExpired: raise Failure('SFTP_CONNECTION_TIMEOUT') from None
    keys={}
    for line in p.stdout.splitlines():
        parts=line.split()
        if len(parts)!=3 or parts[1] not in ('ssh-ed25519','ecdsa-sha2-nistp256','ecdsa-sha2-nistp384','ecdsa-sha2-nistp521','ssh-rsa'): continue
        try: raw=base64.b64decode(parts[2],validate=True)
        except ValueError: continue
        if not raw or len(raw)>16384: continue
        fp='SHA256:'+base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip('=')
        keys[fp]={'algorithm':parts[1],'fingerprint':fp,'key':parts[2]}
    need(keys,'SFTP_HOST_UNREACHABLE_OR_NO_HOST_KEY')
    return sorted(keys.values(),key=lambda x:(x['algorithm']!='ssh-ed25519',x['algorithm'],x['fingerprint']))


def sftp_probe(spec):
    need(isinstance(spec,dict) and set(spec)=={'host','port'}, 'SFTP_ENDPOINT_INVALID')
    return [{'algorithm':x['algorithm'],'fingerprint':x['fingerprint']} for x in sftp_keys(spec)]


def sftp_credentials(spec):
    need(isinstance(spec,dict) and set(spec)=={'host','port','username','auth','secret','fingerprint'}, 'SFTP_CREDENTIALS_INVALID')
    host,port=sftp_endpoint(spec); user=spec['username']; secret=spec['secret']; auth=spec['auth']; fp=spec['fingerprint']
    need(isinstance(user,str) and re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.@-]{0,127}',user), 'SFTP_USERNAME_INVALID')
    need(auth in ('password','key') and isinstance(secret,str) and 0<len(secret)<=16000 and '\x00' not in secret, 'SFTP_CREDENTIALS_INVALID')
    if auth=='password': need(len(secret)<=1024 and '\n' not in secret and '\r' not in secret, 'SFTP_PASSWORD_INVALID')
    else: need(secret.startswith('-----BEGIN ') and 'PRIVATE KEY-----' in secret.split('\n')[0], 'SFTP_PRIVATE_KEY_INVALID')
    need(isinstance(fp,str) and re.fullmatch(r'SHA256:[A-Za-z0-9+/]{43}',fp), 'SFTP_CONFIRM_HOST_KEY_REQUIRED')
    alias='rfs-'+hashlib.sha256(f'{user}@{host}:{port}'.encode()).hexdigest()[:32]
    return host,port,user,auth,secret,fp,alias


def sftp_path(path, root=False):
    # Normalize harmless separators, never normalize away traversal segments.
    need(isinstance(path,str) and path.startswith('/') and len(path)<=1024
         and re.fullmatch(r'/[A-Za-z0-9_./-]*',path) is not None
         and '..' not in path.split('/'),'INVALID_SFTP_PATH')
    path='/'+ '/'.join(part for part in path.split('/') if part not in ('','.'))
    if root and path=='/': return path
    need(path!='/','INVALID_SFTP_PATH')
    remote_repository('sftp','sftp:storage:'+path)
    return path


def sftp_private(path, data, mode=0o600):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,mode)
    with os.fdopen(fd,'w',encoding='utf-8') as f: f.write(data)


def sftp_configure(p, spec):
    host,port,user,auth,secret,fp,alias=sftp_credentials(spec)
    key=next((x for x in sftp_keys(spec) if x['fingerprint']==fp),None)
    need(key is not None,'SFTP_HOST_KEY_CHANGED')
    sftp_private(p/'sftp-known-hosts',f"{alias} {key['algorithm']} {key['key']}\n")
    lines=[f'Host {alias}',f'    HostName {host}',f'    Port {port}',f'    User {user}',f'    HostKeyAlias {alias}',
        f'    UserKnownHostsFile {p}/sftp-known-hosts','    GlobalKnownHostsFile /dev/null','    StrictHostKeyChecking yes','    UpdateHostKeys no',
        '    CheckHostIP no','    ConnectTimeout 8','    ConnectionAttempts 1','    ServerAliveInterval 30','    ServerAliveCountMax 3',
        '    IdentitiesOnly yes','    IdentityAgent none','    ForwardAgent no','    ClearAllForwardings yes','    NumberOfPasswordPrompts 1']
    if auth=='password':
        sftp_private(p/'sftp-password',secret+'\n')
        sftp_private(p/'sftp-askpass','#!/bin/sh\nexec /bin/cat -- "${0%/*}/sftp-password"\n',0o700)
        lines+=['    BatchMode no','    PreferredAuthentications password,keyboard-interactive','    PubkeyAuthentication no']
    else:
        sftp_private(p/'sftp-key',secret.rstrip('\n')+'\n')
        result=subprocess.run(['ssh-keygen','-y','-P','','-f',str(p/'sftp-key')],stdin=subprocess.DEVNULL,capture_output=True,timeout=8)
        need(result.returncode==0,'SFTP_PRIVATE_KEY_INVALID_OR_ENCRYPTED')
        lines+=['    BatchMode yes','    PreferredAuthentications publickey',f'    IdentityFile {p}/sftp-key','    PasswordAuthentication no','    KbdInteractiveAuthentication no']
    sftp_private(p/'sftp-config','\n'.join(lines)+'\n')
    return alias,{'host':host,'port':port,'username':user,'auth':auth,'fingerprint':fp}


def sftp_env(p, base=None):
    env={k:v for k,v in (base if base is not None else os.environ).items() if not k.startswith('SSH_')}
    if (p/'sftp-askpass').is_file():
        env.update(SSH_ASKPASS=str(p/'sftp-askpass'),SSH_ASKPASS_REQUIRE='force',DISPLAY='rfs:0')
    return env


def sftp_failure(stderr):
    msg=stderr.lower()
    if 'host key verification failed' in msg or 'remote host identification has changed' in msg: return 'SFTP_HOST_KEY_CHANGED'
    if 'permission denied' in msg and ('publickey' in msg or 'password' in msg or 'authentication' in msg): return 'SFTP_AUTH_FAILED'
    if 'permission denied' in msg: return 'SFTP_PATH_PERMISSION_DENIED'
    if 'no such file' in msg or 'not found' in msg: return 'SFTP_DIRECTORY_NOT_FOUND'
    if 'connection refused' in msg: return 'SFTP_CONNECTION_REFUSED'
    if 'timed out' in msg: return 'SFTP_CONNECTION_TIMEOUT'
    return 'SFTP_OPERATION_FAILED'


def sftp_batch(p, alias, commands, timeout=25):
    need(shutil.which('sftp') is not None,'SFTP_OPENSSH_CLIENT_REQUIRED')
    # BatchMode is explicitly set before -b: password mode uses askpass, not a TTY.
    batch='no' if (p/'sftp-password').is_file() else 'yes'
    try:
        result=subprocess.run(['sftp','-F',str(p/'sftp-config'),'-oBatchMode='+batch,'-b','-',alias],input='\n'.join(commands)+'\n',capture_output=True,text=True,env=sftp_env(p),timeout=timeout)
    except subprocess.TimeoutExpired: raise Failure('SFTP_CONNECTION_TIMEOUT') from None
    need(result.returncode==0,sftp_failure(result.stderr))
    return [x for x in result.stdout.splitlines() if x.strip() and not x.startswith('sftp>')]


def sftp_browse(e, spec):
    need(isinstance(spec,dict) and set(spec)=={'credentials','path'},'SFTP_BROWSE_INVALID')
    path=sftp_path(spec['path'],root=True)
    with tempfile.TemporaryDirectory(prefix='.sftp-',dir=e.root) as tmp:
        p=Path(tmp); alias,_=sftp_configure(p,spec['credentials'])
        rows=sftp_batch(p,alias,['cd '+path,'ls -la'])
    dirs=[]
    for row in rows:
        fields=row.split(None,8)
        if len(fields)!=9 or not fields[0].startswith('d'): continue
        name=fields[8]
        if name in ('.','..') or not re.fullmatch(r'[A-Za-z0-9_.-]+',name): continue
        dirs.append(name)
    return {'path':path,'directories':sorted(set(dirs))[:500]}


def sftp_mkdir_parents(p,alias,path):
    # One SFTP session; mkdir on existing directories may fail, but cd must
    # succeed after each step. No shell, no remote delete, no chmod.
    path=sftp_path(path)
    commands=[]; current=''
    for component in path.split('/')[1:]:
        current+='/'+component
        commands.extend(['-mkdir '+current,'cd '+current])
    sftp_batch(p,alias,commands)


def sftp_prepare_repository(p,alias,path,initialize):
    try: rows=sftp_batch(p,alias,['cd '+path,'ls -1a'])
    except Failure as exc:
        if not initialize or str(exc)!='SFTP_DIRECTORY_NOT_FOUND': raise
        sftp_mkdir_parents(p,alias,path)
        rows=sftp_batch(p,alias,['cd '+path,'ls -1a'])
    if initialize:
        need(not any(x.strip() not in ('.','..','./','../') for x in rows),'INIT_REQUIRES_EMPTY_DIRECTORY')


def sftp_add(e,spec):
    name=spec['id']; path=sftp_path(spec['repository']); secret=spec['credentials']
    need(spec['mount'] is None,'REMOTE_MOUNT_NOT_SUPPORTED')
    *_,alias=sftp_credentials(secret)
    repo='sftp:'+alias+':'+path
    need(not any(x['repository']==repo for x in e.list_profiles()),'REPOSITORY_ALREADY_REGISTERED')
    p=e.profile_path(name); need(not p.exists(),'PROFILE_ALREADY_EXISTS'); private_dir(p)
    try:
        alias,meta=sftp_configure(p,secret)
        sftp_prepare_repository(p,alias,path,spec['initialize'])
        sftp_private(p/'password',spec['password']+'\n')
        record={'id':name,'repository':repo,'backend':'sftp','mount':None,'sftp':meta}
        e.run(record,'init' if spec['initialize'] else 'snapshots',*([] if spec['initialize'] else ['--json']),capture=True)
        atomic_json(p/'profile.json',record)
        return record
    except BaseException:
        # Only private profile files are removed. Never delete remote NAS data.
        for f in p.iterdir(): f.unlink()
        p.rmdir()
        raise


def profile_add_rpc(e, spec):
    fields={'id','repository','mount','backend','password','initialize','credentials'}
    need(isinstance(spec,dict) and set(spec) in (fields,fields|{'format'}),'INVALID_PROFILE_FIELDS')
    fmt=spec.get('format','restic');need(fmt in ('rff','restic'),'INVALID_BACKUP_FORMAT')
    name=spec['id']; repo=spec['repository']; mount=spec['mount']; backend=spec['backend']; pw=spec['password']; init=spec['initialize']; secret=spec['credentials']
    need(isinstance(name,str) and ID.fullmatch(name) and isinstance(repo,str) and 0<len(repo)<=1024 and (mount is None or isinstance(mount,str) and len(mount)<=1024),'INVALID_PROFILE_SPEC')
    need(backend in ('local','sftp','s3','smb','nfs') and type(init) is bool and isinstance(pw,str) and (0<len(pw)<=1024 if fmt=='restic' else pw=='') and not any(ord(c)<32 for c in pw),'INVALID_PROFILE_SPEC')
    if fmt=='rff':
        need(backend in ('local','smb','nfs','sftp'),'RFF_STORAGE_UNSUPPORTED')
        need(not e.profile_path(name).exists(),'PROFILE_ALREADY_EXISTS')
        with e.lock():
            if backend=='sftp':return direct_sftp_add(e,spec)
            if backend in ('smb','nfs'):return nas_add(e,spec)
            need(secret is None,'INVALID_LOCAL_CREDENTIALS');return direct_local_add(e,name,repo,mount,init)
    if backend in ('smb','nfs'):
        with e.lock():return nas_add(e,spec)
    if backend=='sftp' and secret is not None:
        with e.lock(): return sftp_add(e,spec)
    need((isinstance(secret,dict) if backend=='s3' else secret is None),'INVALID_S3_CREDENTIALS')
    with e.lock():
        if secret is None: return e.add(name,repo,mount,pw,init,backend)
        with tempfile.TemporaryDirectory(prefix='.credentials-',dir=e.root) as tmp:
            file=Path(tmp)/'credentials.json'; atomic_json(file,secret); credentials(file)
            return e.add(name,repo,mount,pw,init,backend,file)


def storage_target(e, storage):
    if storage=='server': return 'server'
    spec=e.profile(storage[4:])
    # Fingerprint binds a managed SFTP destination even if a DNS name is reused.
    return json.dumps([spec['repository'],spec.get('mount'),(spec.get('sftp') or {}).get('fingerprint')],separators=(',',':'))


def bind_old_rotation(e, name):
    storage='nas:'+name;target=storage_target(e,storage)
    for path in (e.root/'rff-rotation').glob('*.json'):
        if not RFF_ID.fullmatch(path.stem):continue
        rows=read_json(path,limit=16*1024*1024,private=True);changed=False
        for row in rows:
            if row['storage']==storage and 'target' not in row:
                row['target']=target;changed=True
        if changed:atomic_json(path,rows)


def lifecycle_idle(e):
    # Callers hold the engine lock. Recovery deployment cannot be cancelled
    # separately, so its stopped worker has no concurrent terminal-state writer.
    for r in runs(e):
        if r['state'] not in TERMINAL:
            state=run_status(e,r['id'])
            need(state['state'] in TERMINAL,'BACKUP_ENGINE_BUSY')
            if state['state']=='interrupted' and state['operation'] in ('recovery-deploy','swap-size'):
                atomic_json(run_path(e,r['id']),state)


def lifecycle_label(value):
    need(isinstance(value,str) and 0<len(value.strip())<=80 and all(ord(c)>=32 and ord(c)!=127 for c in value),'INVALID_STORAGE_LABEL')
    return value.strip()


def sftp_profile_update(e, spec):
    need(isinstance(spec,dict) and set(spec)=={'id','label','repository','initialize','credentials'},'INVALID_PROFILE_FIELDS')
    name=spec['id'];old=e.profile(name)
    need(direct_profile(old) and old.get('backend')=='sftp' and old.get('sftp'),'PROFILE_EDIT_UNSUPPORTED')
    label=lifecycle_label(spec['label']);path=sftp_path(spec['repository']);need(type(spec['initialize']) is bool,'INVALID_PROFILE_SPEC')
    c=spec['credentials'];need(isinstance(c,dict) and set(c)=={'host','port','username','auth','secret','fingerprint'},'SFTP_CREDENTIALS_INVALID')
    c=dict(c);previous=old['sftp'];p=e.profile_path(name)
    if c['secret']=='':
        # Never reuse a stored credential on a changed server, account, auth method or host key.
        need(all(c[k]==previous[k] for k in ('host','port','username','auth','fingerprint')),'SFTP_NEW_CREDENTIAL_REQUIRED')
        c['secret']=read_sftp_secret(p,previous['auth'])
    *_,alias=sftp_credentials(c);repo='sftp:'+alias+':'+path
    need(not any(x['id']!=name and x['repository']==repo for x in e.list_profiles()),'REPOSITORY_ALREADY_REGISTERED')
    # Build and test a private replacement beside the live profile. Do not edit the existing files in place.
    with tempfile.TemporaryDirectory(prefix='.profile-edit-',dir=e.profiles) as temp:
        stage=Path(temp);alias,meta=sftp_configure(stage,c)
        try:sftp_batch(stage,alias,['cd '+path,'ls -1a'])
        except Failure as exc:
            if not spec['initialize'] or str(exc)!='SFTP_DIRECTORY_NOT_FOUND':raise
            sftp_mkdir_parents(stage,alias,path);sftp_batch(stage,alias,['cd '+path,'ls -1a'])
        sftp_write_probe(stage,alias,path)
        record=dict(old,label=label,repository=repo,sftp=meta)
        atomic_json(stage/'profile.json',record)
        config=stage/'sftp-config';content=config.read_text(encoding='utf-8')
        config.write_text(content.replace(str(stage)+'/',str(p)+'/'),encoding='utf-8')
        # Tag previous rotation entries before switching the path. On a failed switch they remain valid for the old target.
        bind_old_rotation(e,name)
        # Linux atomic directory exchange avoids a window with no profile or mixed credentials.
        import ctypes
        libc=ctypes.CDLL(None,use_errno=True)
        exchange=libc.renameat2;exchange.argtypes=[ctypes.c_int,ctypes.c_char_p,ctypes.c_int,ctypes.c_char_p,ctypes.c_uint];exchange.restype=ctypes.c_int
        if exchange(-100,os.fsencode(stage),-100,os.fsencode(p),2)!=0:
            code=ctypes.get_errno();raise OSError(code,os.strerror(code))
        # temp now contains the superseded local configuration, removed by the context manager.
    return record


def read_sftp_secret(p,auth):
    need(auth in ('password','key'),'SFTP_CREDENTIALS_INVALID')
    path=p/('sftp-password' if auth=='password' else 'sftp-key')
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'r',encoding='utf-8') as f:
        st=os.fstat(f.fileno());need(stat.S_ISREG(st.st_mode) and st.st_uid==os.geteuid() and st.st_mode&0o077==0 and st.st_size<=16001,'SFTP_CREDENTIALS_INVALID')
        return f.read().rstrip('\n')


def sftp_write_probe(p,alias,path):
    probe=path+'/.rfs-probe-'+uuid.uuid4().hex
    sftp_batch(p,alias,['mkdir '+probe,'rmdir '+probe])


def lifecycle_rpc(e,req):
    action=req['action']
    fields={'profile-update':{'spec'},'profile-label':{'id','label'},'profile-enable':{'id','enabled'},'profile-remove':{'id'},'profile-check':{'id'},'task-enable':{'id','enabled'},'task-delete':{'id'}}
    need(set(req)==fields[action]|{'action'},'INVALID_RPC_ACTION_OR_FIELDS')
    with e.lock():
        lifecycle_idle(e)
        if action=='profile-update':return sftp_profile_update(e,req['spec'])
        name=req['id'];need(isinstance(name,str) and ID.fullmatch(name),'INVALID_LIFECYCLE_ID')
        if action.startswith('task-'):
            task=task_get(e,name);path=task_path(e,name)
            if action=='task-delete':
                path.unlink();return {'id':name,'deleted':True}
            need(type(req['enabled']) is bool,'INVALID_ENABLED_STATE')
            task['enabled']=req['enabled'];atomic_json(path,task);return task
        profile=e.profile(name);p=e.profile_path(name)
        if action=='profile-check':
            need(direct_profile(profile),'PROFILE_CHECK_UNSUPPORTED')
            remote=remote_rff(e,'nas:'+name)
            if remote:
                folder,alias,path=remote;sftp_batch(folder,alias,['cd '+path]);sftp_write_probe(folder,alias,path)
            else:
                with tempfile.TemporaryDirectory(prefix='.rfs-probe-',dir=rff_catalog(e,'nas:'+name)):pass
            return {'id':name,'checked':True}
        if action=='profile-remove':
            need(direct_profile(profile) and profile.get('backend')=='sftp' and profile.get('sftp'),'PROFILE_REMOVE_UNSUPPORTED')
            need(not any(t['profile']==name for t in tasks(e)),'STORAGE_USED_BY_TASKS')
            bind_old_rotation(e,name)
            with tempfile.TemporaryDirectory(prefix='.profile-remove-',dir=e.profiles) as tmp:
                p.rename(Path(tmp)/'profile')
            return {'id':name,'removed':True}
        if action=='profile-label':profile['label']=lifecycle_label(req['label'])
        else:
            need(type(req['enabled']) is bool,'INVALID_ENABLED_STATE');profile['enabled']=req['enabled']
        atomic_json(p/'profile.json',profile);return profile


def scheduler_status():
    path=Path('/etc/systemd/system/rfs-backup-scheduler.timer')
    service=Path('/etc/systemd/system/rfs-backup-scheduler.service')
    # Never act on an unowned systemd unit or infer enabled from mere presence.
    if not path.exists() and not path.is_symlink() and not service.exists() and not service.is_symlink():
        return {'enabled':False,'active':False,'installed':False}
    enabled=subprocess.run(['/usr/bin/systemctl','is-enabled','rfs-backup-scheduler.timer'],capture_output=True,text=True,timeout=10)
    active=subprocess.run(['/usr/bin/systemctl','is-active','rfs-backup-scheduler.timer'],capture_output=True,text=True,timeout=10)
    return {'enabled':enabled.returncode==0,'active':active.returncode==0,'installed':True}


# Fixed dependency presets executed in the existing backup worker. No shell or
# caller-supplied package list; preserve APT's own package database locking.
DEPENDENCY_PACKAGES={'suite':(),'restic':('restic',),'rff':('zstd','tar','python3-cryptography'),'smb':('cifs-utils',),'nfs':('nfs-common',),'sftp':('openssh-client',)}


def dependency_status():
    status={'restic':bool(shutil.which('restic')),'rff':rff_ready(),'smb':Path('/usr/sbin/mount.cifs').is_file(),'nfs':Path('/usr/sbin/mount.nfs').is_file(),'sftp':all(shutil.which(x) for x in ('sftp','ssh-keyscan','ssh-keygen','ssh'))}


    status['suite']=all(status.values()) and all(shutil.which(x) for x in ('rsync','openssl'))
    return status


def install_dependency(name):
    need(name in DEPENDENCY_PACKAGES,'DEPENDENCY_UNSUPPORTED')
    if name=='suite':
        subprocess.run(['/bin/bash',str(Path(APP).with_name('manager.sh')),'backup-install'],stdin=subprocess.DEVNULL,check=True,timeout=2100)
        need(dependency_status()['suite'],'DEPENDENCY_VERIFY_FAILED')
        return
    if not dependency_status()[name]:
        env=dict(os.environ,DEBIAN_FRONTEND='noninteractive',NEEDRESTART_MODE='l',LC_ALL='C')
        print('PHASE: APT UPDATE',flush=True)
        subprocess.run(['/usr/bin/apt-get','update'],env=env,stdin=subprocess.DEVNULL,check=True,timeout=600)
        print('PHASE: APT INSTALL '+name,flush=True)
        subprocess.run(['/usr/bin/apt-get','-y','--no-remove','--no-install-recommends','-o','Dpkg::Options::=--force-confold','install',*DEPENDENCY_PACKAGES[name]],env=env,stdin=subprocess.DEVNULL,check=True,timeout=1200)
    need(dependency_status()[name],'DEPENDENCY_VERIFY_FAILED')
    if name=='restic':subprocess.run([shutil.which('restic'),'version'],stdin=subprocess.DEVNULL,check=True,timeout=10)
    print('DEPENDENCY: PASS / '+name,flush=True)


def shared_storage_export(e,name):
    # The privileged management broker restricts this separate CLI operation to
    # full-access credentials. It is intentionally not an ordinary backup RPC.
    need(isinstance(name,str) and ID.fullmatch(name),'INVALID_PROFILE_ID')
    with e.lock():
        p=e.profile(name)
        need(direct_profile(p) and p.get('backend')=='sftp' and isinstance(p.get('sftp'),dict),'SHARED_STORAGE_UNSUPPORTED')
        meta=p['sftp'];secret=read_sftp_secret(e.profile_path(name),meta['auth'])
        sftp_credentials(dict(meta,secret=secret))
        # Never include other files, archive encryption keys or job state.
        return {'profile':{k:p[k] for k in ('id','backend','repository','format','sftp')}|({'label':p['label']} if 'label' in p else {}),'secret':secret}


def rpc(e, req):
    need(isinstance(req,dict) and isinstance(req.get('action'),str),'INVALID_RPC_REQUEST')
    action=req['action']
    if action=='swap-size':
        need(set(req)=={'action','gib'},'SWAP_INVALID_REQUEST')
        return start(e,'swap-size','swap',req['gib'])
    if action.startswith('swap-'):
        import swap_manager
        try:return swap_manager.rpc(req)
        except swap_manager.Failure as exc:raise Failure(str(exc)) from exc
    if action.startswith('migration-'):
        import migration
        try:return migration.api_rpc(req,e)
        except BlockingIOError:raise Failure('MIGRATION_BUSY') from None
        except ValueError as exc:
            raise Failure(str(exc) if re.fullmatch('MIGRATION_[A-Z_]+',str(exc)) else 'MIGRATION_INVALID') from None
    if action=='recovery-cleanup-start':
        need(set(req)=={'action','stage'},'DEPLOY_REQUEST_INVALID')
        return start(e,'recovery-cleanup','cleanup',req['stage'])
    if action=='recovery-deploy-plan':
        need(set(req)=={'action','stage'},'DEPLOY_REQUEST_INVALID')
        with e.lock():
            lifecycle_idle(e);return deploy_plan(e,req['stage'])
    if action=='recovery-deploy-start':
        need(set(req)=={'action','stage','digest','items'},'DEPLOY_REQUEST_INVALID')
        return start(e,'recovery-deploy','deployment',req['stage'],portable={'digest':req['digest'],'items':req['items']})
    if action=='dependency-install':
        need(set(req)=={'action','name'} and isinstance(req['name'],str) and req['name'] in DEPENDENCY_PACKAGES,'DEPENDENCY_UNSUPPORTED')
        return start(e,'dependency-install',req['name'])
    if action in ('profile-update','profile-label','profile-enable','profile-remove','profile-check','task-enable','task-delete'):return lifecycle_rpc(e,req)
    fields={'capabilities':set(),'portable-list':set(),'profiles':set(),'tasks':set(),'inventory':set(),'runs':set(),'history':set(),'snapshots':{'profile'},'run':{'id'},'start':{'task'},'check':{'profile'},'restore':{'profile','snapshot'},'cancel':{'id'},'task-save':{'spec'},'profile-add':{'spec'},'sftp-probe':{'spec'},'sftp-browse':{'spec'},'scheduler-status':set(),'scheduler-set':{'enabled'},'retention-preview':{'task'}}
    if action in ('rff-pin','rff-unpin','rff-delete'):
        need(set(req)=={'action','storage','id'},'INVALID_RPC_ACTION_OR_FIELDS')
        with e.lock():return direct_archive_action(e,req['storage'],req['id'],action[4:])
    if action=='recovery-stage-start':
        need(set(req)=={'action','storage','id','key'},'INVALID_RPC_ACTION_OR_FIELDS')
        storage=req['storage'];need(rff_storage_valid(storage),'RFF_STORAGE_INVALID')
        return start(e,'recovery-stage',storage[4:] if storage.startswith('nas:') else 'server',req['id'],portable={'storage':storage,'key':req['key']})
    if action=='portable-export-start':
        need(set(req)=={'action','profile','snapshot','compression','key','storage'},'INVALID_RPC_ACTION_OR_FIELDS')
        rff_validate_export(req['profile'],req['snapshot'],req['compression'],req['key'],req['storage'])
        return start(e,'portable-export',req['profile'],req['snapshot'],portable={k:req[k] for k in ('compression','key','storage')})
    if action=='portable-list':
        need(set(req) in ({'action'},{'action','storage'}),'INVALID_RPC_ACTION_OR_FIELDS')
        return rff_list(e,req.get('storage','server'))
    need(action in fields and set(req)==fields[action]|{'action'},'INVALID_RPC_ACTION_OR_FIELDS')
    if action=='sftp-probe': return sftp_probe(req['spec'])
    if action=='sftp-browse': return sftp_browse(e,req['spec'])
    if action=='profile-add': return profile_add_rpc(e,req['spec'])
    if action=='task-save':
        with e.lock(): return task_save(e,req['spec'])
    if action=='scheduler-set':
        need(type(req['enabled']) is bool,'INVALID_SCHEDULER_STATE')
        with e.lock(): scheduler(req['enabled'])
        return scheduler_status()
    need(all(isinstance(v,str) and len(v)<=128 for v in req.values()),'INVALID_RPC_VALUE')
    if action=='capabilities': return {'schema':1,'portable_rff':2,'portable_storage':1,'portable_ready':rff_ready(),'configuration':1,'sftp_management':1,'direct_rff':1,'nas_management':1,'nas_tools':{'smb':Path('/usr/sbin/mount.cifs').is_file(),'nfs':Path('/usr/sbin/mount.nfs').is_file()},'backends':['local','sftp','s3','smb','nfs'],'operations':['backup','check','restore','portable-export'],'task_modes':['files','config','system','applications','full'],'full_server_capture':1,'backup_lifecycle':1,'recovery_stage':1,'recovery_cleanup':1,'recovery_jobs':1,'recovery_deploy':1,'recovery_environment':1,'dependency_install':1,'shared_storage':1,'dependency_available':dependency_status(),'bare_metal_restore':False,'restic_available':bool(e.restic)}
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
    require(spec.get('backend','local')=='local','RFF_LOCAL_PROFILE_REQUIRED')
    repo=engine.destination(spec)
    directory=repo if direct_profile(spec) else repo.with_name(repo.name+'.routerforge-rff')
    if spec.get('mount'):
        mount=Path(spec['mount']);require(within(directory,mount) and directory!=mount,'RFF_NAS_PATH_INVALID')
    require(directory.resolve()==directory,'RFF_NAS_PATH_INVALID')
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
    cmd=['tar','--format=pax','--numeric-owner','--acls','--xattrs','--xattrs-include=*','--sparse','-C',str(stage),'-cf','-',MARKER,'payload']
    return rff_pack_command(cmd,output,profile,key,encrypted)


def pack_status(tar_rc,zstd_rc,tar_log,zstd_log,live):
    def tail(f):
        f.seek(max(0,f.seek(0,2)-2048))
        return ' '.join(f.read().decode('utf-8','replace').split())[-360:]
    if zstd_rc:
        raise RFFError(f'RFF_CAPTURE_FAILED / zstd rc={zstd_rc} / tar rc={tar_rc} / '+tail(zstd_log))
    if not tar_rc:return
    if live is not None and tar_rc==1:
        tar_log.seek(0);changes=[]
        for line in tar_log:
            match=re.fullmatch(rb'tar: (.+): file changed as we read it\n',line)
            if not match:break
            changes.append(os.fsdecode(match[1]))
        else:
            if changes:
                live.extend(changes)
                print('WARNING / TAR LIVE CHANGE /',len(changes),repr(changes[0])[:220],flush=True)
                return
    raise RFFError(f'RFF_CAPTURE_FAILED / tar rc={tar_rc} / zstd rc={zstd_rc} / '+tail(tar_log))


def rff_pack_command(cmd,output,profile,key,encrypted,live=None):
    rff_dependencies()
    require(profile in PROFILES,'RFF_PROFILE_INVALID')
    protection(key, ENVELOPE_MAGIC + b'\0'*32, b'', encrypted)
    tar=zstd=None
    env=dict(os.environ,LC_ALL='C',QUOTING_STYLE='escape')
    env.pop('TAR_OPTIONS',None)
    with tempfile.TemporaryFile() as tar_log,tempfile.TemporaryFile() as zstd_log:
        try:
            tar=subprocess.Popen(cmd,stdout=subprocess.PIPE,stderr=tar_log,env=env)
            zstd=subprocess.Popen(['zstd','-q','-'+str(PROFILES[profile]),'--zstd=wlog=20','-T1','-c'],stdin=tar.stdout,stdout=subprocess.PIPE,stderr=zstd_log,env=env)
            tar.stdout.close()
            with zstd.stdout:total=encode(zstd.stdout,output,profile,key,encrypted=encrypted)
            pack_status(tar.wait(),zstd.wait(),tar_log,zstd_log,live)
            return total
        finally:
            rff_stop(zstd);rff_stop(tar)


class RFFCopyReader:
    def __init__(self, source, copy):
        self.source, self.copy = source, copy
    def read(self, n):
        data = self.source.read(n)
        if data:
            write_all(self.copy, data)
        return data


def rff_sha(stream):
    h=hashlib.sha256()
    for chunk in iter(lambda:stream.read(1024*1024),b''):h.update(chunk)
    return h.hexdigest()


def bounded_hash(stream,size):
    digest=hashlib.sha256()
    while size:
        block=stream.read(min(1024*1024,size))
        require(block,'RFF_SCAN_FILE_SHORTENED')
        digest.update(block);size-=len(block)
    return digest


def capture_hash(path,index):
    # The private index is local to this job and is never read from a backup.
    st=path.lstat()
    if not stat.S_ISREG(st.st_mode):return
    if st.st_size>1024**3 and st.st_blocks*512<st.st_size//2:
        index.write(json.dumps([str(path),st.st_ctime_ns,None])+'\n')
        return
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as f:
        require(os.path.samestat(st,os.fstat(f.fileno())),'RFF_SCAN_SOURCE_REPLACED')
        checksum=bounded_hash(f,st.st_size).hexdigest()
    index.write(json.dumps([str(path),st.st_ctime_ns,checksum,st.st_size,st.st_dev,st.st_ino])+'\n')


def check_capture_member(tar,member,index,counts):
    if not (member.isreg() or member.islnk()):return
    raw=index.readline()
    # Hardlinks to non-regular files have no associated file digest.
    if member.islnk() and (not raw or json.loads(raw)[0]!=member.name[7:]):
        if raw:index.seek(index.tell()-len(raw))
        return
    require(bool(raw),'RFF_SCAN_CHECKSUM_MISSING')
    path,stamp,expected,*identity=json.loads(raw)
    require(path==member.name[7:],'RFF_SCAN_CHECKSUM_PATH')
    if stamp is None:
        require(member.isreg() and member.size==identity[0],'RFF_SCAN_FROZEN_SIZE')
        with tar.extractfile(member) as f:
            require(bounded_hash(f,member.size).hexdigest()==expected,'RFF_SCAN_FROZEN_CHECKSUM')
        counts[0]+=1
        return
    if member.islnk():return
    if expected is None:counts[2]+=1;return
    # A growing log may have gained bytes both before tar opened it and
    # during the read. Check the original prefix and every additional byte.
    initial,dev,ino=identity
    with tar.extractfile(member) as f:
        digest=bounded_hash(f,min(initial,member.size))
        prefix=digest.hexdigest()
        for block in iter(lambda:f.read(1024*1024),b''):digest.update(block)
        actual=digest.hexdigest()
    if member.size>initial and prefix==expected:
        try:
            with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as current:
                st=os.fstat(current.fileno())
                if (st.st_dev,st.st_ino)==(dev,ino) and st.st_size>=member.size and stat.S_ISREG(st.st_mode):
                    if bounded_hash(current,member.size).hexdigest()==actual:
                        counts[0]+=1
                        if len(counts)>3:counts[3]+=1
                        return
        except (OSError,RFFError):pass
    if actual==expected:counts[0]+=1;return
    try:changed=os.lstat(path).st_ctime_ns!=stamp
    except FileNotFoundError:changed=True
    require(changed,'RFF_SCAN_CHECKSUM_MISMATCH / '+repr(path))
    counts[1]+=1
    if counts[1]<=10:print('WARNING / LIVE FILE CHANGED /',repr(path),flush=True)


def verify_stage_hashes(dest,index,progress=None):
    index.seek(0);count=0
    for line in index:
        name,size,checksum=json.loads(line)
        path=dest/name
        st=path.lstat()
        require(stat.S_ISREG(st.st_mode) and st.st_size==size,'RECOVERY_EXTRACT_SIZE / '+repr(name))
        with path.open('rb') as f:
            require(rff_sha(f)==checksum,'RECOVERY_EXTRACT_HASH / '+repr(name))
        count+=1
        if progress and count%128==0:progress.report(files_done=count)
    if progress:progress.report(force=True,files_done=count)
    print('RECOVERY / SHA256 VERIFIED /',count,flush=True)
    return count


def rff_verify(source, archive_copy, work, key):
    # Decode and inspect the tar stream without a second full on-disk copy.
    import tarfile
    import threading
    rff_dependencies()
    result=[]; failure=[];counts=[0,0,0,0];space=4096  # payload root
    index_path=work/'source-hashes'
    live_path=work/'live-tar'
    changed=set(json.loads(live_path.read_text())) if live_path.exists() else set()
    process=subprocess.Popen(['zstd','-q','-d','--memory=16MB','-c'],stdin=subprocess.PIPE,stdout=subprocess.PIPE)
    def inspect_tar():
        nonlocal space
        try:
            with process.stdout, tarfile.open(fileobj=process.stdout,mode='r|') as tar, contextlib.ExitStack() as stack:
                index=stack.enter_context(index_path.open('rb')) if index_path.is_file() else None
                marker=tar.next()
                require(marker is not None and marker.name==MARKER and marker.isfile() and marker.size<=65536,'RFF_NOT_SERVER_SNAPSHOT')
                raw=tar.extractfile(marker).read(65537)
                meta=json.loads(raw,object_pairs_hook=unique_pairs)
                require(isinstance(meta,dict) and set(meta)=={'type','snapshot','time','paths'} and meta['type'] in ('server-restic-snapshot-v1','server-direct-backup-v1') and isinstance(meta['snapshot'],str) and RFF_SNAPSHOT.fullmatch(meta['snapshot']) and isinstance(meta['time'],str) and isinstance(meta['paths'],list) and all(isinstance(p,str) for p in meta['paths']), 'RFF_MANIFEST_INVALID')
                root=tar.next(); require(root is not None and root.name=='payload' and root.isdir(),'RFF_NOT_SERVER_SNAPSHOT')
                actual=hashlib.sha256()
                while True:
                    member=tar.next()
                    if member is None: break
                    # No live extraction, and no path outside the payload namespace.
                    space+=4096
                    if member.isreg():
                        stored=sum(n for _,n in member.sparse) if member.sparse is not None else member.size
                        space+=((stored+4095)//4096)*4096
                    actual.update(os.fsencode(member.name[8:])+b'\0')
                    parts=member.name.split('/')
                    tar.members.clear()
                    require(parts[0]=='payload' and len(parts)>1 and all(x not in ('','.','..') for x in parts),'RFF_PAYLOAD_PATH_INVALID')
                    if index:
                        live_name=member.name[8:]
                        before=counts[0]
                        check_capture_member(tar,member,index,counts)
                        if live_name in changed:
                            require(member.isdir() or counts[0]>before,'RFF_SCAN_UNSTABLE_FILE / '+repr(live_name))
                            changed.remove(live_name)
                if index:
                    require(not changed,'RFF_SCAN_UNVERIFIED_TAR_CHANGE')
                    require(not index.read(1),'RFF_SCAN_CHECKSUM_INCOMPLETE')
                    print('RFF SHA256 / MATCH %d / CHANGED %d / LARGE SPARSE %d / APPEND VERIFIED %d'%tuple(counts),flush=True)
                # tarfile stops at the zero terminator; drain to physical EOF so
                # the Zstd process and authenticated record stream must finish.
                while process.stdout.read(65536): pass
                if meta['type']=='server-direct-backup-v1' and (work/'names').is_file():
                    expected=hashlib.sha256()
                    with (work/'names').open('rb') as names:
                        for _ in range(2):
                            while True:
                                c=names.read(1);require(bool(c),'RFF_SCAN_LIST_TRUNCATED')
                                if c==b'\0':break
                        for block in iter(lambda:names.read(1024*1024),b''):expected.update(block)
                    require(actual.digest()==expected.digest(),'RFF_SCAN_CONTENT_MISMATCH')
                    print('RFF SCAN / ARCHIVE PATHS MATCH',flush=True)
                result.append(meta)
        except BaseException as exc:
            failure.append(exc)
    worker=threading.Thread(target=inspect_tar,daemon=True); worker.start()
    try:
        try:
            with process.stdin:
                fmt=decode(RFFCopyReader(source,archive_copy),process.stdin,key)
        except BrokenPipeError:
            worker.join()
            if failure and isinstance(failure[0],RFFError):raise failure[0] from None
            raise
        worker.join(); rc=process.wait()
        if failure and isinstance(failure[0],RFFError) and str(failure[0]).startswith('RFF_SCAN_'):raise failure[0]
        require(rc==0,'RFF_ZSTD_INVALID')
        if failure: raise RFFError('RFF_TAR_INVALID') from failure[0]
        require(len(result)==1,'RFF_TAR_INVALID')
        return {'format':fmt,'snapshot':result[0],'required_stage_bytes':space,'live_changes':counts[1],'sparse_excluded':counts[2]}
    finally:
        rff_stop(process); worker.join()


class RFFProgress:
    """Best-effort telemetry only. No synthetic percent or extra filesystem walk."""
    # systemd starts one Python process per job. All readers in it share the clock.
    worker=None
    @classmethod
    def reset_worker(cls):
        cls.worker={'durations':{},'step':None}
    @classmethod
    def tick(cls,step):
        w=cls.worker
        if w is None:return
        now=time.monotonic()
        old=w['step']
        if old:
            w['durations'][old]=round(w['durations'].get(old,0)+max(0,now-w['since']),3)
        w.update(step=step,since=now)
    @classmethod
    def finish_worker(cls):
        cls.tick(None)
        timing=cls.worker['durations'] if cls.worker else {}
        cls.worker=None
        return timing
    def __init__(self, remote=False):
        self.phases=['prepare','scan','pack','verify']+(['upload','readback','hash'] if remote else [])+['publish','rotate']
        self.phase=None;self.started=0;self.clock=0;self.last=0;self.values={}
    def begin(self,phase,**values):
        self.tick(values.get('step',phase))
        if self.phases==RECOVERY_PHASES:values['detail_steps']=True
        self.phase=phase;self.started=time.time();self.clock=time.monotonic();self.last=0;self.values={}
        self.report(force=True,**values)
    def report(self,force=False,**values):
        self.values.update(values)
        now=time.monotonic()
        if not force and now-self.last<1: return
        self.last=now
        event=dict(message_type='rff_progress',phase=self.phase,phases=self.phases,phase_started=self.started,**self.values)
        if self.worker:event['durations']=dict(self.worker['durations'])
        if 'bytes_done' in self.values and now>self.clock:
            event['rate_bytes']=int(self.values['bytes_done']/max(now-self.clock,.1))
        try: print(json.dumps(event,separators=(',',':')),flush=True)
        except OSError: pass
    @contextlib.contextmanager
    def observe_upload(self,p,alias,path,total,interval=5):
        # SFTP batch suppresses its terminal meter. Observe the actual size of
        # this run's unique remote staging file. A failed telemetry probe must
        # not interrupt the transfer; the regular readback/hash still decides success.
        import threading
        stop=threading.Event()
        def watch():
            while not stop.wait(interval):
                try:
                    rows=sftp_batch(p,alias,['ls -ln '+path],timeout=5)
                    size=remote_progress_size(rows,total)
                    if size is not None and not stop.is_set():self.report(bytes_done=size)
                except Exception: pass
        thread=threading.Thread(target=watch,daemon=True);thread.start()
        complete=False
        try:
            yield
            complete=True
        finally:
            stop.set();thread.join()
            if complete:self.report(force=True,bytes_done=total)
    @contextlib.contextmanager
    def observe_download(self,path,total):
        # Observe the actual local file written by the existing SFTP client.
        # This is not a second transfer and never changes the transfer result.
        import threading
        stop=threading.Event()
        def sample():
            try: self.report(bytes_done=min(path.stat().st_size,total))
            except OSError: pass
        def watch():
            while not stop.wait(1): sample()
        thread=threading.Thread(target=watch,daemon=True);thread.start()
        try: yield
        finally:
            stop.set();thread.join();sample();self.report(force=True)


def remote_progress_size(rows,total):
    if len(rows)!=1:return None
    fields=rows[0].split(None,8)
    if len(fields)!=9 or not fields[0].startswith('-') or not fields[4].isdigit():return None
    size=int(fields[4]);return size if 0<=size<=total else None


class RFFProgressReader:
    def __init__(self,source,progress):self.source=source;self.progress=progress;self.size=0
    def read(self,n):
        data=self.source.read(n);self.size+=len(data);self.progress.report(bytes_done=self.size);return data


class RFFArchiveWriter:
    def __init__(self, stream, progress=None):
        self.stream=stream; self.digest=hashlib.sha256(); self.size=0;self.progress=progress
    def write(self,data):
        n=self.stream.write(data)
        if n:
            self.digest.update(memoryview(data)[:n]); self.size+=n
            if self.progress:self.progress.report(archive_bytes=self.size)
        return n


def rff_commit(catalog, work, details, writer, storage='server', remote=None, progress=None):
    ident=uuid.uuid4().hex; entry=work/'entry'; archive=entry/'archive.rff'
    require(archive.stat().st_size==writer.size,'RFF_ARCHIVE_SIZE_CHANGED')
    details=dict(details,id=ident,bytes=writer.size,sha256=writer.digest.hexdigest(),storage=storage)
    atomic_json(entry/'metadata.json',details)
    # One atomic rename of an entirely completed directory on its destination.
    if remote:remote_publish(remote,entry,details,work,progress=progress)
    else:
        if progress:progress.begin('publish',archive_size=writer.size)
        entry.rename(catalog/ident)
        fd=os.open(catalog,os.O_RDONLY|os.O_DIRECTORY)
        try:
            try:os.fsync(fd)
            except OSError as exc:
                import errno
                if exc.errno not in (errno.EINVAL,errno.EOPNOTSUPP):raise
        finally:os.close(fd)
    return details


def rff_export(engine, profile, snapshot, compression, key, encrypted, storage='server', locked=False):
    rff_validate_export(profile,snapshot,compression,key,storage)
    require(encrypted==(key is not None),'RFF_KEY_INVALID')
    rff_dependencies()
    # Existing systemd worker already holds the engine lock. CLI/stream take it here.
    with (contextlib.nullcontext() if locked else engine.lock()):
        remote=remote_rff(engine,storage);catalog=rff_catalog(engine) if remote else rff_catalog(engine,storage)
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
            return rff_commit(catalog,work,{'snapshot':meta,'format':{'version':2,'profile':compression,'encrypted':encrypted,'compressed_bytes':total}},writer,storage,remote=remote)


def rff_import(engine, source, key, storage='server'):
    with engine.lock():
        remote=remote_rff(engine,storage);catalog=rff_catalog(engine) if remote else rff_catalog(engine,storage)
        with tempfile.TemporaryDirectory(prefix='.import-',dir=catalog) as tmp:
            work=Path(tmp); entry=work/'entry'; entry.mkdir(mode=0o700)
            with os.fdopen(os.open(entry/'archive.rff',os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),'wb') as out:
                writer=RFFArchiveWriter(out); details=rff_verify(source,writer,work,key)
                out.flush(); os.fsync(out.fileno())
            return rff_commit(catalog,work,details,writer,storage,remote=remote)


def rff_entry(engine, ident, storage='server'):
    require(isinstance(ident,str) and RFF_ID.fullmatch(ident),'RFF_ID_INVALID')
    path=rff_catalog(engine,storage,create=False)/ident/'archive.rff'
    require(path.is_file() and not path.is_symlink() and not path.parent.is_symlink(),'RFF_ARCHIVE_NOT_FOUND')
    info=path.parent/'metadata.json'
    require(info.is_file() and not info.is_symlink(),'RFF_ARCHIVE_NOT_FOUND')
    meta=json.loads(info.read_text(encoding='utf-8'))
    require(meta.get('id')==ident and type(meta.get('bytes')) is int and meta['bytes']>0 and isinstance(meta.get('sha256'),str) and RFF_SNAPSHOT.fullmatch(meta['sha256']),'RFF_CATALOG_INVALID')
    return path,dict(meta,storage=storage)


@contextlib.contextmanager
def rff_open(engine,ident,storage,progress=None):
    require(isinstance(ident,str) and RFF_ID.fullmatch(ident),'RFF_ID_INVALID')
    remote=remote_rff(engine,storage)
    if not remote:
        yield rff_entry(engine,ident,storage);return
    with tempfile.TemporaryDirectory(prefix='.download-',dir=rff_catalog(engine)) as d:
        work=Path(d);meta=remote_metadata(remote,ident,work);p,alias,base=remote;path=work/'archive.rff'
        if progress:
            recovery_precheck(work,engine.restores,meta if getattr(progress,'extract',True) else {'bytes':meta['bytes']})
            progress.begin('recovery-download',total_bytes=meta['bytes'],bytes_done=0)
        with (progress.observe_download(path,meta['bytes']) if progress else contextlib.nullcontext()):
            sftp_batch(p,alias,['get '+base+'/'+ident+'/archive.rff '+sftp_quote(path)],timeout=None)
        if progress:progress.begin('recovery-hash',total_bytes=meta['bytes'],bytes_done=0)
        require(meta.get('id')==ident and file_digest(path,progress=progress)==(meta.get('bytes'),meta.get('sha256')),'RFF_DOWNLOAD_CHANGED')
        yield path,dict(meta,storage=storage)


def rff_download(engine, ident, destination, storage='server'):
    with rff_open(engine,ident,storage) as (path,meta), path.open('rb') as src:
        digest=hashlib.sha256();total=0
        while True:
            block=src.read(1024*1024)
            if not block: break
            digest.update(block); total+=len(block); write_all(destination,block)
    require(total==meta['bytes'] and hmac.compare_digest(digest.hexdigest(),meta['sha256']),'RFF_DOWNLOAD_CHANGED')
    destination.flush()


def rff_list(engine, storage='server'):
    remote=remote_rff(engine,storage)
    if remote:
        p,alias,base=remote
        try:rows=sftp_batch(p,alias,['cd '+base,'ls -la'])
        except Failure as exc:
            if str(exc)=='SFTP_DIRECTORY_NOT_FOUND':return []
            raise
        ids=sorted({x.split(None,8)[8] for x in rows if x.startswith('d') and len(x.split(None,8))==9 and RFF_ID.fullmatch(x.split(None,8)[8])})
        with tempfile.TemporaryDirectory(prefix='.list-',dir=engine.root) as d:
            result=[dict(remote_metadata(remote,i,Path(d)),storage=storage) for i in ids]
        return rff_owned_labels(engine,result,storage)
    catalog=rff_catalog(engine,storage,create=False)
    if not catalog.exists(): return []
    result=[]
    for path in sorted(catalog.iterdir()):
        if RFF_ID.fullmatch(path.name) and not path.is_symlink() and (path/'archive.rff').is_file():
            _,record=rff_entry(engine,path.name,storage)
            result.append(record)
    return rff_owned_labels(engine,result,storage)


def rff_owned_labels(engine,result,storage):
    owned={};target=storage_target(engine,storage)
    for p in (engine.root/'rff-rotation').glob('*.json'):
        for row in json.loads(p.read_text(encoding='utf-8')):
            if row['storage']==storage and row.get('target',target)==target:owned[row['id']]=row
    return [dict(row,owned=row.get('id') in owned,pinned=bool(owned.get(row.get('id'),{}).get('pinned'))) for row in result]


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


# W4.9D: verified, isolated recovery preparation. Never apply to a live root.
def recovery_stream(path, key, consume, phase):
    import threading
    errors=[]; results=[]
    size=path.stat().st_size
    progress=RFFProgress(False);progress.phases=['recovery-download','recovery-hash','recovery-inspect','recovery-extract'];progress.begin(phase,total_bytes=size,bytes_done=0)
    # Keep stderr outside a pipe: a decompressor error must not block a writer
    # or disappear behind the secondary EPIPE. Never log archive data or keys.
    with tempfile.TemporaryFile() as diagnostic:
        process=subprocess.Popen(['zstd','-q','-d','--memory=16MB','-c'],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=diagnostic)
        def reader():
            with process.stdout as stream:
                try:
                    results.append(consume(stream))
                    # Even when the tar reader has reached its zero terminator,
                    # consume to physical EOF and verify the full RFF envelope.
                    while stream.read(1024*1024): pass
                except BaseException as exc:
                    # Publish the primary error BEFORE closing stdout. EPIPE
                    # in the producer must never win this race.
                    errors.append(exc)
        worker=threading.Thread(target=reader,daemon=True);worker.start()
        producer_error=None
        try:
            try:
                with path.open('rb') as raw:
                    src=RFFProgressReader(raw,progress)
                    fmt=decode(src,process.stdin,key)
                    progress.report(force=True,bytes_done=src.size)
            except Exception as exc:
                producer_error=exc
            try:
                # Buffered writes can raise here too, not only in decode().
                process.stdin.close()
            except Exception as exc:
                if producer_error is None:producer_error=exc
            # A real RFF authentication/read failure is primary. Do not replace
            # it with the downstream truncated-tar error caused by that failure.
            if producer_error is not None and not isinstance(producer_error,BrokenPipeError):
                raise producer_error
            worker.join()
            rc=process.wait()
            if rc:
                diagnostic.seek(0)
                detail=diagnostic.read(4096).decode('utf-8','replace').strip()
                print('RECOVERY ZSTD / rc='+str(rc)+' / '+repr(detail),flush=True)
            if errors:
                exc=errors[0]
                if isinstance(exc,(RFFError,Failure)):raise exc
                if not isinstance(exc,Exception):raise exc
                raise RFFError('RECOVERY_CONSUMER_FAILED / '+type(exc).__name__+' / '+repr(str(exc)[:1024])) from exc
            require(rc==0,'RECOVERY_ZSTD_FAILED / rc='+str(rc))
            if producer_error is not None:
                raise RFFError('RECOVERY_STREAM_PIPE_CLOSED') from producer_error
            require(len(results)==1,'RECOVERY_STREAM_FAILED')
            return results[0],fmt
        finally:
            # On every producer/consumer failure reap the child before joining.
            # Do not let a secondary close failure mask the primary exception.
            rff_stop(process)
            try:process.stdin.close()
            except (OSError,ValueError):pass
            worker.join()


def recovery_scan(stream,index=None):
    import tarfile
    # The backup uses GNU tar PAX. Inspect every member before starting extraction.
    # Absolute symlinks are legitimate OS content; nothing may be stored beneath
    # a symlink/non-directory. Hardlinks must refer to an earlier non-directory
    # entry of a supported kind. Device nodes are metadata, never read as files.
    indexed=0;nodes={}; parents=set(); logical=0; allocated=0; manifests={}; inventories={}
    device_nodes={'character':0,'block':0,'whiteout_0_0':0,'hardlinks':0}
    capture=re.compile(r'payload/var/lib/routerforge-server/backup-engine-capture/[a-f0-9]{32}/(manifest|system-inventory)\.json\Z')
    with tarfile.open(fileobj=stream,mode='r|') as tar:
        marker=tar.next()
        require(marker is not None and marker.name==MARKER and marker.isfile() and marker.size<=65536,'RECOVERY_MARKER_INVALID')
        meta=json.loads(tar.extractfile(marker).read(65537),object_pairs_hook=unique_pairs)
        require(isinstance(meta,dict) and set(meta)=={'type','snapshot','time','paths'} and meta.get('type')=='server-direct-backup-v1' and isinstance(meta.get('snapshot'),str) and RFF_SNAPSHOT.fullmatch(meta['snapshot']) and isinstance(meta.get('paths'),list) and '/' in meta['paths'],'RECOVERY_FULL_ARCHIVE_REQUIRED')
        root=tar.next();require(root is not None and root.name=='payload' and root.isdir(),'RECOVERY_ROOT_INVALID')
        nodes['payload']='dir'
        while True:
            m=tar.next()
            if m is None:break
            tar.members.clear()
            try:
                parts=m.name.split('/')
                require(len(parts)>1 and parts[0]=='payload' and all(p not in ('','.','..') for p in parts),'RECOVERY_PATH_INVALID')
                require(m.name not in nodes,'RECOVERY_DUPLICATE_PATH')
                require(len(nodes)<2000000,'RECOVERY_TOO_MANY_ENTRIES')
                # Directories are traversed before children; explicitly selected mount
                # paths can have absent parents. A later symlink/non-directory cannot
                # replace an implied parent.
                for i in range(1,len(parts)):
                    parent='/'.join(parts[:i]);require(nodes.get(parent,'dir')=='dir','RECOVERY_NON_DIRECTORY_PARENT')
                    if parent not in nodes:parents.add(parent)
                if m.isdir(): kind='dir'
                elif m.isreg():
                    kind='file';logical+=m.size
                    stored=sum(n for _,n in m.sparse) if m.sparse is not None else m.size
                    allocated+=((stored+4095)//4096)*4096
                elif m.issym():kind='symlink'
                elif m.islnk():
                    kind=nodes.get(m.linkname)
                    require(kind in ('file','fifo','character','block'),'RECOVERY_HARDLINK_INVALID')
                    if kind in ('character','block'):device_nodes['hardlinks']+=1
                elif m.isfifo():kind='fifo'
                elif m.ischr() or m.isblk():
                    # Linux device numbers: 12-bit major, 20-bit minor. GNU tar
                    # recreates the inode in the private staging tree, not /dev.
                    # OverlayFS whiteouts (character 0:0) must not be dropped.
                    require(m.size==0 and type(m.devmajor) is int and type(m.devminor) is int and 0<=m.devmajor<4096 and 0<=m.devminor<1048576,'RECOVERY_DEVICE_METADATA_INVALID')
                    kind='character' if m.ischr() else 'block'
                    device_nodes[kind]+=1
                    if kind=='character' and m.devmajor==0 and m.devminor==0:device_nodes['whiteout_0_0']+=1
                else:raise RFFError('RECOVERY_UNSUPPORTED_SPECIAL_FILE / type='+repr(m.type)+' / major='+repr(m.devmajor)+' / minor='+repr(m.devminor))
                require(kind=='dir' or m.name not in parents,'RECOVERY_NON_DIRECTORY_PARENT')
                nodes[m.name]=kind;parents.discard(m.name)
                match=capture.fullmatch(m.name)
                if match:
                    require(m.isreg() and m.size<=32*1024*1024,'RECOVERY_INVENTORY_INVALID')
                    raw_inventory=tar.extractfile(m).read(m.size)
                    data=json.loads(raw_inventory,object_pairs_hook=unique_pairs)
                    require(isinstance(data,dict),'RECOVERY_INVENTORY_INVALID')
                    (manifests if match[1]=='manifest' else inventories)[m.name.rsplit('/',1)[0]]=data
                if index is not None and m.isreg():
                    if m.sparse and m.size>1024**3 and stored<m.size//2:
                        print('WARNING / LARGE SPARSE FILE / HASH OMITTED /',repr(m.name),flush=True)
                    else:
                        if match:checksum=hashlib.sha256(raw_inventory).hexdigest()
                        else:
                            with tar.extractfile(m) as f:checksum=rff_sha(f)
                        indexed+=1
                        index.write(json.dumps([m.name[8:],m.size,checksum])+'\n')
            except (RFFError,ValueError,TypeError,tarfile.TarError) as exc:
                raise RFFError(str(exc)+' / member='+repr(m.name[:1024])) from exc
        # Accept exactly one full capture manifest and its associated inventory.
        full=[(name,m) for name,m in manifests.items() if isinstance(m.get('scope'),dict) and m['scope'].get('mode')=='full']
        require(len(full)==1 and full[0][0] in inventories,'RECOVERY_FULL_INVENTORY_REQUIRED')
        name,manifest=full[0]; inventory=inventories[name]
        require(set(manifest['scope'].get('sources',[]))<=set(meta['paths']),'RECOVERY_SCOPE_MISMATCH')
        require(all(nodes.get('payload/'+x)=='dir' for x in ('etc','usr','var')),'RECOVERY_OS_TREE_INCOMPLETE')
        return {'snapshot':meta,'manifest_path':name[8:]+'/manifest.json','source_arch':inventory.get('machine'),'source_os':recovery_os(inventory.get('os_release','')),'source_host':inventory.get('host',''), 'entries':len(nodes),'indexed_files':indexed,'logical_bytes':logical,'estimated_data_bytes':allocated,'device_nodes':device_nodes,'database_dumps':len(manifest.get('databases',[])), 'sources':manifest['scope']['sources'],'atomic_snapshot':False}


# Both recovery paths keep the destination system and resolve application
# dependencies against its distribution. Release eligibility is not acceptance.
UBUNTU_RELEASES={'24.04':'noble','26.04':'resolute'}


def ubuntu_host(release,arch):
    version=release.get('VERSION_ID')
    return (release.get('ID')=='ubuntu' and arch=='x86_64' and version in UBUNTU_RELEASES
            and release.get('VERSION_CODENAME',UBUNTU_RELEASES[version])==UBUNTU_RELEASES[version])


def ubuntu_pair(source,target,machine):
    return ubuntu_host(source,machine) and ubuntu_host(target,os.uname().machine)


def target_package(name):
    # Versioned interpreter modules must be resolved for the target Python.
    return re.sub(r'^python3\.\d+(?=$|-(?:dev|venv|full)$)','python3',name)


def component_check(ok,reason,component):
    if not ok:
        label=re.sub(r'[^A-Za-z0-9._+@:/-]','_',str(component))[:156]
        raise Failure('COMPAT_'+reason+' / '+label)


def venv_lock(folder):
    # Read metadata only; never run the archived interpreter, pip or .pth files.
    cfg=folder/'pyvenv.cfg'
    component_check(cfg.is_file() and not cfg.is_symlink() and cfg.stat().st_size<=65536,'VENV',folder.name)
    text=cfg.read_text()
    version=re.search(r'(?m)^version\s*=\s*(3\.\d+)',text)
    component_check(version and re.search(r'(?mi)^include-system-site-packages\s*=\s*false\s*$',text),'VENV',folder.name)
    site=folder/'lib'/('python'+version[1])/'site-packages'
    component_check(site.is_dir() and site.resolve()==site,'VENV',folder.name)
    pins={}
    for info in site.iterdir():
        component_check(not info.name.endswith(('.egg-link','.egg-info','.egg','.pth')) or info.name=='distutils-precedence.pth','VENV_LOCAL',info.name)
        if not info.name.endswith('.dist-info'):continue
        meta=info/'METADATA'
        component_check(not info.is_symlink() and meta.is_file() and not meta.is_symlink() and meta.stat().st_size<=8388608,'VENV',info.name)
        component_check(not (info/'direct_url.json').exists(),'VENV_LOCAL',info.name)
        headers=meta.read_bytes().split(b'\n\n',1)[0].decode('utf8')
        name=re.search(r'(?mi)^Name: ([a-z0-9][a-z0-9._-]{0,150})\r?$',headers)
        value=re.search(r'(?mi)^Version: ([a-z0-9][a-z0-9.!+_-]{0,120})\r?$',headers)
        component_check(name and value,'VENV',info.name)
        key=re.sub('[-_.]+','-',name[1].lower())
        component_check(key not in pins,'VENV',key)
        pins[key]=value[1]
    return sorted(k+'=='+v for k,v in pins.items() if k!='pip')


def target_venv(folder,dest,cache,apply=False):
    """Build once before fencing. Reuse only an identical dependency plan."""
    pins=venv_lock(folder)
    component_check(re.fullmatch(r'/[\w./@+-]+',str(dest)) and '..' not in dest.parts,'VENV',folder.name)
    digest=hashlib.sha256(json.dumps([str(dest),sys.version,os.uname().release,pins]).encode()).hexdigest()
    template=cache/digest
    if apply and not template.exists():
        # A first build may have resolved extra dependencies for the new Python.
        alias=cache/('resolved-'+digest)
        if alias.is_file():template=cache/alias.read_text()
    if not template.exists():
        component_check(not apply,'CHANGED',dest)
        cache.mkdir(mode=0o700,parents=True,exist_ok=True)
        with tempfile.TemporaryDirectory(dir=cache) as tmp:
            new=Path(tmp)/'env'
            def build(args,reason):
                result=subprocess.run(args,env={'PATH':'/usr/bin:/bin','HOME':tmp,'LC_ALL':'C.UTF-8','PIP_CONFIG_FILE':'/dev/null'},
                    cwd=tmp,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=900)
                missing=re.search(rb'(?:No matching distribution found for|satisfies the requirement) ([\w.+=!-]+)',result.stdout)
                component_check(result.returncode==0,reason,missing[1].decode() if missing else dest)
            build(['/usr/bin/python3','-I','-m','venv',str(new)],'VENV')
            if pins:
                build([str(new/'bin/python'),'-I','-m','pip','--isolated','--disable-pip-version-check','install',
                       '--no-input','--only-binary=:all:','--no-cache-dir','--no-compile',*pins],'WHEEL')
            # Only relocate text entry points generated in the fresh environment.
            for path in [new/'pyvenv.cfg',*(new/'bin').iterdir()]:
                if path.is_symlink() or not path.is_file():continue
                data=path.read_bytes()
                if b'\0' not in data and os.fsencode(new) in data:
                    path.write_bytes(data.replace(os.fsencode(new),os.fsencode(dest)))
            resolved=venv_lock(new)
            normalized=hashlib.sha256(json.dumps([str(dest),sys.version,os.uname().release,resolved]).encode()).hexdigest()
            new.rename(template)
            if normalized!=digest:(cache/('resolved-'+normalized)).write_text(digest)
    if not apply:return
    # Swap the entire runtime atomically in private staging. A killed worker
    # sees either a complete old environment or a complete target environment.
    import ctypes
    owner=folder.stat()
    with tempfile.TemporaryDirectory(dir=cache) as tmp:
        replacement=Path(tmp)/'replacement'
        shutil.copytree(template,replacement,symlinks=True)
        for p in replacement.rglob('*'):
            os.chown(p,owner.st_uid,owner.st_gid,follow_symlinks=False)
        excluded=['--exclude=/'+part.name for part in template.iterdir()]
        deploy_command(['rsync','-aHAX','--numeric-ids',*excluded,'--',str(folder)+'/',str(replacement)+'/'],timeout=1800)
        fn=getattr(ctypes.CDLL(None,use_errno=True),'renameat2',None)
        component_check(fn and fn(-100,os.fsencode(replacement),-100,os.fsencode(folder),2)==0,'VENV',dest)


def portable_tree(tree,dest,cache,apply=False):
    """Inspect application ELF dependencies without invoking source binaries."""
    if tree.is_symlink():return
    libs=None
    def entries():
        if tree.is_file():
            yield tree.parent,[],[tree.name]
        else:
            for base,dirs,files in os.walk(tree,followlinks=False):
                yield Path(base),dirs,files
    for folder,dirs,files in entries():
        if 'pyvenv.cfg' in files and tree.is_dir():
            target_venv(folder,dest/folder.relative_to(tree),cache,apply)
            dirs.clear()
            continue
        if apply:continue
        for name in files:
            path=folder/name
            if path.is_symlink() or not path.is_file() or not (path.stat().st_mode&0o111 or '.so' in name):continue
            with path.open('rb') as f:header=f.read(20)
            if header[:4]!=b'\x7fELF':continue
            component_check(header[4:6]==b'\x02\x01' and header[18:20]==b'>\0','ARCH',name)
            if libs is None:
                libs=set(re.findall(r'(?m)^\s+(\S+) ',subprocess.check_output(['/sbin/ldconfig','-p'],text=True)))
            component_check(shutil.which('readelf'),'PACKAGE','binutils')
            info=subprocess.run(['readelf','-WdV',str(path)],capture_output=True,env={'LC_ALL':'C','PATH':'/usr/bin:/bin'},timeout=30)
            component_check(info.returncode==0,'ELF',name)
            text=info.stdout.decode(errors='replace')
            for lib in re.findall(r'\(NEEDED\).*?\[(.*?)\]',text):
                component_check(lib in libs,'LIBRARY',name+':'+lib)
            libc=tuple(map(int,os.confstr('CS_GNU_LIBC_VERSION').split()[-1].split('.')))
            for version in re.findall(r'Name: GLIBC_(\d+\.\d+)',text):
                component_check(tuple(map(int,version.split('.')))<=libc,'GLIBC',name+':'+version)


def recovery_os(text):
    require(isinstance(text,str),'RECOVERY_OS_INVALID')
    result={}
    for line in text.splitlines():
        k,sep,v=line.partition('=')
        if sep and k in ('ID','VERSION_ID','VERSION_CODENAME'):result[k]=v.strip('"\'')
    require(bool(result.get('ID')) and bool(result.get('VERSION_ID')),'RECOVERY_OS_INVALID')
    return result


def recovery_prepare(engine, ident, storage, key, extract=False, locked=False):
    require(rff_storage_valid(storage),'RFF_STORAGE_INVALID')
    rff_dependencies()
    # Use the existing read-only NAS download path. The source archive is never
    # modified. Hold the engine lock so rotation cannot delete the selected copy.
    progress=RFFProgress(False);progress.phases=['recovery-download','recovery-hash','recovery-inspect','recovery-extract']
    progress.extract=extract
    print('PHASE: RECOVERY SOURCE / '+ident,flush=True)
    with (contextlib.nullcontext() if locked else engine.lock()),rff_open(engine,ident,storage,progress=progress) as (source,meta):
        parent=private_dir(engine.restores)
        work=Path(tempfile.mkdtemp(prefix='rff-recovery-',dir=parent));keep=False
        try:
            # A local/mounted repository is externally writable; validate a private
            # compressed copy. Managed SFTP rff_open already supplies a private copy.
            if remote_rff(engine,storage):path=source
            else:
                recovery_precheck(work,work,meta if extract else {'bytes':meta['bytes']})
                path=work/'source.rff'
                progress.begin('recovery-download',total_bytes=meta['bytes'],bytes_done=0)
                with source.open('rb') as src,path.open('xb') as dst:
                    shutil.copyfileobj(RFFProgressReader(src,progress),dst,1024*1024)
                progress.report(force=True,bytes_done=path.stat().st_size)
            if not remote_rff(engine,storage):
                progress.begin('recovery-hash',total_bytes=meta['bytes'],bytes_done=0)
                require(file_digest(path,progress=progress)==(meta['bytes'],meta['sha256']),'RECOVERY_ARCHIVE_HASH_MISMATCH')
            print('PHASE: RECOVERY INSPECT',flush=True)
            integrity=work/'extraction-hashes'
            with integrity.open('x',encoding='ascii') as index:
                plan,fmt=recovery_stream(path,key,lambda stream:recovery_scan(stream,index if extract else None),'recovery-inspect')
            require(plan['snapshot']==meta['snapshot'],'RECOVERY_CATALOG_MISMATCH')
            print('RECOVERY DEVICE NODES / '+json.dumps(plan['device_nodes'],sort_keys=True),flush=True)
            target=recovery_os(Path('/etc/os-release').read_text())
            same_os=ubuntu_pair(plan['source_os'],target,plan.get('source_arch')) if target.get('ID')=='ubuntu' else (
                all(plan['source_os'].get(k)==target.get(k) for k in ('ID','VERSION_ID')) and plan.get('source_arch')==os.uname().machine)
            plan['integrity_notes']=[]
            for field in ('live_changes','sparse_excluded'):
                count=meta.get(field,0)
                if type(count)==int and count>0:plan['integrity_notes'].append('RFF / '+field+' / '+str(count))
            plan.update(archive_time=meta['snapshot'].get('time'),archive_bytes=meta['bytes'],archive=ident,storage=storage,archive_sha256=meta['sha256'],format=fmt,target_os=target,os_compatible=same_os,live_apply=False,stage=None)
            # Logical file bytes and a per-entry allocation allowance. Actual
            # available space is also reported; no decompressed tar spool is used.
            plan['required_stage_bytes']=plan['estimated_data_bytes']+plan['entries']*4096
            plan['available_bytes']=shutil.disk_usage(work).free
            if extract:
                recovery_space(work,plan['required_stage_bytes'])
                dest=work/'root';dest.mkdir(mode=0o700)
                print('PHASE: RECOVERY EXTRACT / '+str(dest),flush=True)
                def unpack(stream):
                    env=dict(os.environ);env.pop('TAR_OPTIONS',None)
                    subprocess.run(['tar','-x','-f','-','-C',str(dest),'--strip-components=1','--numeric-owner','--same-owner','--same-permissions','--acls','--xattrs','--xattrs-include=*','--delay-directory-restore'],stdin=stream,env=env,check=True)
                    return True
                ok,extracted_fmt=recovery_stream(path,key,unpack,'recovery-extract')
                require(ok and extracted_fmt==fmt,'RECOVERY_EXTRACT_FAILED')
                with integrity.open(encoding='ascii') as index:
                    progress.begin('recovery-extract',step='recovery-check-files',files_done=0,total_files=plan['indexed_files'])
                    plan['verified_files']=verify_stage_hashes(dest,index,progress)
                integrity.unlink()
                progress.begin('recovery-extract',step='recovery-finish')
                materialize_sqlite(dest,plan['manifest_path'])
                plan['stage']=str(dest)
                if path.parent==work:path.unlink()
                atomic_json(work/'recovery.json',plan);keep=True
            print('PHASE: RECOVERY PREPARED / '+('STAGED' if extract else 'INSPECTED'),flush=True)
            return plan
        finally:
            if not keep:shutil.rmtree(work)


# W4.14: application migration from a completed recovery stage. The old OS,
# boot, networking, SSH credentials and RouterForge installation are not applied.
DEPLOY_PHASES_V1=['deploy-preflight','deploy-dependencies','deploy-data','deploy-applications','deploy-verify']
DEPLOY_PHASES=['deploy-preflight','deploy-dependencies','deploy-data','deploy-databases','deploy-applications','deploy-services','deploy-verify']
DEPLOY_PATH_LIMIT=256
DEPLOY_NAME=re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,95}\Z')
DEPLOY_PROJECT=re.compile(r'[a-z0-9][a-z0-9_-]{0,62}\Z')
DEPLOY_PROTECTED=('/opt/containerd','/opt/routerforge-server','/var/www/routerforge-acme','/usr/local/bin/rfs','/root/.ssh')
DEPLOY_ROOTS=('/home','/srv','/opt','/var/www','/root','/usr/local')


def deploy_exists(path):
    return os.path.lexists(path)


def deploy_inside(root, absolute_path):
    # No source or target path may traverse an absolute link from the archive.
    need(isinstance(absolute_path,str) and absolute_path.startswith('/') and len(absolute_path)<=1024,'DEPLOY_PATH_INVALID')
    parts=absolute_path.split('/')[1:]
    need(parts and all(p not in ('','.','..') and '\x00' not in p and '\n' not in p and '\r' not in p for p in parts),'DEPLOY_PATH_INVALID')
    path=root.joinpath(*parts)
    need(path.resolve()==path and within(path,root),'DEPLOY_PATH_LINK_OR_ESCAPE')
    return path


def deploy_read(root, name, limit=32*1024*1024):
    path=deploy_inside(root,name)
    st=path.lstat()
    need(stat.S_ISREG(st.st_mode) and st.st_size<=limit,'DEPLOY_SOURCE_METADATA_INVALID')
    return path.read_text(encoding='utf-8')


def deploy_stage(e, ident):
    need(isinstance(ident,str) and RUN_ID.fullmatch(ident),'DEPLOY_STAGE_ID_INVALID')
    row=run_get(e,ident)
    rec=row.get('recovery')
    need(row.get('operation')=='recovery-stage' and row.get('state')=='success' and isinstance(rec,dict) and rec.get('live_apply') is False,'DEPLOY_STAGE_NOT_READY')
    root=Path(rec.get('stage',''))
    need(root.name=='root' and root.parent.parent==e.restores and re.fullmatch(r'rff-recovery-[A-Za-z0-9_-]+',root.parent.name) and root.resolve()==root and root.is_dir(),'DEPLOY_STAGE_MISSING')
    st=root.parent.lstat();need(stat.S_ISDIR(st.st_mode) and st.st_uid==os.geteuid() and st.st_mode&0o077==0,'DEPLOY_STAGE_NOT_PRIVATE')
    meta=read_json(root.parent/'recovery.json',limit=262144,private=True)
    need(meta.get('stage')==str(root) and meta.get('archive')==rec.get('archive') and meta.get('archive_sha256')==rec.get('archive_sha256') and meta.get('live_apply') is False and meta.get('source_os')==rec.get('source_os'),'DEPLOY_STAGE_CHANGED')
    manifest=meta.get('manifest_path')
    need(isinstance(manifest,str) and re.fullmatch(r'var/lib/routerforge-server/backup-engine-capture/[a-f0-9]{32}/manifest\.json',manifest),'DEPLOY_MANIFEST_INVALID')
    inventory=json.loads(deploy_read(root,'/'+manifest.rsplit('/',1)[0]+'/system-inventory.json'))
    capture=json.loads(deploy_read(root,'/'+manifest))
    need(isinstance(inventory,dict) and isinstance(capture,dict) and isinstance(capture.get('databases',[]),list),'DEPLOY_INVENTORY_INVALID')
    for key in ('_destination','_ip_review'):inventory.pop(key,None)
    inventory['_deploy_capture']={'base':'/'+manifest.rsplit('/',1)[0],'databases':capture.get('databases',[])}
    inventory['_capture_warnings']=meta.get('integrity_notes',[])+capture.get('capture_warnings',[])
    inventory.pop('_portable',None)
    if meta['source_os'].get('ID')=='ubuntu' and meta['target_os'].get('ID')=='ubuntu':
        inventory['_portable']=meta['source_os'].get('VERSION_ID')!=meta['target_os'].get('VERSION_ID') or meta['source_os'].get('VERSION_ID')=='26.04'
    return root,meta,inventory


def deploy_accounts(root):
    users={};groups={}
    for line in deploy_read(root,'/etc/group',4*1024*1024).splitlines():
        p=line.split(':')
        if len(p)==4 and p[2].isdigit() and re.fullmatch(r'[a-z_][a-z0-9_-]{0,31}',p[0]):groups.setdefault(int(p[2]),p[0])
    for line in deploy_read(root,'/etc/passwd',4*1024*1024).splitlines():
        p=line.split(':')
        if len(p)==7 and p[2].isdigit() and p[3].isdigit() and re.fullmatch(r'[a-z_][a-z0-9_-]{0,31}',p[0]) and 1000<=int(p[2])<60000 and 1000<=int(p[3])<60000 and p[5]=='/home/'+p[0] and int(p[3]) in groups:
            users[p[0]]={'name':p[0],'uid':int(p[2]),'gid':int(p[3]),'group':groups[int(p[3])],'home':p[5]}
    return users


def deploy_account_state(account):
    import pwd,grp
    try:u=pwd.getpwnam(account['name'])
    except KeyError:u=None
    try:uid=pwd.getpwuid(account['uid'])
    except KeyError:uid=None
    try:g=grp.getgrnam(account['group'])
    except KeyError:g=None
    try:gid=grp.getgrgid(account['gid'])
    except KeyError:gid=None
    if u and (u.pw_uid!=account['uid'] or u.pw_gid!=account['gid'] or u.pw_dir!=account['home']):return 'ACCOUNT_CONFLICT'
    if uid and uid.pw_name!=account['name']:return 'ACCOUNT_UID_CONFLICT'
    if g and g.gr_gid!=account['gid'] or gid and gid.gr_name!=account['group']:return 'ACCOUNT_GID_CONFLICT'
    return 'ready'


def deploy_item_id(kind,name):return hashlib.sha256((kind+'\0'+name).encode()).hexdigest()[:24]


def deploy_completed(e,stage):
    result=set();seen=set()
    for row in runs(e):
        if row.get('operation')!='recovery-deploy' or row.get('snapshot')!=stage:continue
        items=row.get('deployment',{}).get('items',[])
        if not items:continue
        state=observed_run_state(row)
        if state not in TERMINAL:continue
        for item in items:
            # Runs are newest first. A failed retry supersedes older successes.
            ident=item.get('id')
            if ident in seen:continue
            seen.add(ident)
            if item.get('state')!='success':continue
            health_pending=not item.get('health_verified') and (
                item.get('active') or item.get('timer') and item.get('enabled') or
                item.get('kind')=='container' and item.get('running'))
            if state!='interrupted' or not health_pending:result.add(ident)
    return result


from contextvars import ContextVar
from functools import wraps
_plan_reads=ContextVar('plan_reads',default=None)


def plan_read(fn):
    @wraps(fn)
    def read(*args,**kw):
        cache=_plan_reads.get()
        if cache is None or kw:return fn(*args,**kw)
        key=(fn,args)
        if key not in cache:cache[key]=fn(*args)
        return cache[key]
    return read


def deploy_plan(e,ident,target=Path('/'),account_state=deploy_account_state):
    token=_plan_reads.set({})
    try:return _build_deploy_plan(e,ident,target,account_state)
    finally:_plan_reads.reset(token)


def existing_content_matches(root,target,items):
    # Report only. Never grant a dependency or overwrite permission based on a comparison.
    budget=128*1024*1024
    entries=1536
    matched=set()
    flags=os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK
    def compare(a,b,depth=0):
        nonlocal entries,budget
        entries-=1
        if entries<0 or depth>24:return False
        x,y=os.fstat(a),os.fstat(b)
        if (x.st_mode,x.st_uid,x.st_gid)!=(y.st_mode,y.st_uid,y.st_gid):return False
        if stat.S_ISDIR(x.st_mode):
            def children(fd):
                names=set()
                with os.scandir(fd) as rows:
                    for row in rows:
                        if len(names)>=entries:raise ValueError
                        names.add(row.name)
                return names
            names=children(a)
            if (not depth and not names) or names!=children(b):return False
            for name in sorted(names):
                with contextlib.ExitStack() as stack:
                    pair=[]
                    for fd,parent in ((a,x),(b,y)):
                        st=os.stat(name,dir_fd=fd,follow_symlinks=False)
                        if st.st_dev!=parent.st_dev or not (stat.S_ISDIR(st.st_mode) or stat.S_ISREG(st.st_mode)):return False
                        child=os.open(name,flags,dir_fd=fd);stack.callback(os.close,child)
                        if not os.path.samestat(st,os.fstat(child)):return False
                        pair.append(child)
                    if not compare(*pair,depth+1):return False
        elif stat.S_ISREG(x.st_mode) and x.st_nlink==y.st_nlink==1 and x.st_size==y.st_size and x.st_size<=budget:
            budget-=x.st_size
            left=x.st_size
            while left:
                chunk=os.read(a,min(262144,left))
                if not chunk or chunk!=os.read(b,len(chunk)):return False
                left-=len(chunk)
        else:return False
        return x.st_ctime_ns==os.fstat(a).st_ctime_ns and y.st_ctime_ns==os.fstat(b).st_ctime_ns
    for item in items:
        if item['state']!='TARGET_EXISTS' or item['kind']!='data':continue
        path=item['name']
        try:
            with contextlib.ExitStack() as stack:
                fds=[]
                for base in (root,target):
                    p=deploy_inside(base,path)
                    st=p.lstat()
                    if not (stat.S_ISDIR(st.st_mode) or stat.S_ISREG(st.st_mode)) or os.path.ismount(p):raise ValueError
                    fd=os.open(p,flags);stack.callback(os.close,fd)
                    if not os.path.samestat(st,os.fstat(fd)):raise ValueError
                    fds.append(fd)
                if compare(*fds):matched.add(item['id'])
        except (OSError,ValueError,RuntimeError,Failure):continue
    return matched


def _build_deploy_plan(e,ident,target=Path('/'),account_state=deploy_account_state):
    root,meta,inventory=deploy_stage(e,ident)
    users=deploy_accounts(root);completed=deploy_completed(e,ident);items=[];omitted=[str(x)[:120] for x in inventory.get('_capture_warnings',[])[:20]]
    if source_running(inventory) is None:omitted.append('systemd: source running state unknown')
    if 'public_addresses' not in inventory:omitted.append('Network: source public addresses unknown')
    for prefix in DEPLOY_ROOTS:
        try:base=deploy_inside(root,prefix)
        except Failure:continue
        if not base.is_dir():continue
        for source in sorted(base.iterdir()):
            if not DEPLOY_NAME.fullmatch(source.name) or source.is_symlink() or not source.is_dir():continue
            name=prefix+'/'+source.name
            if name in DEPLOY_PROTECTED or source.name in ('lost+found','snap','cache','tmp') or prefix=='/usr/local' and source.name in ('bin','sbin','lib','lib64','include','share','etc','games','src','man'):continue
            ident_item=deploy_item_id('data',name);account=users.get(source.name) if prefix=='/home' else None
            state='ready'
            if prefix=='/home' and account is None:state='ACCOUNT_NOT_PORTABLE'
            if account and state=='ready':state=account_state(account)
            try:
                dest=deploy_inside(target,name)
                if deploy_exists(dest):state='restored' if ident_item in completed and dest.is_dir() else 'TARGET_EXISTS'
                elif not dest.parent.is_dir():state='TARGET_PARENT_MISSING'
            except Failure:state='TARGET_PATH_LINK'
            items.append({'id':ident_item,'kind':'data','name':name,'state':state,'account':account})
    commands,owned=local_inventory(root,omitted)
    discovered=application_roots(root,items,commands,owned) if owned else []
    items.extend(env_extra_data(root,target,completed,discovered))
    env_web_merge_items(items,root,target,completed)
    extras=[]
    loose_files(root,target,extras,commands,owned,omitted,items)
    env_bind_items(root,target,items,completed)
    data_items=list(items)
    vendors,notes=env_apt_items(root,target,meta);items.extend(vendors);omitted.extend(notes)
    packages,package_notes=env_packages(root,target,inventory,completed);items.extend(packages);omitted.extend(package_notes)
    databases,db_notes=env_database_items(root,inventory,completed);items.extend(databases);omitted.extend(db_notes)
    docker=inventory.get('docker',{})
    if not isinstance(docker,dict):docker={}
    containers=docker.get('containers',[])
    if not isinstance(containers,list):containers=[]
    projects={}
    for row in containers[:128]:
        if not isinstance(row,dict):continue
        project=row.get('compose_project','');files=row.get('compose_files','')
        if not isinstance(project,str) or not DEPLOY_PROJECT.fullmatch(project) or not isinstance(files,str) or not files:
            omitted.append('Docker: '+str(row.get('name','?'))[:96]);continue
        projects.setdefault(project,set()).add(files)
    for project,configs in sorted(projects.items()):
        state='ready';files=[];depends=set()
        if len(configs)!=1:state='COMPOSE_CONFIG_AMBIGUOUS'
        else:
            files=next(iter(configs)).split(',')
            if not 1<=len(files)<=12:state='COMPOSE_CONFIG_INVALID'
            else:
                for name in files:
                    try:
                        f=deploy_inside(root,name);need(f.is_file(),'COMPOSE_CONFIG_MISSING')
                        owner=next((x for x in data_items if name.startswith(x['name']+'/')),None)
                        need(owner and owner['state'] in ('ready','restored'),'COMPOSE_DATA_NOT_PORTABLE');depends.add(owner['id'])
                    except (Failure,OSError):state='COMPOSE_CONFIG_NOT_PORTABLE';break
        item_id=deploy_item_id('compose',project)
        if item_id in completed:state='restored'
        items.append({'id':item_id,'kind':'compose','name':project,'state':state,'files':files if state=='ready' else [],'depends':sorted(depends)})
    standalone=env_standalone_items(root,inventory,data_items,completed)
    if target==Path('/') and standalone:env_existing_containers(standalone,deploy_command)
    items.extend(standalone)
    recovered={'Docker: '+x['name'] for x in standalone}
    omitted=[x for x in omitted if x not in recovered]
    units,unit_notes=env_custom_units(root,target,inventory,items,completed);items.extend(units)
    definitions=env_unit_definitions(root,target,items,completed,unit_notes);items.extend(definitions)
    items.extend(env_unit_activation_items(root,target,inventory,definitions,completed))
    represented={'systemd: '+x['name'] for x in definitions};omitted.extend(x for x in unit_notes if x not in represented)
    configs,notes=env_settings_items(root,target,completed);items.extend(configs);omitted.extend(notes)
    schedules,notes=env_cron_items(root,target,completed,items);items.extend(schedules);omitted.extend(notes)
    recovery_timers(root,target,items,completed,omitted)
    extras=[x for x in extras if not any(r['name']==x['name'] for r in items)]
    extras.sort(key=lambda x:(x['name'].startswith('/root/'),x['name']))
    commands_to_restore=cli_items(root,target,items+extras,omitted,commands,owned)
    # Copy standalone dependencies before their links, then unrelated loose files.
    required={dep for x in commands_to_restore for dep in x.get('depends',[])}
    launchers=[x for x in extras if x['id'] in required]+commands_to_restore+[x for x in extras if x['id'] not in required]
    room=max(0,DEPLOY_PATH_LIMIT-len(items))
    if len(launchers)>room:omitted.insert(0,'Files / CLI: '+str(len(launchers)-room)+' pending next pass')
    items.extend(launchers[:room])
    # Select supporting files with their services, including scripts referenced by wrappers.
    for service in items:
        if service['kind'] not in ('unit-activate','unit','unit-definition') or service['state']!='ready':continue
        stem=service['name'].removesuffix('.service')
        refs=set()
        try:
            unit=deploy_read(root,'/etc/systemd/system/'+service['name'],65536)
            refs.update(re.findall(r'/(?:opt|etc|usr/local/bin|usr/local/sbin)/[A-Za-z0-9._-]+',unit))
            for path in sorted(refs):
                if not path.startswith(('/usr/local/bin/','/usr/local/sbin/')):continue
                try:refs.update(re.findall(r'/(?:opt|etc|usr/local/bin|usr/local/sbin)/[A-Za-z0-9._-]+',deploy_read(root,path,262144)))
                except (Failure,OSError,UnicodeError):pass
        except (Failure,OSError,UnicodeError):pass
        service['depends']=sorted(set(service.get('depends',[]))|{f['id'] for f in items if (f.get('standalone_file') or f.get('cli_source')) and (f['name'] in refs or f['name']=='/etc/'+stem+'.conf')})
    recovery_options(root,inventory,items,completed,omitted)
    need(len(items)<=DEPLOY_PATH_LIMIT,'DEPLOY_TOO_MANY_ITEMS')
    # A data migration never silently claims the old system or native services
    # have been restored. Do not expose package environment or Docker secrets.
    plan={'schema':1,'stage':ident,'archive':meta['archive'],'source_os':meta['source_os'],'target_os':meta['target_os'],'items':items,'not_migrated':omitted[:60],'not_migrated_count':len(omitted),'whole_system':False,'mode':'server-environment'}
    raw=json.dumps(plan,sort_keys=True,ensure_ascii=True,separators=(',',':')).encode()
    need(len(raw)<128*1024,'DEPLOY_PLAN_TOO_LARGE')
    plan['digest']=hashlib.sha256(raw).hexdigest()
    if target==Path('/'):
        plan['service_health']=service_comparison(items,inventory,service_snapshot(deploy_command))
    return plan


def deploy_selection(plan,digest,selection):
    need(isinstance(digest,str) and re.fullmatch(r'[a-f0-9]{64}',digest) and digest==plan['digest'],'DEPLOY_PLAN_CHANGED')
    need(isinstance(selection,list) and 0<len(selection)<=DEPLOY_PATH_LIMIT and all(isinstance(x,str) and re.fullmatch(r'[a-f0-9]{24}',x) for x in selection) and len(set(selection))==len(selection),'DEPLOY_SELECTION_INVALID')
    chosen=[x for x in plan['items'] if x['id'] in selection]
    need(len(chosen)==len(selection) and all(x['state']=='ready' for x in chosen),'DEPLOY_ITEM_NOT_READY')
    available=set(selection)|{x['id'] for x in plan['items'] if x['state']=='restored'}
    need(all(set(x.get('depends',[]))<=available for x in chosen),'DEPLOY_DATA_SELECTION_REQUIRED')
    return chosen


def deploy_stream_copy(argv,env,timeout,progress):
    # rsync progress2 uses carriage returns, including when stdout is a pipe.
    import selectors
    deadline=time.monotonic()+(timeout or 7200)
    base=progress.values.get('bytes_done',0)
    files=progress.values.get('copy_files',0)
    last=0
    def emit(line):
        nonlocal last
        match=re.match(rb'\s*([0-9,]+)\s+\d+%',line)
        if not match:return
        last=max(last,int(match[1].replace(b',',b'')))
        values=dict(bytes_done=base+last)
        count=re.search(rb'xfr#([0-9,]+)',line)
        if count:values['copy_files']=files+int(count[1].replace(b',',b''))
        progress.report(**values)
    with subprocess.Popen(argv,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,env=env,start_new_session=True) as proc:
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(proc.stdout,selectors.EVENT_READ)
                pending=b''
                while True:
                    remain=deadline-time.monotonic()
                    if remain<=0 or not selector.select(remain):raise subprocess.TimeoutExpired(argv,timeout)
                    chunk=os.read(proc.stdout.fileno(),65536)
                    if not chunk:break
                    lines=(pending+chunk).replace(b'\r',b'\n').split(b'\n')
                    pending=lines.pop()[-2048:]
                    for line in lines:emit(line)
                emit(pending)
            rc=proc.wait(timeout=max(0,deadline-time.monotonic()))
            need(rc==0,'DEPLOY_COMMAND_FAILED / rsync / rc='+str(rc))
            progress.report(force=True)
        except BaseException:
            if proc.poll() is None:
                with contextlib.suppress(ProcessLookupError):os.killpg(proc.pid,signal.SIGKILL)
            raise


def deploy_command(argv, capture=False, cwd=None, timeout=None, progress=None, stdin=None):
    env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','HOME':'/root','LC_ALL':'C.UTF-8','DEBIAN_FRONTEND':'noninteractive','NEEDRESTART_MODE':'l'}
    try:
        if progress is not None and argv[0]=='rsync':
            return deploy_stream_copy(argv,env,timeout,progress)
        p=subprocess.run(argv,stdin=subprocess.DEVNULL if stdin is None else stdin,stdout=subprocess.PIPE if capture else None,stderr=subprocess.PIPE if capture else None,cwd=cwd,env=env,timeout=timeout,check=False,text=capture)
    except (OSError,subprocess.TimeoutExpired):raise Failure('DEPLOY_COMMAND_UNAVAILABLE_OR_TIMEOUT / '+str(argv[0])) from None
    if p.returncode and argv[0]=='apt-get' and capture:
        lines=[l.strip() for l in ((p.stderr or '')+'\n'+(p.stdout or '')).splitlines() if l.strip().startswith(('E:','Error:')) or 'Depends:' in l or 'Conflicts:' in l]
        detail=re.sub(r'\S+://\S+','[repository]', ' | '.join(lines[:4]))[:380]
        raise Failure('DEPLOY_APT_PREVIEW / rc='+str(p.returncode)+' / '+(detail or 'dependency resolution failed'))
    if p.returncode:raise Failure('DEPLOY_COMMAND_FAILED / '+str(argv[0])+' / rc='+str(p.returncode))
    return p.stdout if capture else None



def recovery_probe(*args):
    return deploy_command(list(args),capture=True,timeout=20)


def recovery_host(cmd):
    links=json.loads(cmd('ip','-j','-d','address','show'))
    host={'public_ipv4':public_addresses(links,4),'public_ipv6':public_addresses(links,6)}
    host['route']=cmd('sh','-c','ip -4 route get 1.1.1.1 || true').strip()
    return host


def archive_runtime(cmd):
    import migration as m
    host=recovery_host(cmd)
    host['runtime']=m.runtime_snapshot(cmd,host)
    for key,args in [('routes',('ip','route','show','table','all')),('rules',('ip','rule')),
                     ('nat',('iptables-save','-t','nat')),('forward',('iptables','-S','FORWARD'))]:
        try:host[key]=cmd(*args)
        except Failure:
            if key in ('nat','forward') and not shutil.which(args[0]):host[key]=''
            else:raise
    host['schema']=1
    return host


def runtime_source(inventory):
    host=inventory.get('recovery_runtime')
    if not isinstance(host,dict) or host.get('schema')!=1:return None
    runtime=host.get('runtime')
    if not isinstance(runtime,dict) or runtime.get('fixed_bindings') is not True:return None
    if not all(isinstance(host.get(k),list) for k in ('public_ipv4','public_ipv6')):return None
    if not all(isinstance(host.get(k),str) for k in ('route','routes','rules','nat','forward')):return None
    if not all(isinstance(runtime.get(k),list) for k in ('vpn','ports','tables')):return None
    fw=runtime.get('firewall')
    if not isinstance(fw,dict) or not isinstance(fw.get('active'),bool) or not isinstance(fw.get('families'),dict) or set(fw['families'])!={'4','6'}:return None
    for family in fw['families'].values():
        if not isinstance(family,dict) or not all(isinstance(family.get(k),list) for k in ('rules','chains')):return None
        if not all(isinstance(family.get(k),bool) for k in ('ufw','drop')):return None
    return host


def recovery_mapping(inventory,dst):
    import migration as m
    import ipaddress
    src=runtime_source(inventory) or {}
    old={'route':src.get('route','')}
    for family in (4,6):
        key='public_ipv'+str(family)
        values=src.get(key,(inventory.get('public_addresses') or {}).get(str(family),[]))
        need(isinstance(values,list),'DEPLOY_ADDRESS_INVALID')
        old[key]=[]
        for value in values:
            try:addr=ipaddress.ip_address(value)
            except ValueError:raise Failure('DEPLOY_ADDRESS_INVALID') from None
            need(isinstance(value,str) and addr.version==family and addr.is_global and not addr.is_multicast,'DEPLOY_ADDRESS_INVALID')
            old[key].append(str(addr))
    for host in (old,dst):
        for addr in re.findall(r'\bsrc (\S+)',host['route']):
            try:ipaddress.IPv4Address(addr)
            except ValueError:raise Failure('DEPLOY_ROUTE_INVALID') from None
    mapping=m.address_map(old,dst)
    if len(dst['public_ipv6'])==1:mapping.update(dict.fromkeys(old['public_ipv6'],dst['public_ipv6'][0]))
    return old['route'],dst['route'],{a:b for a,b in mapping.items() if a!=b}


def prepare_application(tree,inventory):
    # Work on the private rsync copy before rename. Never edit the archive.
    import migration as m
    context=inventory.get('_destination')
    if context is None:return
    old,new,mapping=recovery_mapping(inventory,context)
    issues=set()
    for base,dirs,files in os.walk(tree,followlinks=False):
        folder=Path(base)
        if 'pyvenv.cfg' in files:
            cfg=folder/'pyvenv.cfg'
            need(not cfg.is_symlink() and cfg.is_file() and cfg.stat().st_size<=65536,'DEPLOY_VENV_CONFIG_INVALID')
            version=re.search(r'(?m)^version\s*=\s*(\d+\.\d+)',cfg.read_text())
            interpreter=folder/'bin/python'
            compatible=version and version[1]=='.'.join(map(str,sys.version_info[:2])) and inventory.get('machine')==os.uname().machine
            compatible=compatible and inventory.get('python_abi',sys.implementation.cache_tag)==sys.implementation.cache_tag
            if inventory.get('_portable'):compatible=bool(version and version[1]=='.'.join(map(str,sys.version_info[:2])))
            if compatible and not inventory.get('_portable') and inventory.get('libc')!=os.confstr('CS_GNU_LIBC_VERSION'):
                compatible=not any(p.name.endswith('.so') or '.so.' in p.name for p in folder.rglob('*'))
            need(compatible and interpreter.is_file() and interpreter.resolve()==Path(sys.executable).resolve(),
                 'DEPLOY_VENV_REBUILD_REQUIRED / '+str(folder.relative_to(tree)))
            dirs.clear()
            continue
        dirs[:]=[d for d in dirs if d not in ('.git','.ssh','.gnupg','node_modules','__pycache__')]
        for name in files:
            path=folder/name
            if path.suffix not in ('.conf','.cfg','.ini','.json','.yaml','.yml','.env','.toml','.service','.socket') and name not in ('.env','.web-public-ip'):continue
            if path.is_symlink() or not path.is_file() or path.stat().st_nlink!=1:continue
            m.adapt(path,old,new,issues,mapping)
    if issues:
        inventory.setdefault('_ip_review',[]).extend([str(Path(p).relative_to(tree))+':'+str(n) for p,n in sorted(issues)[:20]])


def recovery_options(root,inventory,items,completed,omitted):
    src=runtime_source(inventory)
    if src:
        for unit in list(items):
            if unit['kind']!='unit' or not unit.get('enabled') or unit['state'] not in ('ready','restored'):continue
            unit['enabled']=False
            ident=deploy_item_id('service-start',unit['name'])
            items.append(dict(kind='service-start',id=ident,name=unit['name'],state='restored' if ident in completed else 'ready',
                              depends=[unit['id']],default_select=True))
        items.append(dict(kind='network',id=deploy_item_id('network','vpn'),name='VPN / UFW / AntiScan / NAT',state='ready',default_select=False,network_review=True))
        items.append(dict(kind='runtime',id=deploy_item_id('runtime','server'),name='Verify server runtime / SSH',state='ready',default_select=False))
    else:omitted.append('Network: full runtime unavailable in archive')
    # DKMS is restored as a normal recovery item.  The selected source/version
    # comes from the immutable system inventory; old kernel artifacts are
    # never copied to the target.
    required=inventory.get('dkms_required',[])
    if inventory.get('dkms_selection_error'):
        omitted.append('DKMS: '+str(inventory['dkms_selection_error'])[:120])
    if isinstance(required,list):
        for row in required:
            if not isinstance(row,dict):continue
            name,version,source=row.get('name'),row.get('version'),row.get('source')
            if not (isinstance(name,str) and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._+~_-]{0,100}',name) and
                    isinstance(version,str) and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._+~_-]{0,100}',version) and
                    isinstance(source,str) and re.fullmatch(r'/usr/src/[A-Za-z0-9][A-Za-z0-9._+~_-]{0,100}',source)):
                omitted.append('DKMS: invalid source metadata');continue
            try:source_path=deploy_inside(root,source)
            except Failure:omitted.append('DKMS: invalid source '+source);continue
            if not source_path.is_dir() or source_path.is_symlink():
                omitted.append('DKMS: sources missing '+name+' '+version);continue
            try:digest=dkms_tree_hash(source_path)
            except (Failure,OSError):
                omitted.append('DKMS: incomplete sources '+name+' '+version);continue
            ident=deploy_item_id('dkms',name+'\0'+version)
            items.append(dict(kind='dkms',id=ident,name=name,version=version,source=source,
                              sha256=digest,built_modules=row.get('built_modules',[]),
                              autoinstall=bool(row.get('autoinstall')),required=bool(row.get('required',True)),
                              state='restored' if ident in completed else 'ready',default_select=True))
    for data in list(items):
        account=data.get('account')
        if not account or data['state'] not in ('ready','restored'):continue
        user=account['name']
        if not isinstance(inventory.get('linger'),list) or user not in inventory['linger']:continue
        try:base=deploy_inside(root,account['home']+'/.config/systemd/user')
        except Failure:continue
        wants=base/'default.target.wants'
        if not wants.is_dir() or wants.is_symlink():continue
        units=[]
        for link in sorted(wants.iterdir()):
            if ENV_UNIT.fullmatch(link.name) and link.is_symlink() and os.readlink(link) in ('../'+link.name,account['home']+'/.config/systemd/user/'+link.name):
                unit=base/link.name
                if unit.is_file() and not unit.is_symlink():units.append(link.name)
        if units:
            items.append(dict(kind='user-services',name=user,id=deploy_item_id('user-services',user),account=account,
                              state='ready',depends=[data['id']],units=units,default_select=False))


def activate_user(item,call):
    account=item['account']
    need(deploy_account_state(account)=='ready','DEPLOY_ACCOUNT_CHANGED')
    user=account['name'];uid=str(account['uid'])
    prefix=['runuser','-u',user,'--','env','XDG_RUNTIME_DIR=/run/user/'+uid,
            'DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/'+uid+'/bus','systemctl','--user']
    call(['loginctl','enable-linger',user],timeout=30)
    call(['systemctl','start','user@'+uid+'.service'],timeout=60)
    call(prefix+['daemon-reload'],timeout=30)
    call(prefix+['start',*item['units']],timeout=120)
    for name in item['units']:
        need(call(prefix+['is-active',name],capture=True,timeout=20).strip()=='active','DEPLOY_USER_SERVICE_FAILED / '+name)
    return dict(linger=True,units=item['units'])



def recover_network(root,src,dst,job):
    import migration as m
    import shlex
    # Journal outside the extracted tree. Revert an interrupted attempt first.
    def undo():
        try:m.network(job,src,dst,undo=True)
        finally:
            m.firewall_restore(job)
            saved=job/'sets.json'
            if saved.exists():
                existing=set(recovery_probe('ipset','list','-name').splitlines())
                for name in json.loads(saved.read_text()):
                    if name in existing:recovery_probe('ipset','destroy',name)
                saved.unlink()
    if (job/'committed.json').exists():
        verify_destination(dst)
        errors=m.check_firewall(src['runtime']['firewall'],m.firewall_snapshot(recovery_probe))
        need(not errors,'DEPLOY_FIREWALL_DRIFT')
        return dict(firewall_verified=True,resumed=True)
    if any((job/f).exists() for f in ('network.json','hooks.json','ufw-previous.json','sets.json')):undo()
    fw=src['runtime']['firewall']
    for family,entry in fw['families'].items():
        text='\n'.join('-N '+name for name in entry['chains'])+'\n'+'\n'.join(shlex.join(r) for r in entry['rules'])
        need(m.anti_rules(text)==(entry['chains'],entry['rules']),'DEPLOY_ANTISCAN_INVALID')
        for rule in entry['rules']:
            need(all(isinstance(token,str) and not re.search(r'[\r\n\x00]',token) and not token.startswith(('-M','--modprobe')) for token in rule),'DEPLOY_ANTISCAN_INVALID')
            need(rule[0]=='-A' and rule[1] in [*entry['chains'],'INPUT','ufw-before-input','ufw6-before-input']
                 and not set(rule).intersection(('-M','--modprobe','-t','--table')),'DEPLOY_ANTISCAN_INVALID')
    if fw['active']:
        # Never copy archived UFW shell hooks, executable files or defaults.
        stage=job/'stage/etc/ufw'
        stage.mkdir(parents=True,exist_ok=True)
        for part in ('before','after','user'):
            for suffix in ('.rules','6.rules'):
                name=part+suffix
                text=deploy_read(root,'/etc/ufw/'+name,4*1024*1024)
                need('\0' not in text and '*filter' in text,'DEPLOY_UFW_INVALID')
                (stage/name).write_text(text)
                (stage/name).chmod(0o600)
        m.verify_firewall_stage(job,src,dst)
    sets=[];created=set()
    if any(x['rules'] for x in fw['families'].values()):
        config=deploy_inside(root,'/etc/ipset.conf')
        if config.is_file():
            for line in deploy_read(root,'/etc/ipset.conf',16*1024*1024).splitlines():
                if not line.strip() or line.lstrip().startswith('#'):continue
                args=shlex.split(line)
                need(len(args)>=3 and args[0] in ('create','add') and re.fullmatch(r'[A-Za-z0-9_.][\w.-]{0,30}',args[1])
                     and not any(a.startswith('-') for a in args[2:]),'DEPLOY_IPSET_INVALID')
                if args[0]=='create':created.add(args[1])
                need(args[1] in created,'DEPLOY_IPSET_UNDECLARED')
                sets.append(line)
    try:
        if sets:
            existing=set(recovery_probe('ipset','list','-name').splitlines())
            need(not created.intersection(existing),'DEPLOY_IPSET_CONFLICT')
            atomic_json(job/'sets.json',sorted(created))
            with tempfile.TemporaryFile() as stream:
                stream.write(('\n'.join(sets)+'\n').encode());stream.seek(0)
                deploy_command(['ipset','restore','-exist'],stdin=stream,timeout=120)
        m.configure_firewall(job,src,dst,rules_only=True)
        m.restore_hooks(job,fw)
        m.network(job,src,dst)
        errors=m.check_firewall(fw,m.firewall_snapshot(recovery_probe))
        need(not errors,'DEPLOY_FIREWALL_FAILED / '+', '.join(errors))
        verify_destination(dst)
        atomic_json(job/'committed.json',{'verified':True})
    except Exception:
        undo()
        raise
    return dict(firewall_verified=True,ipset_records=len(sets))


def verify_destination(dst,cmd=recovery_probe):
    import migration as m
    need(dst['live_ssh'] and set(dst['live_ssh'])<=set(m.ssh_listeners(cmd)),'DEPLOY_SSH_LOST')
    m.ensure_access(cmd,dst)
    current=recovery_host(cmd)
    for key in ('public_ipv4','public_ipv6'):
        need(set(dst[key])<=set(current[key]),'DEPLOY_TARGET_ADDRESS_LOST')
    def route(text):return re.findall(r'\b(?:via|dev|src) (\S+)',text)
    need(route(dst['route'])==route(current['route']),'DEPLOY_TARGET_ROUTE_CHANGED')


def verify_archive_runtime(src,dst,cmd=recovery_probe):
    import migration as m
    verify_destination(dst,cmd)
    errors=m.runtime_errors(src,dst,cmd)
    need(not errors,'DEPLOY_RUNTIME_INCOMPLETE / '+', '.join(errors[:16]))
    return dict(runtime_verified=True,ssh_listeners=dst['live_ssh'],endpoints=len(src['runtime']['ports']))


def deploy_dependencies(items, call=deploy_command):
    packages=[]
    required=[]
    if any(x['kind']=='network' for x in items):
        required.extend(pkg for pkg in ('ufw','ipset','iptables','rsync') if not shutil.which(pkg))
    if any(x['kind']=='user-services' for x in items) and not Path('/usr/lib/systemd/user/dbus.socket').exists():
        required.append('dbus-user-session')
    if required:
        call(['apt-get','update'],timeout=600)
        apt_preview(required,call,required)
        call([*APT_RECOVERY_FLAGS,'-y','install',*required],timeout=600)
    if any(x['kind'] in ('data','merge','certificates','container','compose','nginx') for x in items) and not shutil.which('rsync'):packages.append('rsync')
    docker_needed=any(x['kind'] in ('compose','container') for x in items)
    compose_needed=any(x['kind']=='compose' for x in items)
    if docker_needed and not shutil.which('docker'):packages.append('docker.io')
    if compose_needed:
        if not shutil.which('docker'):packages.append('docker-compose-v2')
        else:
            try:call(['docker','compose','version'],capture=True,timeout=15)
            except Failure:packages.append('docker-compose-v2')
    packages.extend(x['name'] for x in items if x['kind']=='package')
    current=env_status(Path('/')) or {}
    for item in items:
        if item['kind'] in ('postgresql','mysql') and item['package'] not in current:packages.append(item['package'])
    if any(x['kind']=='nginx' for x in items) and not shutil.which('nginx'):packages.append('nginx')
    if any(x['kind']=='certificates' for x in items) and not shutil.which('openssl'):packages.append('openssl')
    if any(x['kind']=='schedule' and not x.get('timer') for x in items) and 'cron' not in current:packages.append('cron')
    if packages:env_apt_apply(packages,call)
    if docker_needed:call(['docker','info','--format','{{.ServerVersion}}'],capture=True,timeout=30)
    if compose_needed:call(['docker','compose','version'],capture=True,timeout=15)


def deploy_create_account(account,call=deploy_command):
    import pwd,grp
    need(deploy_account_state(account)=='ready','DEPLOY_ACCOUNT_CHANGED')
    try:grp.getgrnam(account['group'])
    except KeyError:call(['groupadd','--gid',str(account['gid']),account['group']],timeout=30)
    try:pwd.getpwnam(account['name'])
    except KeyError:call(['useradd','--uid',str(account['uid']),'--gid',str(account['gid']),'--home-dir',account['home'],'--no-create-home','--shell','/bin/bash','--password','!',account['name']],timeout=30)
    need(deploy_account_state(account)=='ready','DEPLOY_ACCOUNT_VERIFY_FAILED')


def deploy_rsync(source,dest,call=deploy_command,home=False,excludes=()):
    # Restore a verified tree without following archived links. Do not preserve
    # source SSH authorizations or passwords on a different VPS.
    need(source.is_dir() and source.resolve()==source and dest.is_dir() and dest.resolve()==dest,'DEPLOY_COPY_PATH_INVALID')
    size=int(call(['du','-s','-B1','--',str(source)],capture=True,timeout=180).split()[0])
    need(shutil.disk_usage(dest).free>size+256*1024*1024,'DEPLOY_INSUFFICIENT_SPACE')
    # Device nodes belong in an offline filesystem recovery, not a live app
    # directory. Fail explicitly instead of dropping them silently.
    special=call(['find',str(source),'-xdev','(', '-type','b','-o','-type','c',')','-print','-quit'],capture=True,timeout=180)
    need(not special.strip(),'DEPLOY_DEVICE_NODE_REQUIRES_OFFLINE_RECOVERY')
    args=[*RECOVERY_RSYNC,'--one-file-system','--info=progress2','--outbuf=L','--no-inc-recursive','--no-devices']
    if home:args.extend(['--exclude=/.ssh/','--exclude=/.ssh','--exclude=/.gnupg/'])
    args.extend('--exclude='+re.sub(r'([*?\[\\])',r'\\\1',p) for p in excludes)
    call([*args,'--',str(source)+'/',str(dest)+'/'],timeout=7200)


def deploy_rename_new(source,dest):
    # Linux renameat2 with RENAME_NOREPLACE: never replace an existing target,
    # even if it appeared after preview or is an empty directory.
    import ctypes
    libc=ctypes.CDLL(None,use_errno=True)
    fn=getattr(libc,'renameat2',None);need(fn is not None,'DEPLOY_ATOMIC_PUBLISH_UNAVAILABLE')
    fn.argtypes=[ctypes.c_int,ctypes.c_char_p,ctypes.c_int,ctypes.c_char_p,ctypes.c_uint];fn.restype=ctypes.c_int
    if fn(-100,os.fsencode(source),-100,os.fsencode(dest),1)!=0:raise Failure('DEPLOY_TARGET_PUBLISH_FAILED / errno='+str(ctypes.get_errno()))


def deploy_sqlite(root,inventory,prefix,dest):
    capture=inventory.get('_deploy_capture',{})
    count=0
    for db in capture.get('databases',[]):
        if not isinstance(db,dict) or db.get('type')!='sqlite' or db.get('automatic') is True:continue
        source=db.get('source');filename=db.get('file')
        if not isinstance(source,str) or not source.startswith(prefix+'/'):continue
        need(isinstance(filename,str) and re.fullmatch(r'sqlite-[0-9]{3,}\.db',filename),'DEPLOY_SQLITE_MANIFEST_INVALID')
        relative=source[len(prefix):];need(not relative.startswith(('/.ssh/','/.gnupg/')),'DEPLOY_SQLITE_PROTECTED_PATH')
        src=deploy_inside(root,capture['base']+'/'+filename);dst=deploy_inside(dest,relative)
        need(src.is_file() and dst.parent.is_dir() and not deploy_exists(dst),'DEPLOY_SQLITE_TARGET_INVALID')
        # Captured SQLite files replace the deliberately excluded live DB;
        # original file ownership is unavailable, so use the restored parent.
        need(sqlite_snapshot_check(src) is None,'DEPLOY_SQLITE_INTEGRITY_FAILED')
        with src.open('rb') as reader,dst.open('xb') as writer:shutil.copyfileobj(reader,writer,1024*1024)
        st=dst.parent.stat();os.chown(dst,st.st_uid,st.st_gid);dst.chmod(0o600);count+=1
    return count


CLI_DIRS=('/usr/local/bin','/usr/local/sbin','/usr/bin','/usr/sbin')
CLI_APPS={'x-ui':('x-ui',),'rkn':('rkn','rkn-guard','antiscan')}


def local_inventory(root,notes):
    # Scan package manifests once. Merged /usr aliases refer to the same files.
    commands=set();owned=set();seen=False
    try:
        info=deploy_inside(root,'/var/lib/dpkg/info')
        for f in info.glob('*.list'):
            if f.is_symlink() or not f.is_file():continue
            with f.open(errors='replace') as lines:
                for line in lines:
                    path=line.rstrip('\n')
                    if path.startswith(('/bin/','/sbin/')):path='/usr'+path
                    if path.startswith(('/usr/bin/','/usr/sbin/','/usr/local/bin/','/usr/local/sbin/')):
                        owned.add(path);seen=True
                    elif path.startswith('/etc/'):owned.add('/'.join(path.split('/')[:3]))
                    elif path.startswith('/var/lib/'):owned.add('/'.join(path.split('/')[:4]))
    except (Failure,OSError):seen=False
    for base in CLI_DIRS:
        if not seen and not base.startswith('/usr/local/'):continue
        try:
            folder=deploy_inside(root,base)
            if not folder.is_dir():continue
            for f in folder.iterdir():
                name=f.name
                if not DEPLOY_NAME.fullmatch(name) or base+'/'+name in owned or name in ('rfs','rf') or 'routerforge' in name.lower():continue
                if f.is_symlink() and os.readlink(f).startswith('/etc/alternatives/'):continue
                if f.is_symlink() or f.is_file() and f.stat().st_mode&0o100:commands.add(name)
        except (Failure,OSError):notes.append('CLI: '+base+' / unavailable')
    if not seen and (root/'usr/bin').is_dir():notes.append('CLI: dpkg inventory unavailable, limited system directory discovery')
    return commands,owned if seen else set()


def application_roots(root,items,commands,owned):
    apps={x['name'].split('/')[-1] for x in items if x['name'].startswith(('/opt/','/srv/','/usr/local/'))}
    apps.update(commands)
    try:
        units=deploy_inside(root,'/etc/systemd/system')
        for f in units.glob('*.service'):
            if f.is_symlink() or not ENV_UNIT.fullmatch(f.name) or ENV_CONTROL_UNIT.match(f.name):continue
            try:text=deploy_read(root,'/etc/systemd/system/'+f.name,65536)
            except (Failure,OSError,UnicodeError):continue
            if re.search(r'(?m)^\s*ExecStart\s*=.*?/(?:opt|srv|usr/local)/',text):
                apps.add(f.stem)
                for key,value in re.findall(r'(?m)^\s*(StateDirectory|ConfigurationDirectory)\s*=\s*([A-Za-z0-9_.-]+)\s*$',text):apps.add(value)
    except (Failure,OSError):pass
    extra=set()
    for app in apps:
        if not DEPLOY_NAME.fullmatch(app) or ENV_CONTROL_UNIT.match(app+'.service') or 'routerforge' in app.lower():continue
        for base in ('/etc/','/var/lib/'):
            name=base+app
            if name in owned or name in ENV_EXTRA_ROOTS or name in DEPLOY_PROTECTED:continue
            if (root/name[1:]).is_dir():extra.add(name)
    return sorted(extra)


def cli_digest(path):
    st=path.lstat()
    need(stat.S_ISREG(st.st_mode) and st.st_uid==os.geteuid() and st.st_mode&0o100 and not st.st_mode&0o7022 and 0<st.st_size<=512*1024*1024,'DEPLOY_CLI_UNSAFE')
    with path.open('rb') as f:
        header=f.read(64)
        if not header.startswith(b'#!'):
            need(header.startswith(b'\x7fELF') and len(header)==64,'DEPLOY_CLI_NOT_SCRIPT')
            with open('/proc/self/exe','rb') as native:host=native.read(20)
            need(header[4:7]==host[4:7] and header[18:20]==host[18:20] and
                 int.from_bytes(header[16:18],sys.byteorder) in (2,3),'DEPLOY_CLI_ARCH_MISMATCH')
        digest=hashlib.sha256(header)
        for chunk in iter(lambda:f.read(1024*1024),b''):digest.update(chunk)
        return digest.hexdigest()


def cli_items(root,target,items,notes,commands=(),owned=()):
    result=[]
    for cmd in [*CLI_APPS,*sorted(set(commands)-set(CLI_APPS))]:
        apps=CLI_APPS.get(cmd,(cmd,))
        names=[base+'/'+cmd for base in CLI_DIRS]
        found=[n for n in names if deploy_exists(root/n[1:])]
        if not found or any(n in owned for n in found) or any(x.get('name') in found for x in items):continue
        if any(deploy_exists(target/n[1:]) for n in names):continue
        name=found[0]
        try:
            need(len(found)==1,'DEPLOY_CLI_AMBIGUOUS')
            env_safe_config_dir(deploy_inside(target,name).parent)
            resolved=env_archive_path(root,name)
            src=deploy_inside(root,resolved)
            if resolved!=name and not deploy_exists(src):
                notes.append('CLI: '+name+' / DEPLOY_CLI_SOURCE_MISSING');continue
            digest=cli_digest(src)
            deps=[]
            if resolved!=name:
                bases=tuple('/'+p+'/'+a+'/' for a in apps for p in ('opt','usr/local','etc','var/lib','srv'))
                sibling=resolved.rsplit('/',1)[0] in CLI_DIRS and src.name in {a+ext for a in apps for ext in ('','.sh')}
                linked=next((x for x in items if x.get('standalone_file') and x['name']==resolved),None)
                tracked=any(x['kind'] in ('data','merge') and x['name'].startswith(('/opt/','/srv/','/usr/local/','/root/')) and resolved.startswith(x['name']+'/') for x in items)
                home=Path(resolved).parts
                local_tree=len(home)>=4 and home[1]=='root' and DEPLOY_NAME.fullmatch(home[2]) and name.startswith('/usr/local/')
                need(resolved.startswith(bases) or sibling or tracked or linked or local_tree,'DEPLOY_CLI_UNRELATED')
                dst=deploy_inside(target,resolved)
                if deploy_exists(dst):need(cli_digest(dst)==digest,'DEPLOY_CLI_TARGET_DIFFERS')
                else:
                    owner=next((x for x in items if x['kind'] in ('data','merge') and x['state']=='ready' and resolved.startswith(x['name']+'/')),None)
                    if linked:deps.append(linked['id'])
                    elif owner:deps.append(owner['id'])
                    elif sibling:
                        env_safe_config_dir(dst.parent)
                        deps.append(deploy_item_id('data',resolved))
                        result.append(dict(id=deps[0],name=resolved,kind='data',state='ready',cli_source=resolved,cli_sha=digest,default_select=False))
                    else:raise Failure('DEPLOY_CLI_TARGET_MISSING')
            result.append(dict(id=deploy_item_id('data',name),name=name,kind='data',state='ready',depends=deps,cli_source=resolved,cli_sha=digest,default_select=False))
        except (OSError,Failure,RuntimeError) as exc:
            notes.append('CLI: '+name+' / '+(str(exc) if isinstance(exc,Failure) else 'DEPLOY_CLI_PATH_INVALID'))
    return list({x['id']:x for x in result}.values())


def cli_copy(root,item,target):
    name=item['name'];source=item['cli_source']
    dst=deploy_inside(target,name)
    need(str(Path(name).parent) in CLI_DIRS and not deploy_exists(dst),'DEPLOY_TARGET_CHANGED')
    env_safe_config_dir(dst.parent)
    need(env_archive_path(root,name)==source,'DEPLOY_TARGET_CHANGED')
    with tempfile.TemporaryDirectory(dir=dst.parent,prefix='.rfs-cli-') as tmp:
        staged=Path(tmp)/'command'
        if name==source:
            src=deploy_inside(root,source)
            need(cli_digest(src)==item['cli_sha'],'DEPLOY_TARGET_CHANGED')
            shutil.copyfile(src,staged);staged.chmod(src.stat().st_mode&0o755)
            need(cli_digest(staged)==item['cli_sha'],'DEPLOY_TARGET_CHANGED')
        else:
            need(cli_digest(deploy_inside(target,source))==item['cli_sha'],'DEPLOY_TARGET_CHANGED')
            staged.symlink_to(source)
        deploy_rename_new(staged,dst)
    return 0


def staged_swap_files(root):
    # An archived fstab is data. In particular, never follow an archived link
    # into the destination while discovering files excluded from restoration.
    path=root/'etc/fstab'
    return swap_files('',read_swap_file(path) if path.resolve()==path else '') | set(SWAP_CONTROL)


def deploy_copy_item(root,item,target=Path('/'),call=deploy_command,account_create=deploy_create_account,inventory=None):
    excluded=staged_swap_files(root)
    name=item['name']
    need(not any(name==p or name.startswith(p+'/') for p in excluded),'SWAP_SOURCE_EXCLUDED')
    if item.get('cli_source'):return cli_copy(root,item,target)
    source=deploy_inside(root,item['name']);dest=deploy_inside(target,item['name'])
    if item.get('bind_only'):
        if not dest.parent.exists():
            need(item['name'].startswith(('/srv/','/opt/')),'DEPLOY_TARGET_PARENT_MISSING')
            parent=dest.parent;missing=[]
            while not parent.exists():missing.append(parent);parent=parent.parent
            env_safe_config_dir(parent)
            for path in reversed(missing):path.mkdir(mode=0o755);env_safe_config_dir(path)
        env_safe_config_dir(dest.parent)
        if source.is_file():
            need(not deploy_exists(dest) and not source.stat().st_mode&0o7000,'DEPLOY_TARGET_CHANGED')
            with tempfile.TemporaryDirectory(dir=dest.parent) as temp:
                staged=Path(temp)/'file';shutil.copyfile(source,staged);staged.chmod(source.stat().st_mode&0o777)
                os.chown(staged,source.stat().st_uid,source.stat().st_gid)
                deploy_rename_new(staged,dest)
            return 0
    need(source.is_dir() and dest.parent.is_dir() and not deploy_exists(dest),'DEPLOY_TARGET_CHANGED')
    if item.get('account'):account_create(item['account'],call)
    with tempfile.TemporaryDirectory(prefix='.rfs-deploy-',dir=dest.parent) as tmp:
        staging=Path(tmp)/'data';staging.mkdir(mode=0o700)
        deploy_rsync(source,staging,call,home=name.startswith('/home/'),
                     excludes=[p[len(name):] for p in sorted(excluded) if p.startswith(name+'/')])
        count=deploy_sqlite(root,inventory or {},item['name'],staging)
        if (inventory or {}).get('_portable') and target==Path('/'):
            with tempfile.TemporaryDirectory(dir=tmp) as work:
                cache=Path(work)/'builds'
                portable_tree(staging,dest,cache)
                portable_tree(staging,dest,cache,apply=True)
        prepare_application(staging,inventory or {})
        deploy_rename_new(staging,dest)
    need(dest.is_dir() and not dest.is_symlink(),'DEPLOY_COPY_VERIFY_FAILED')
    return count


def deploy_path_in_roots(name,roots,target):
    path=deploy_inside(target,name)
    need(any(path==base or within(path,base) for base in roots) and path.exists(),'DEPLOY_COMPOSE_HOST_PATH_UNRESTORED')
    return path


def deploy_compose_validate(config,root,target,roots,inventory):
    need(isinstance(config,dict) and isinstance(config.get('services'),dict) and config['services'],'DEPLOY_COMPOSE_CONFIG_INVALID')
    volumes=config.get('volumes') or {};need(isinstance(volumes,dict),'DEPLOY_COMPOSE_CONFIG_INVALID')
    docker=inventory.get('docker',{});raw=docker.get('volumes',[])
    old={x.get('name'):x for x in raw if isinstance(x,dict) and isinstance(x.get('name'),str)} if isinstance(raw,list) else {}
    result={}
    for key,v in volumes.items():
        need(isinstance(v,dict) and not v.get('external') and not v.get('driver_opts') and v.get('driver','local')=='local','DEPLOY_EXTERNAL_VOLUME_UNSUPPORTED')
        name=v.get('name');need(isinstance(name,str) and DEPLOY_NAME.fullmatch(name) and name in old,'DEPLOY_VOLUME_NOT_IN_BACKUP')
        src=old[name];expected='/var/lib/docker/volumes/'+name+'/_data'
        need(src.get('driver')=='local' and src.get('mountpoint')==expected,'DEPLOY_VOLUME_DRIVER_UNSUPPORTED')
        path=deploy_inside(root,expected);need(path.is_dir() and name not in result,'DEPLOY_VOLUME_DATA_MISSING_OR_DUPLICATE');result[name]=(key,path)
    for n in (config.get('networks') or {}).values():
        need(isinstance(n,dict) and not n.get('external') and n.get('driver','bridge')=='bridge','DEPLOY_EXTERNAL_NETWORK_UNSUPPORTED')
    for category in ('configs','secrets'):
        for obj in (config.get(category) or {}).values():
            need(isinstance(obj,dict) and isinstance(obj.get('file'),str) and not obj.get('external'),'DEPLOY_EXTERNAL_SECRET_UNSUPPORTED')
            deploy_path_in_roots(obj['file'],roots,target)
    for svc in config['services'].values():
        need(isinstance(svc,dict),'DEPLOY_COMPOSE_CONFIG_INVALID')
        need(not svc.get('privileged') and not svc.get('security_opt') and not svc.get('devices') and not svc.get('device_cgroup_rules') and not svc.get('volumes_from') and not svc.get('cap_add') and svc.get('network_mode','') not in ('host',) and not str(svc.get('network_mode','')).startswith('container:') and svc.get('pid')!='host' and svc.get('ipc')!='host','DEPLOY_COMPOSE_HOST_ACCESS_UNSUPPORTED')
        build=svc.get('build')
        need(not build,'DEPLOY_LOCAL_IMAGE_BUILD_UNSUPPORTED')
        for mount in svc.get('volumes',[]) or []:
            need(isinstance(mount,dict),'DEPLOY_COMPOSE_CONFIG_INVALID')
            if mount.get('type')=='bind':deploy_path_in_roots(mount.get('source'),roots,target)
            elif mount.get('type')=='volume':need(mount.get('source') in volumes,'DEPLOY_ANONYMOUS_VOLUME_UNSUPPORTED')
            else:need(mount.get('type')=='tmpfs','DEPLOY_MOUNT_UNSUPPORTED')
    return result


def deploy_compose(root,item,inventory,roots,target=Path('/'),call=deploy_command):
    files=[deploy_path_in_roots(x,roots,target) for x in item['files']]
    need(files and all(x.is_file() for x in files),'DEPLOY_COMPOSE_FILE_MISSING')
    project=item['name'];need(DEPLOY_PROJECT.fullmatch(project),'DEPLOY_PROJECT_INVALID')
    cmd=['docker','compose','--project-name',project,'--project-directory',str(files[0].parent)]
    for f in files:cmd.extend(['-f',str(f)])
    existing=call(['docker','ps','-aq','--filter','label=com.docker.compose.project='+project],capture=True,timeout=30)
    need(not existing.strip(),'DEPLOY_COMPOSE_PROJECT_EXISTS')
    config=json.loads(call([*cmd,'config','--format','json'],capture=True,timeout=90))
    volume_sources=deploy_compose_validate(config,root,target,roots,inventory)
    present=set(call(['docker','volume','ls','--format','{{.Name}}'],capture=True,timeout=30).splitlines())
    need(not (present&set(volume_sources)),'DEPLOY_TARGET_VOLUME_EXISTS')
    for name,(key,src) in volume_sources.items():
        call(['docker','volume','create','--label','com.docker.compose.project='+project,'--label','com.docker.compose.volume='+key,name],capture=True,timeout=30)
        location=call(['docker','volume','inspect','--format','{{.Mountpoint}}',name],capture=True,timeout=30).strip()
        # Never populate an arbitrary mount returned by a non-local driver.
        expected='/var/lib/docker/volumes/'+name+'/_data';need(location==expected,'DEPLOY_TARGET_VOLUME_LOCATION_UNSUPPORTED')
        dst=deploy_inside(target,location);need(dst.is_dir() and not any(dst.iterdir()),'DEPLOY_TARGET_VOLUME_NOT_EMPTY')
        deploy_rsync(src,dst,call)
        deploy_sqlite(root,inventory,expected,dst)
    try:
        call([*cmd,'up','-d','--wait','--wait-timeout','180','--no-build'],timeout=1800)
        live=call([*cmd,'ps','--status','running','-q'],capture=True,timeout=30).splitlines()
        need(len(live)>=len(config['services']),'DEPLOY_COMPOSE_SERVICES_NOT_RUNNING')
    except Exception:
        # No -v or image removal. The project was absent before this operation;
        # stop only its newly created services on a failed health check.
        try:call([*cmd,'stop'],timeout=120)
        except Failure:print('WARNING: DEPLOY_COMPOSE_STOP_FAILED / '+project,flush=True)
        raise
    return {'running':len(live),'volumes':len(volume_sources)}


def deploy_control_state(call=deploy_command):
    result=[]
    for unit in ('ssh.service','sshd.service','nginx.service','routerforge-monitor.service','routerforge-management.socket','routerforge-management-stream.socket','routerforge-management-native.socket'):
        try:state=call(['systemctl','is-active',unit],capture=True,timeout=10).strip()
        except Failure:continue
        if state=='active':result.append(unit)
    return result


def loose_files(root,target,items,commands,owned,notes,prior=()):
    known={x['name'] for x in [*prior,*items]}
    apps=set(commands)|set(ENV_APP_DIRS)
    apps.update(Path(x['name']).name for x in [*prior,*items] if x['name'].startswith(('/srv/','/opt/','/usr/local/')))
    refs=set()
    units=root/'etc/systemd/system'
    if units.is_dir() and units.resolve()==units:
        for unit in units.glob('*.service'):
            if not ENV_UNIT.fullmatch(unit.name) or ENV_CONTROL_UNIT.match(unit.name):continue
            try:
                text=deploy_read(root,'/etc/systemd/system/'+unit.name,65536)
                apps.add(unit.stem)
                refs.update(re.findall(r'/etc/[A-Za-z0-9_.-]+',text))
            except (Failure,OSError,UnicodeError):continue
    for base in ('/opt','/etc','/root'):
        folder=root/base[1:]
        if folder.resolve()!=folder or not folder.is_dir():continue
        for src in sorted(folder.iterdir()):
            name=base+'/'+src.name
            if name in known or name in DEPLOY_PROTECTED or not DEPLOY_NAME.fullmatch(src.name) or 'routerforge' in name.lower():continue
            if base=='/etc':
                if name in owned or name=='/etc/ipset.conf':continue
                if not src.name.endswith(('.conf','.cfg','.toml','.ini','.json','.yaml','.yml','.list','.env')):continue
                if name not in refs and not any(len(a)>=3 and src.name.startswith((a+'.',a+'-')) for a in apps):continue
            try:
                st=src.lstat()
                if not stat.S_ISREG(st.st_mode) or st.st_mode&0o7000:continue
                dst=deploy_inside(target,name)
                if deploy_exists(dst):continue
                env_safe_config_dir(dst.parent)
                items.append(dict(id=deploy_item_id('data',name),kind='data',name=name,state='ready',bind_only=True,standalone_file=True,default_select=False))
                known.add(name)
            except (Failure,OSError):notes.append('File: '+name)


ANTISCAN_STATE='/var/lib/rkn-guard/attack-stats.json'


def stats_repair_plan(root,target):
    # Only migrate a known binary state when the installed reader requires
    # a v1 JSON object and the archive contains a usable replacement.
    try:
        dst=deploy_inside(target,ANTISCAN_STATE)
        if not dst.is_file() or dst.stat().st_size>32*1024*1024 or dst.stat().st_nlink!=1:return {}
        with dst.open('rb') as f:
            if f.read(8)!=bytes.fromhex('0fff89040102ff8a'):return {}
        script=deploy_read(target,'/usr/local/bin/antiscan-aggregate-logs.sh',524288)
        if 'json.loads(state_path.read_text(' not in script or ANTISCAN_STATE not in script:return {}
        src=deploy_inside(root,ANTISCAN_STATE)
        if not src.is_file() or src.stat().st_size>32*1024*1024:return {}
        raw=src.read_bytes()
        parsed=json.loads(raw.decode('utf-8'),object_pairs_hook=unique_pairs)
        if not isinstance(parsed,dict) or type(parsed.get('version')) is not int or parsed.get('version')!=1 or not isinstance(parsed.get('rows'),dict):return {}
        return dict(stats_repair=True,stats_sha=hashlib.sha256(raw).hexdigest(),stats_old=file_digest(dst)[1])
    except (Failure,RFFError,OSError,ValueError,RecursionError):return {}


def restore_stats(root,target,item):
    dst=deploy_inside(target,ANTISCAN_STATE)
    env_safe_config_dir(dst.parent)
    lock=deploy_inside(target,'/run/rkn-guard-stats.lock')
    with os.fdopen(os.open(lock,os.O_CREAT|os.O_WRONLY|os.O_NOFOLLOW|os.O_NONBLOCK,0o600),'wb') as guard:
        need(stat.S_ISREG(os.fstat(guard.fileno()).st_mode),'DEPLOY_STATS_LOCK_INVALID')
        deadline=time.monotonic()+5
        while True:
            try:fcntl.flock(guard,fcntl.LOCK_EX|fcntl.LOCK_NB);break
            except BlockingIOError:
                need(time.monotonic()<deadline,'DEPLOY_STATS_BUSY')
                time.sleep(0.1)
        current=stats_repair_plan(root,target)
        need(current and all(item.get(k)==v for k,v in current.items()),'DEPLOY_STATS_CHANGED')
        old=dst.with_name('.rfs-previous-attack-stats-'+uuid.uuid4().hex)
        with tempfile.TemporaryDirectory(dir=dst.parent) as tmp:
            new=Path(tmp)/'stats'
            shutil.copyfile(deploy_inside(root,ANTISCAN_STATE),new)
            new.chmod(0o600)
            need(file_digest(new)[1]==item['stats_sha'],'DEPLOY_STATS_CHANGED')
            os.link(dst,old,follow_symlinks=False)
            try:
                need(not old.is_symlink() and file_digest(old)[1]==item['stats_old'] and old.samefile(dst),'DEPLOY_STATS_CHANGED')
                os.replace(new,dst)
            except Exception:
                if old.samefile(dst):old.unlink()
                raise
        return old


def recovery_timers(root,target,items,completed,notes):
    base='/etc/systemd/system/'
    try:folder=deploy_inside(root,base[:-1])
    except Failure:notes.append('Timer: invalid systemd directory');return
    services={x['name']:x for x in items if x['kind'] in ('unit','unit-definition') and x['state'] in ('ready','restored')}
    for src in sorted(folder.glob('*.timer')):
        if src.is_symlink() or src.name.startswith(('rfs-','routerforge-')):continue
        try:
            text=deploy_read(root,base+src.name,65536)
            links=re.findall(r'^\s*Unit\s*=\s*(\S+)',text,re.M)
            service=links[-1] if links else src.stem+'.service'
            need(service in services and ENV_UNIT.fullmatch(service) and not ENV_CONTROL_UNIT.match(service),'TIMER_SERVICE_UNAVAILABLE')
            need(ENV_UNIT.fullmatch(src.stem+'.service') and not re.search(r'^\s*(Also|Alias|RequiredBy|OnFailure|OnSuccess|Conflicts)\s*=',text,re.M),'TIMER_CUSTOM_INSTALL')
            need(not deploy_exists(folder/(src.name+'.d')),'TIMER_DROPIN')
            enabled=(folder/'timers.target.wants'/src.name).is_symlink()
            if enabled:need(re.findall(r'^\s*WantedBy\s*=\s*([^\n]+)',text,re.M)==['timers.target'],'TIMER_CUSTOM_INSTALL')
            dest=deploy_inside(target,base+src.name)
            ident=deploy_item_id('schedule',base+src.name)
            exists=deploy_exists(dest)
            state='ready'
            if exists:
                state=('restored' if ident in completed else 'ready') if timer_matches(src,dest) else 'TARGET_EXISTS'
            repair={}
            if enabled and service=='antiscan-aggregate.service' and src.name=='antiscan-aggregate.timer' and state!='TARGET_EXISTS':
                repair=stats_repair_plan(root,target)
                if repair:state='ready'
            items.append(dict(**repair,kind='schedule',name=base+src.name,id=ident,timer=True,enabled=enabled,service=service,state=state,default_select=False,depends=[services[service]['id']],digest=file_digest(src)[1]))
        except (Failure,OSError,UnicodeError):notes.append('Timer: '+src.name)


def timer_matches(src,dst):
    return (dst.is_file() and not dst.is_symlink() and dst.stat().st_size<=65536
            and not dst.stat().st_mode & 0o022 and env_config_same(src,dst))


def restore_timer(root,item,target,call):
    src=deploy_inside(root,item['name']);dst=deploy_inside(target,item['name'])
    service='/etc/systemd/system/'+item['service']
    need(env_config_same(deploy_inside(root,service),deploy_inside(target,service)),'DEPLOY_TIMER_SERVICE_CHANGED')
    reuse=deploy_exists(dst)
    need(file_digest(src)[1]==item['digest'] and (not reuse or timer_matches(src,dst)),'DEPLOY_TIMER_CHANGED')
    env_safe_config_dir(dst.parent)
    for base in ('/usr/lib/systemd/system/','/lib/systemd/system/'):
        need(not deploy_exists(target/base[1:]/dst.name),'DEPLOY_TIMER_CONFLICT')
    wants=deploy_inside(target,'/etc/systemd/system/timers.target.wants')
    link=wants/dst.name
    need(not deploy_exists(dst.parent/(dst.name+'.d')),'DEPLOY_TIMER_CONFLICT')
    if deploy_exists(link):
        need(reuse and item['enabled'] and link.is_symlink() and os.readlink(link) in
             (item['name'],'../'+dst.name,str(dst)),'DEPLOY_TIMER_CONFLICT')
    if reuse:
        call(['systemd-analyze','verify',str(dst)],timeout=60)
    else:
        with tempfile.TemporaryDirectory(dir=dst.parent) as tmp:
            f=Path(tmp)/dst.name;shutil.copyfile(src,f);f.chmod(0o644)
            call(['systemd-analyze','verify',str(f)],timeout=60)
            deploy_rename_new(f,dst)
    try:
        call(['systemctl','daemon-reload'],timeout=30)
        if item['enabled']:
            call(['systemctl','enable','--now',dst.name],timeout=60)
            need(call(['systemctl','is-active',dst.name],capture=True,timeout=20).strip()=='active','DEPLOY_TIMER_INACTIVE')
            need(call(['systemctl','is-enabled',dst.name],capture=True,timeout=20).strip()=='enabled','DEPLOY_TIMER_DISABLED')
    except Exception:
        if reuse:raise
        if item['enabled']:
            try:call(['systemctl','disable','--now',dst.name],timeout=30)
            except Failure:pass
        dst.unlink(missing_ok=True);call(['systemctl','daemon-reload'],timeout=30)
        raise
    result=dict(schedule_installed=True,timer=True,enabled=item['enabled'],execution_verified=False)
    if item.get('stats_repair') and item['enabled']:
        need(item['service']=='antiscan-aggregate.service' and dst.name=='antiscan-aggregate.timer','DEPLOY_STATS_PLAN_INVALID')
        previous=restore_stats(root,target,item)
        result.update(stats_backup=str(previous))
        print('ANTISCAN / previous state saved /',previous,flush=True)
        try:
            call(['systemctl','start','antiscan-aggregate.service'],timeout=120)
            check_timer_worker(item['service'],call)
        except Failure as exc:
            raise Failure('DEPLOY_TIMER_SERVICE_FAILED / '+item['service']+' / '+str(exc)+' / previous='+str(previous)) from None
        result['execution_verified']=True
    return result


def check_timer_worker(service,call):
    status=call(['systemctl','show','--property=LoadState,ActiveState,Result','--value',service],capture=True,timeout=20).splitlines()
    need('loaded' in status and 'failed' not in status and 'success' in status,'DEPLOY_TIMER_SERVICE_FAILED / '+service)


def restart_sample(item,row,call):
    if row.get('state')!='success':return None
    if item['kind']=='container' and item.get('start'):
        argv=['docker','--host','unix:///var/run/docker.sock','inspect','--format','{{.RestartCount}}',item['name']]
    elif item['kind'] in ('unit','unit-activate','service-start') and row.get('active'):
        argv=['systemctl','show','--value','-p','NRestarts',Path(item['name']).name]
    else:return None
    value=call(argv,capture=True,timeout=20).strip()
    need(re.fullmatch('[0-9]+',value),'DEPLOY_RESTART_COUNT_UNKNOWN')
    return value


def final_health(chosen,report,incomplete,call,observe=False):
    rows={x['id']:x for x in report['items']}
    samples={}
    if observe:
        for item in chosen:
            ident=item['id']
            try:value=restart_sample(item,rows.get(ident,{}),call)
            except Failure:value='unknown'
            if value is not None:samples[ident]=value
        if samples:time.sleep(10)
    for item in chosen:
        row=rows.get(item['id'])
        if not row or row.get('state')!='success':continue
        name=item['name']
        try:
            if item['id'] in samples:
                previous=samples[item['id']]
                need(previous!='unknown','DEPLOY_RESTART_COUNT_UNKNOWN')
                need(previous==restart_sample(item,row,call),'DEPLOY_RUNTIME_RESTARTING')
                row['restart_count']=previous
            if item['kind']=='container' and item.get('start'):
                state=call(['docker','--host','unix:///var/run/docker.sock','inspect','--format','{{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}',name],capture=True,timeout=20).strip()
                need(docker_health_line(state)=='ready','DEPLOY_CONTAINER_HEALTH_FAILED')
                need(row.get('awg_interface')!='not-up','DEPLOY_AWG_INTERFACE_NOT_UP')
                if row.get('awg_interface')=='unverified':
                    print('WARNING /',name,'DEPLOY_AWG_INTERFACE_UNVERIFIED',flush=True)
                    continue
            elif (item['kind'] in ('unit','unit-activate','service-start') and row.get('active')) or (item.get('timer') and row.get('enabled')):
                unit=Path(name).name
                state=call(['systemctl','show','--property=ActiveState,Result,Type','--value',unit],capture=True,timeout=20).splitlines()
                need('active' in state or 'oneshot' in state and 'success' in state and 'inactive' in state,'DEPLOY_SERVICE_HEALTH_FAILED')
            else:continue
            if item.get('timer') and item.get('service'):
                service=item['service']
                check_timer_worker(service,call)
                print('TIMER /',service,'no current failure detected',flush=True)
            row['health_verified']=True
            print('VERIFY /',name,'OK',flush=True)
        except Failure as exc:
            row.update(state='failed',error=str(exc)[:256]);incomplete[item['id']]=name
            print('INCOMPLETE /',name,row['error'],flush=True)


def deploy_execute(e,data,target=Path('/'),call=deploy_command,account_create=deploy_create_account,account_state=deploy_account_state):
    progress=RFFProgress(False);progress.phases=DEPLOY_PHASES;progress.begin('deploy-preflight')
    root,_,inventory=deploy_stage(e,data['snapshot']);plan=deploy_plan(e,data['snapshot'],target,account_state)
    if target==Path('/') and inventory.get('_portable'):
        actual=recovery_os(Path('/etc/os-release').read_text())
        component_check(ubuntu_pair(plan['source_os'],actual,inventory.get('machine')) and actual==plan['target_os'],'ARCH','Ubuntu')
    chosen=deploy_selection(plan,data['deploy_digest'],data['deploy_items'])
    report={'stage':data['snapshot'],'mode':'server-environment','whole_system':False,'items':[],'not_migrated':plan['not_migrated'],'not_migrated_count':plan['not_migrated_count']}
    unavailable=[]
    for x in plan['items']:
        if x['state'] in ('ready','restored'):continue
        skip=dict(name=x['name'][:180],reason=x['state'])
        if x.get('host_option'):skip['host_option']=x['host_option']
        unavailable.append(skip)
    # Show actionable errors before existing targets even when the report is capped.
    unavailable.sort(key=lambda x:x['reason']=='TARGET_EXISTS')
    report['unavailable']=unavailable[:48]
    report['unavailable_count']=len(unavailable)
    data['deployment']=report
    native_runtime=call is deploy_command
    swaps=None
    if native_runtime and target==Path('/'):
        import swap_manager
        swap=swap_manager.SwapManager()
        swaps={p:r['type'] for p,r in swap.active().items()}
    src=runtime_source(inventory)
    if native_runtime and target==Path('/'):
        prior=root.parent/'ip-review.json'
        if prior.exists():inventory['_ip_review']=read_json(prior,limit=262144,private=True)['files']
    report['runtime_acceptance']='not-selected' if src else 'unavailable'
    if native_runtime and target==Path('/') and (src or inventory.get('public_addresses')):
        import migration as m
        dst=recovery_host(recovery_probe)
        inventory['_destination']=dst
        if src:
            dst['live_ssh']=m.ssh_listeners(recovery_probe)
            if any(x['kind'] in ('network','runtime') for x in chosen):
                need(dst['live_ssh'],'DEPLOY_SSH_UNKNOWN')
                addresses=dst['public_ipv4']+dst['public_ipv6']
                if not addresses:addresses=re.findall(r'\bsrc (\S+)',dst['route'])
                dst['verified_ssh']=m.ssh_reachable(recovery_probe,addresses,dst['live_ssh'])
                need({p for _,p in dst['verified_ssh']}==set(dst['live_ssh']),'DEPLOY_SSH_BANNER_UNVERIFIED')
    if native_runtime:
        def call(argv,**options):return deploy_command(argv,progress=progress,**options)
    control=deploy_control_state(call)
    roots=[deploy_inside(target,x['name']) for x in plan['items'] if x['kind']=='data' and x['state']=='restored']
    merged=[deploy_inside(target,x['name']) for x in plan['items'] if x['kind']=='merge' and x['state']=='restored']
    def persist():atomic_json(run_path(e,data['id']),data)
    persist();progress.begin('deploy-dependencies')
    package_rows=[{'id':x['id'],'kind':'package','name':x['name'],'state':'running'} for x in chosen if x['kind']=='package']
    report['items'].extend(package_rows);persist()
    try:
        for vendor in (x for x in chosen if x['kind']=='apt-source'):
            env_apt_install(vendor,target,call)
            report['items'].append(dict(id=vendor['id'],kind='apt-source',name=vendor['name'],state='success'));persist()
        if inventory.get('_portable') and native_runtime and target==Path('/') and any(x['kind']=='data' for x in chosen):
            env_apt_apply(['python3-venv','binutils'],call)
        deploy_dependencies(chosen,call)
        for row in package_rows:row['state']='success';row['version']=call(['dpkg-query','-W','-f=${Version}',row['name']],capture=True,timeout=20).strip()
    except Exception as exc:
        # A failed batch is not evidence that every package failed.
        for row in package_rows:
            if row['state']!='running':continue
            try:
                status=call(['dpkg-query','-W','-f=${Status}',row['name']],capture=True,timeout=20).strip()
            except Exception:status=''
            if status=='install ok installed':row['state']='success'
            else:report['items'].remove(row)
        persist();raise
    persist()
    incomplete={}
    for kind,phase in (('dkms','deploy-dependencies'),('data','deploy-data'),('merge','deploy-data'),('certificates','deploy-data'),('postgresql','deploy-databases'),('mysql','deploy-databases'),('grants','deploy-databases'),('compose','deploy-applications'),('container','deploy-applications'),('nginx','deploy-services'),('unit','deploy-services'),('unit-definition','deploy-services'),('unit-activate','deploy-services'),('schedule','deploy-services'),('service-start','deploy-services'),('user-services','deploy-services'),('network','deploy-services'),('runtime','deploy-services')):
        if progress.phase!=phase:progress.begin(phase,entries=len(report['items']),items_total=len(chosen))
        for item in (x for x in chosen if x['kind']==kind):
            row={'id':item['id'],'kind':kind,'name':item['name'],'state':'running'};report['items'].append(row);persist()
            progress.report(force=True,item=item['name'][:160])
            print('DEPLOY / '+kind+' / '+item['name'],flush=True)
            try:
                blocked=next((dep for dep in item.get('depends',[]) if dep in incomplete),None)
                if blocked:raise Failure('DEPLOY_DEPENDENCY_INCOMPLETE / '+incomplete[blocked])
                if kind=='dkms':
                    row.update(build_archived_dkms(root,item,call,target))
                elif kind=='data':
                    row['sqlite_restored']=deploy_copy_item(root,item,target,call,account_create,inventory)
                    if native_runtime and target==Path('/') and inventory.get('_ip_review'):
                        atomic_json(prior,{'files':inventory['_ip_review'][:40]})
                    if not item.get('cli_source'):roots.append(deploy_inside(target,item['name']))
                elif kind=='service-start':
                    path='/etc/systemd/system/'+item['name']
                    need(env_config_same(deploy_inside(root,path),deploy_inside(target,path)),'DEPLOY_UNIT_DEFINITION_CHANGED')
                    call(['systemctl','daemon-reload'],timeout=30)
                    call(['systemctl','start',item['name']],timeout=120)
                    verify_started_unit(item['name'],call)
                    call(['systemctl','enable',item['name']],timeout=60)
                    row.update(active=True,enabled=True)
                elif kind=='user-services':
                    need(target==Path('/'),'DEPLOY_LIVE_TARGET_REQUIRED')
                    row.update(activate_user(item,call))
                elif kind in ('network','runtime'):
                    need(native_runtime and target==Path('/') and src and not incomplete,'DEPLOY_RUNTIME_PREREQUISITES')
                    if kind=='network':
                        row.update(recover_network(root,src,dst,private_dir(root.parent/'network-journal')))
                    else:
                        need(not inventory.get('_ip_review'),'DEPLOY_IP_REVIEW_REQUIRED')
                        row.update(verify_archive_runtime(src,dst))
                        report['runtime_acceptance']='verified'
                elif kind=='merge':row.update(env_merge_restore(root,item,target,inventory,call));merged.append(deploy_inside(target,item['name']))
                elif kind=='compose':row.update(deploy_compose(root,item,inventory,roots,target,call))
                elif kind=='container':row.update(env_container_restore(root,item,inventory,roots+merged,target,call))
                elif kind in ('postgresql','mysql'):row.update(env_database_restore(root,item,inventory,call))
                elif kind=='grants':row.update(env_grant_restore(item))
                elif kind=='unit':row.update(env_restore_unit(root,item,target,call))
                elif kind=='certificates':row.update(env_cert_restore(root,target,call))
                elif kind=='nginx':row.update(env_nginx_restore(root,target,call))
                elif kind=='unit-definition':row.update(env_unit_definition_restore(root,item,target,call))
                elif kind=='unit-activate':row.update(env_unit_activate(root,item,target,call))
                elif kind=='schedule' and item.get('timer'):
                    try:row.update(restore_timer(root,item,target,call))
                    except (Failure,OSError) as exc:raise Failure('DEPLOY_TIMER_FAILED / '+str(exc)) from None
                elif kind=='schedule':row.update(env_cron_restore(root,item,target,call))
                else:raise Failure('DEPLOY_KIND_UNSUPPORTED')
                row['state']='success';persist();progress.report(force=True,entries=len(report['items']),item='')
            except Exception as exc:
                row['state']='failed';row['error']=str(exc)[:512] if isinstance(exc,Failure) else type(exc).__name__;persist()
                if not isinstance(exc,Failure):raise
                if not (str(exc).startswith('DEPLOY_DEPENDENCY_INCOMPLETE / ') or
                        (kind=='container' and str(exc).startswith(('DEPLOY_AWG_SETUP_FAILED / ','DEPLOY_AWG_RUNTIME_FAILED','DEPLOY_CONTAINER_EXISTS','DEPLOY_TARGET_VOLUME_EXISTS','DEPLOY_TARGET_NETWORK_CONFLICT','DEPLOY_NETWORK_SUBNET_CONFLICT'))) or
                        (kind=='merge' and str(exc)=='DEPLOY_MERGE_SYMLINK_REQUIRES_REVIEW') or
                        (kind=='data' and str(exc)=='DEPLOY_TARGET_CHANGED') or
                        (kind=='schedule' and str(exc).startswith(('DEPLOY_TIMER_FAILED / ','DEPLOY_COMMAND_FAILED / crontab / rc=', 'DEPLOY_CRON_TARGET_CHANGED','DEPLOY_CRON_USER_MISSING','DEPLOY_CRON_SYNTAX_INVALID'))) or
                        (kind=='unit-definition' and str(exc).startswith('DEPLOY_UNIT_ASSET_CONFLICT / ')) or
                        (kind=='dkms' and str(exc).startswith('DEPLOY_DKMS_')) or
                        (kind=='unit-activate' and str(exc).startswith(('DEPLOY_UNIT_START_FAILED / ','DEPLOY_UNIT_NOT_ACTIVE')))):raise
                need(set(control)<=set(deploy_control_state(call)),'DEPLOY_CONTROL_SERVICE_LOST')
                incomplete[item['id']]=item['name']
                print('INCOMPLETE /',item['name'],row['error'],flush=True)
    report['ip_review']=inventory.get('_ip_review',[])[:40]
    if report['ip_review']:print('WARNING / DEPLOY_IP_REVIEW_REQUIRED',flush=True)
    progress.begin('deploy-verify')
    need(set(control)<=set(deploy_control_state(call)),'DEPLOY_CONTROL_SERVICE_LOST')
    if swaps is not None:
        try:report['swap']=swap.recover(swaps)
        except swap_manager.Failure as exc:raise Failure(str(exc)) from exc
    final_health(chosen,report,incomplete,call,observe=target==Path('/') and native_runtime)
    matches=existing_content_matches(root,target,plan['items'])
    if matches:
        report['matching_content']=[x['name'] for x in plan['items'] if x['id'] in matches]
        remaining=[x for x in plan['items'] if x['state']=='TARGET_EXISTS' and x['id'] not in matches]
        unavailable=[u for u in unavailable if u['reason']!='TARGET_EXISTS']
        unavailable.extend(dict(name=x['name'][:180],reason=x['state']) for x in remaining)
        report.update(unavailable=unavailable[:48],unavailable_count=len(unavailable))
        print('VERIFY / EXISTING CONTENT MATCH /',len(matches),flush=True)
    if target==Path('/'):
        if native_runtime:
            source=inventory.get('public_addresses')
            try:
                links=json.loads(call(['ip','-j','-d','address','show'],capture=True,timeout=20))
                current={str(v):public_addresses(links,v) for v in (4,6)}
                status='unknown' if not isinstance(source,dict) or not any(current.values()) else ('matched' if source==current else 'review-required')
            except (Failure,ValueError):status='unknown'
            report['public_address_comparison']=status
            print('VERIFY / PUBLIC ADDRESSES /',status,flush=True)
        initial=plan.get('service_health',{}).get('current')
        health=service_comparison(plan['items'],inventory,service_snapshot(call),None if initial is None else set(initial))
        report['service_health']=health
        print('VERIFY / FAILED SERVICES /',json.dumps(health),flush=True)
    for timer in plan['items']:
        if timer.get('timer') and timer.get('enabled') and timer['state']=='restored':
            try:check_timer_worker(timer['service'],call)
            except Failure as exc:
                report.setdefault('prior_timer_warnings',[]).append(timer['service'])
                print('WARNING /',timer['service'],str(exc)[:160],flush=True)
    report['control_services_verified']=control;report['selected_items_verified']=len(chosen)-len(incomplete)
    report['outcome']=recovery_result(not incomplete and not any(
        row.get('kind')=='container' and row.get('awg_interface')=='unverified' for row in report['items']),
        bool(report.get('prior_timer_warnings') or report['ip_review']))
    persist()
    if incomplete:raise Failure('DEPLOY_PARTIAL / '+str(len(chosen)-len(incomplete))+'/'+str(len(chosen))+' / '+', '.join(incomplete.values())[:300])
    progress.report(force=True,entries=len(chosen))
    for x in plan['items']:
        if x['id'] in matches:continue
        if x['state']!='restored' and x['id'] not in data['deploy_items']:
            detail=' / '+x['host_option'] if x.get('host_option') else ''
            print('SKIPPED /',x['kind'],x['name'],x['state']+detail,flush=True)
    for reason in plan['not_migrated']:
        if reason.startswith(('Network: ','CLI: ','Timer: ','systemd: ','Files / CLI: ')):print('SKIPPED /',reason,flush=True)
    print('PHASE: ENVIRONMENT SELECTION COMPLETE / TARGET OS PRESERVED',flush=True)

# W4.15: application inventory and logical restore. Target OS stays installed.
ENV_PACKAGE=re.compile(r'[a-z0-9][a-z0-9+.-]{0,127}\Z')
ENV_DB=re.compile(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,62}\Z')
ENV_APP_DIRS=('x-ui','lucx-ui','xray','sing-box','hysteria','hysteria2','telemt','mtproxyl','mtproxyl-zapret2','mtproxymax','forgejo','hermes','rkn-guard')
ENV_EXTRA_ROOTS=tuple('/'+p+'/'+app for p in ('etc','var/lib') for app in ENV_APP_DIRS)+('/root/.hermes',)
ENV_UNIT=re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,95}\.service\Z')
# Base OS, access, networking and package management remain target-owned.
ENV_SYSTEM_PACKAGE=re.compile(r'^(?:linux(?:-|$)|grub(?:-|$)|shim(?:-|$)|initramfs(?:-|$)|systemd(?:-|$)|libsystemd|libudev|udev(?:-|$)|openssh(?:-|$)|ssh(?:-|$)|sudo(?:-|$)|netplan(?:-|$)|network-manager(?:-|$)|ifupdown(?:-|$)|iptables(?:-|$)|nftables(?:-|$)|ufw(?:-|$)|cloud-init(?:-|$)|ubuntu(?:-|$)|base-files$|base-passwd$|dpkg(?:-|$)|apt(?:-|$)|libapt|libc6(?:-|$)|libc-bin$|passwd$|login$|libpam|libnss|python3-minimal$|ca-certificates$|rsyslog$|dbus(?:-|$)|snapd$|lvm2$|mdadm$|cryptsetup(?:-|$)|mount$|util-linux(?:-|$)|tzdata$|locales(?:-|$)|routerforge(?:-|$))')
ENV_CONTROL_UNIT=re.compile(r'^(?:routerforge|ssh|sshd|systemd|network|netplan|ufw|firewalld|nftables|iptables|cloud-|cron|dbus|nginx|docker|containerd|postgresql|mysql|mariadb)(?:[.@-]|$)')


# Development tools are separate binary packages from their runtime.
APT_BUILD_TOOLS=frozenset(('dpkg-dev','libc6-dev','libc6-dev-i386','libc6-dev-amd64','linux-libc-dev','libsystemd-dev','libudev-dev','libpam0g-dev','libapt-pkg-dev','systemd-dev'))


def protected_package(name):
    binary=name.partition(':')[0]
    return binary not in APT_BUILD_TOOLS and bool(ENV_SYSTEM_PACKAGE.match(binary))


@plan_read
def env_status(root):
    try: raw=deploy_read(root,'/var/lib/dpkg/status',64*1024*1024)
    except (Failure,OSError,UnicodeError):return None
    rows={}
    for paragraph in re.split(r'\n\s*\n',raw):
        fields={}
        for line in paragraph.splitlines():
            if line and not line[0].isspace() and ': ' in line:
                key,val=line.split(': ',1);fields[key]=val
        name=fields.get('Package','')
        if ENV_PACKAGE.fullmatch(name) and fields.get('Status')=='install ok installed':rows[name]=fields
    return rows


def env_packages(root,target,inventory,completed):
    manual=inventory.get('commands',{}).get('manual_packages',{})
    if not isinstance(manual,dict) or not manual.get('ok') or not isinstance(manual.get('output'),str):return [],['APT: manual package inventory unavailable']
    source=env_status(root);current=env_status(target)
    if source is None or current is None:return [],['APT: package database unavailable']
    selected=[];omitted=[]
    for name in sorted(set(manual['output'].splitlines())):
        name=name.strip();row=source.get(name)
        if not ENV_PACKAGE.fullmatch(name) or not row:continue
        if row.get('Essential')=='yes' or row.get('Priority') in ('required','important') or protected_package(name):continue
        if inventory.get('_portable'):
            name=target_package(name)
            if any(item['name']==name for item in selected):continue
        if name in current:continue
        if name=='mtr-tiny' and 'mtr' in current:continue
        ident=deploy_item_id('package',name)
        selected.append({'id':ident,'kind':'package','name':name,'state':'ready','source_version':row.get('Version','')[:128]})
    if target==Path('/') and selected:
        try:
            raw=deploy_command(['apt-cache','policy',*[x['name'] for x in selected]],capture=True,timeout=30)
            candidates={};current_name=None
            for line in raw.splitlines():
                if line and not line[0].isspace() and line.endswith(':'):current_name=line[:-1]
                elif current_name and line.strip().startswith('Candidate:'):candidates[current_name]=line.strip().split(':',1)[1].strip()
            for item in selected:
                if candidates.get(item['name'],'(none)')=='(none)':item['state']='PACKAGE_REPOSITORY_REQUIRED'
        except Failure:omitted.append('APT: candidate availability must be checked during installation')
    if target==Path('/'):
        selected=apt_filter_tools(selected,omitted,deploy_command)
    return selected,omitted


def env_extra_data(root,target,completed,extra=()):
    result=[]
    for name in (*ENV_EXTRA_ROOTS,*extra):
        try:
            source=deploy_inside(root,name)
            if not source.is_dir():continue
            dest=deploy_inside(target,name);ident=deploy_item_id('data',name)
            state='ready'
            if deploy_exists(dest):state='restored' if ident in completed and dest.is_dir() else 'TARGET_EXISTS'
            elif not dest.parent.is_dir():state='TARGET_PARENT_MISSING'
            result.append({'id':ident,'kind':'data','name':name,'state':state,'account':None})
        except (Failure,OSError):continue
    return result


def env_apt_recipe(root,target,path,source_os,target_os):
    need(source_os.get('ID')==target_os.get('ID') and target_os.get('ID') in ('ubuntu','debian'),'APT_DISTRO')
    old,new=[x.get('VERSION_CODENAME','') for x in (source_os,target_os)]
    need(all(re.fullmatch('[a-z]+',x) for x in (old,new)),'APT_CODENAME')
    text=deploy_read(root,path,65536)
    lines=[x.strip() for x in text.splitlines() if x.strip() and not x.lstrip().startswith('#')]
    if path.endswith('.list'):
        need(len(lines)==1,'APT_FORMAT')
        m=re.fullmatch(r'deb +\[([^]]+)\] +(\S+) +(\S+) +(.+)',lines[0]);need(m,'APT_FORMAT')
        opts,url,suite,components=m.groups()
        fields={}
        for token in opts.split():
            k,sep,v=token.partition('=')
            need(sep and k in ('arch','signed-by') and k not in fields,'APT_OPTION')
            fields[k]=v
        arch=fields.get('arch','').replace(',',' ');key=fields.get('signed-by','')
    else:
        fields={}
        for line in lines:
            k,sep,v=line.partition(':')
            need(sep and k in ('Types','URIs','Suites','Components','Signed-By','Architectures') and k not in fields,'APT_OPTION')
            fields[k]=v.strip()
        need(fields.get('Types')=='deb','APT_FORMAT')
        url,suite,components,key,arch=[fields.get(k,'') for k in ('URIs','Suites','Components','Signed-By','Architectures')]
    need(re.fullmatch(r'https://[A-Za-z0-9.-]+/[A-Za-z0-9_./-]*',url) and suite in (old,'stable') and re.fullmatch('[A-Za-z0-9_ -]+',components) and re.fullmatch('[a-z0-9 ]*',arch),'APT_FORMAT')
    need(re.fullmatch(r'/(?:etc/apt/keyrings|usr/share/keyrings)/[A-Za-z0-9_-][A-Za-z0-9_.-]*\.(?:asc|gpg)',key),'APT_KEY')
    trusted=deploy_inside(target,key)
    need(trusted.is_file() and trusted.stat().st_uid==os.geteuid() and not trusted.stat().st_mode&0o022,'APT_KEY')
    suite=new if suite==old else suite
    return f'Types: deb\nURIs: {url}\nSuites: {suite}\nComponents: {components}\nSigned-By: {key}\n'+(f'Architectures: {arch}\n' if arch else '')


def env_apt_items(root,target,meta):
    rows=[];notes=[]
    base='/etc/apt/sources.list.d'
    try:src=deploy_inside(root,base)
    except Failure:return [],[base]
    if not src.is_dir():return [],[]
    for f in sorted(src.iterdir()):
        if f.suffix not in ('.list','.sources') or f.name in ('ubuntu.sources','debian.sources'):continue
        name=base+'/'+f.name
        try:
            need(re.fullmatch('[a-zA-Z0-9_.-]+',f.name),'APT_NAME')
            body=env_apt_recipe(root,target,name,meta['source_os'],meta['target_os'])
            dst=deploy_inside(target,base+'/'+f.stem+'.sources')
            state='ready'
            for path in (dst,deploy_inside(target,name)):
                if deploy_exists(path):
                    state='restored' if path.is_file() and path.read_text()==body else 'TARGET_EXISTS'
                    if state=='TARGET_EXISTS':break
            rows.append(dict(kind='apt-source',name=name,id=deploy_item_id('apt-source',name),state=state,default_select=False,body=body))
        except (Failure,OSError,ValueError):notes.append(name)
    return rows,notes


def env_apt_install(item,target,call):
    dst=deploy_inside(target,'/etc/apt/sources.list.d/'+Path(item['name']).stem+'.sources')
    env_safe_config_dir(dst.parent)
    with tempfile.TemporaryDirectory(dir=dst.parent) as tmp:
        f=Path(tmp)/'vendor.sources';f.write_text(item['body']);f.chmod(0o644)
        deploy_rename_new(f,dst)
    try:call(['apt-get','-o','Dir::Etc::sourcelist='+str(dst),'-o','Dir::Etc::sourceparts=-','-o','APT::Update::Error-Mode=any','update'],timeout=300)
    except Exception:
        if dst.is_file() and dst.read_text()==item['body']:dst.unlink()
        raise


def env_db_grants(kind,name):
    if not ENV_DB.fullmatch(name):return []
    if kind=='postgresql':
        query="""SELECT r.rolname, p.privilege_type FROM pg_database d CROSS JOIN LATERAL aclexplode(coalesce(d.datacl,acldefault('d',d.datdba))) p JOIN pg_roles r ON r.oid=p.grantee WHERE NOT r.rolsuper AND d.datname=current_database()"""
        cmd=['runuser','-u','postgres','--','psql','-XAt','-F','\t','--dbname='+name,'-c',query]
    else:
        query="""SELECT SUBSTRING_INDEX(TRIM(BOTH "'" FROM GRANTEE),"'@'",1), PRIVILEGE_TYPE FROM information_schema.SCHEMA_PRIVILEGES WHERE GRANTEE LIKE "%@'localhost'" AND TABLE_SCHEMA='"""+name+"'"
        cmd=['mysql','--protocol=socket','--batch','--skip-column-names','-e',query]
    return env_grant_filter(kind,[line.split('\t') for line in env_db_command(cmd,capture=True,timeout=30,sensitive=True).splitlines()])


def env_grant_filter(kind,rows):
    allowed=('CONNECT','CREATE','TEMPORARY') if kind=='postgresql' else ('SELECT','INSERT','UPDATE','DELETE','CREATE','ALTER','INDEX','EXECUTE','SHOW VIEW','CREATE VIEW','REFERENCES','TRIGGER','DROP')
    if not isinstance(rows,list):return []
    return sorted([u,p] for row in rows if isinstance(row,list) and len(row)==2 for u,p in [row] if isinstance(u,str) and re.fullmatch('[a-zA-Z_][a-zA-Z0-9_]{0,31}',u) and not u.lower().startswith(('pg_','mysql','root','postgres','rfs_')) and p in allowed)[:128]


def env_grant_restore(item,dbcall=None):
    if dbcall is None:dbcall=env_db_command
    kind=item['engine'];name=item['name']
    need(ENV_DB.fullmatch(name),'DEPLOY_DB_NAME_INVALID')
    grants=env_grant_filter(kind,item['grants'])
    need(grants and grants==item['grants'],'DEPLOY_GRANTS_INVALID')
    users=sorted({x for x,_ in grants})
    if kind=='postgresql':
        cmd=['runuser','-u','postgres','--','psql','-XAt','-v','ON_ERROR_STOP=1','--dbname=postgres']
        sql=['BEGIN']+[f'CREATE ROLE "{u}" NOLOGIN' for u in users]+[f'GRANT {p} ON DATABASE "{name}" TO "{u}"' for u,p in grants]+['COMMIT']
        dbcall([*cmd,'-c',';'.join(sql)],timeout=60)
    else:
        cmd=['mysql','--no-defaults','--protocol=socket','--user=root','--batch','--skip-column-names']
        db=name.replace('_','\\_')
        accounts=','.join(f"'{u}'@'localhost'" for u in users)
        dbcall([*cmd,'-e','CREATE USER '+accounts+' ACCOUNT LOCK'],timeout=60)
        try:
            for u,p in grants:dbcall([*cmd,'-e',f"GRANT {p} ON `{db}`.* TO '{u}'@'localhost'"],timeout=60)
        except Exception:
            dbcall([*cmd,'-e','DROP USER '+','.join(f"'{u}'@'localhost'" for u in users)],timeout=60)
            raise
    return dict(roles=len(users),grants=len(grants),login_enabled=False)


def env_database_items(root,inventory,completed):
    result=[];omitted=[];seen=set()
    cap=inventory['_deploy_capture']
    if not cap['databases']:return [],[]
    source=env_status(root) or {}
    for db in cap['databases']:
        if not isinstance(db,dict) or db.get('type') not in ('postgresql','mysql'):continue
        kind=db['type'];name=db.get('database');filename=db.get('file')
        if not isinstance(name,str) or not ENV_DB.fullmatch(name) or name.lower() in ('postgres','template0','template1','mysql','sys','information_schema','performance_schema') or (kind,name) in seen:
            omitted.append(kind+': '+str(name)[:80]+' / invalid or system database');continue
        seen.add((kind,name))
        valid=isinstance(filename,str) and re.fullmatch(kind+r'-[0-9]{3,}\.'+('dump' if kind=='postgresql' else 'sql'),filename)
        try:
            need(valid,'DEPLOY_DB_MANIFEST_INVALID');p=deploy_inside(root,cap['base']+'/'+filename);st=p.lstat();need(stat.S_ISREG(st.st_mode) and st.st_size>0,'DEPLOY_DB_DUMP_MISSING')
        except (Failure,OSError):omitted.append(kind+': '+name);continue
        ident=deploy_item_id(kind,name)
        package='postgresql' if kind=='postgresql' else ('mysql-server' if any(x=='mysql-server' or x.startswith('mysql-server-') for x in source) else 'mariadb-server')
        result.append({'id':ident,'kind':kind,'name':name,'file':filename,'package':package,'state':'restored' if ident in completed else 'ready'})
        grants=env_grant_filter(kind,db.get('db_grants'))
        if grants:
            gid=deploy_item_id('grants',kind+'/'+name)
            result.append(dict(kind='grants',engine=kind,name=name,id=gid,state='restored' if gid in completed else 'ready',grants=grants,depends=[ident],default_select=False))
    return result,omitted


def env_custom_units(root,target,inventory,items,completed):
    # Only ordinary standalone units whose main executable is in selected
    # portable application data. No arbitrary system/boot/access units.
    result=[];omitted=[]
    try:base=deploy_inside(root,'/etc/systemd/system')
    except Failure:return result,omitted
    if not base.is_dir():return result,omitted
    unit_output=inventory.get('commands',{}).get('units',{}).get('output','')
    enabled={x.split()[0] for x in unit_output.splitlines() if len(x.split())>=2 and x.split()[1]=='enabled'} if isinstance(unit_output,str) else set()
    for p in sorted(base.glob('*.service')):
        if p.is_symlink() or not p.is_file() or p.name.startswith('routerforge-'):continue
        try:
            need(ENV_UNIT.fullmatch(p.name) and not ENV_CONTROL_UNIT.match(p.name),'DEPLOY_UNIT_UNSUPPORTED')
            need(not (base/(p.name+'.d')).exists(),'DEPLOY_UNIT_DROPINS_UNSUPPORTED')
            raw=deploy_read(root,'/etc/systemd/system/'+p.name,64*1024)
            # Do not translate scripts, templates, specifiers or shell wrappers.
            need('\\\n' not in raw and '%' not in raw,'DEPLOY_UNIT_COMPLEX')
            entries=[];section=''
            for line in raw.splitlines():
                line=line.strip()
                if not line or line.startswith(('#',';')):continue
                if line.startswith('[') and line.endswith(']'):section=line[1:-1];continue
                key,sep,value=line.partition('=');need(sep,'DEPLOY_UNIT_COMPLEX');entries.append((section,key.strip(),value.strip()))
            # Alias/Also/Conflicts can touch another target service; skip rather
            # than guessing. Simple application units may have normal deps.
            need(all(k!='WantedBy' or all(vv in ('multi-user.target','default.target') for vv in v.split()) for _,k,v in entries),'DEPLOY_UNIT_INSTALL_TARGET_UNSUPPORTED')
            need(not any(k in ('Alias','Also','Conflicts','OnFailure','OnSuccess','PropagatesStopTo','PartOf','RootDirectory','RootImage','BindPaths','BindReadOnlyPaths','MountImages','ExecCondition','ExecStartPre','ExecStartPost','ExecReload','ExecStop','ExecStopPost','EnvironmentFile','LoadCredential','LoadCredentialEncrypted') for _,k,_ in entries),'DEPLOY_UNIT_COMPLEX')
            commands=[v for sec,k,v in entries if sec=='Service' and k=='ExecStart'];need(len(commands)==1,'DEPLOY_UNIT_COMPLEX')
            import shlex
            args=shlex.split(commands[0]);need(args and args[0].startswith('/') and not any(c in commands[0] for c in (';','|','&','`','$')),'DEPLOY_UNIT_COMPLEX')
            exe=deploy_inside(root,args[0]);need(exe.is_file() and bool(exe.stat().st_mode&0o111),'DEPLOY_UNIT_EXECUTABLE_MISSING')
            owner=next((x for x in items if x['kind']=='data' and args[0].startswith(x['name']+'/') and x['state'] in ('ready','restored')),None)
            need(owner,'DEPLOY_UNIT_EXECUTABLE_NOT_PORTABLE')
            # Native app data/config directories accompany the application if
            # they were captured. Existing target data is never overwritten.
            depends={owner['id']}
            app=p.name.removesuffix('.service')
            for x in items:
                if x['kind']=='data' and x['name'] in ('/etc/'+app,'/var/lib/'+app):
                    need(x['state'] in ('ready','restored'),'DEPLOY_UNIT_CONFIG_CONFLICT');depends.add(x['id'])
            ident=deploy_item_id('unit',p.name)
            target_unit=deploy_inside(target,'/etc/systemd/system/'+p.name)
            state='restored' if ident in completed and target_unit.is_file() else ('TARGET_EXISTS' if deploy_exists(target_unit) else 'ready')
            running=source_running(inventory)
            defer=running is not None and p.name not in running and p.name in enabled
            if defer:omitted.append('systemd: activation deferred (not running at capture) '+p.name)
            result.append({'id':ident,'kind':'unit','name':p.name,'state':state,'depends':sorted(depends),'enabled':p.name in enabled and not defer,'executable':args[0]})
        except (Failure,OSError,ValueError):omitted.append('systemd: '+p.name)
    return result,omitted


APT_RECOVERY_FLAGS=['apt-get','--no-remove','--no-upgrade','--no-install-recommends','-o','DPkg::Lock::Timeout=60','-o','Dpkg::Options::=--force-confold']
APT_OPTIONAL_TOOLS={'mtr','iftop','iotop-c','iptraf-ng','ncdu','speedtest-cli','whois'}
APT_PYTHON_DEPS={'python3-setuptools','python3-pkg-resources'}
APT_ADDITIVE_LIBRARIES=re.compile(r'^(?:libapt-pkg[0-9][a-z0-9.+-]*|libc6-(?:i386|x32)|libsystemd0|libudev1)$')

# Directional, verified alternatives. The full tool also satisfies a request for mtr-tiny.
APT_TOOL_REPLACEMENTS={'mtr-tiny':'mtr'}


def apt_tool_removals(names,installed):
    return {old for old,new in APT_TOOL_REPLACEMENTS.items() if new in names and old in installed}


def apt_preview(names,call,required=()):
    removed=set()
    if set(names)&set(APT_TOOL_REPLACEMENTS.values()):
        status=call(['dpkg-query','-W',r'-f=${db:Status-Abbrev}\t${binary:Package}\t${Essential} ${Protected} ${Priority}\n'],
                    capture=True,timeout=20)
        installed={row[1].removesuffix(':amd64'):row for line in status.splitlines()
                   if len(row:=line.split('\t'))==3 and row[0][:2] in ('ii','hi')}
        removed=apt_tool_removals(names,installed)
        for old in removed:
            row=installed[old]
            need(row[0].startswith('ii ') and not set(row[2].split())&{'yes','required','important'} and not protected_package(old),
                 'DEPLOY_APT_WOULD_CHANGE_INSTALLED_PACKAGE / '+old)
    common=[flag for flag in APT_RECOVERY_FLAGS if not removed or flag!='--no-remove']
    args=[*names,*(old+'-' for old in sorted(removed))]
    preview=call([*common,'-s','install',*args],capture=True,timeout=180)
    installing={line.split()[1].removesuffix(':amd64') for line in preview.splitlines() if line.startswith('Inst ')}
    # Allow only the paired packaging dependencies selected by the resolver.
    for line in preview.splitlines():
        if line.startswith(('Remv ','Purg ')):
            old=line.split()[1].removesuffix(':amd64')
            if line.startswith('Purg ') or old not in removed or APT_TOOL_REPLACEMENTS[old] not in installing:
                raise Failure('DEPLOY_APT_WOULD_CHANGE_INSTALLED_PACKAGE / '+line[:240])
        match=re.match(r'^Inst (\S+) (.*)',line)
        if not match:continue
        name,change=match.groups()
        binary=name.partition(':')[0]
        if change.startswith('['):
            if binary not in APT_PYTHON_DEPS:
                raise Failure('DEPLOY_APT_WOULD_CHANGE_INSTALLED_PACKAGE / '+line[:240])
        elif protected_package(name) and name not in required and not APT_ADDITIVE_LIBRARIES.fullmatch(binary):
            raise Failure('DEPLOY_APT_WOULD_INSTALL_SYSTEM_PACKAGE / '+name)
    return common,args


def apt_filter_tools(rows,notes,call):
    ready=[x['name'] for x in rows if x['state']=='ready']
    extras=sorted(set(ready)&APT_OPTIONAL_TOOLS)
    if not extras:return rows
    def works(names):
        if not names:return True
        try:apt_preview(names,call);return True
        except Failure as exc:
            if not str(exc).startswith(('DEPLOY_APT_PREVIEW / rc=100','DEPLOY_APT_WOULD_')):raise
            return False
    if works(ready):return rows
    keep=sorted(set(ready)-set(extras))
    if not works(keep):return rows
    skipped=set()
    for name in extras:
        if works(keep+[name]):keep.append(name)
        else:
            skipped.add(name)
            notes.append('APT: '+name+' — конфликт зависимостей на целевой ОС')
    return [x for x in rows if x['name'] not in skipped]


def env_apt_apply(names,call=deploy_command):
    if not names:return
    need(all(ENV_PACKAGE.fullmatch(x) and not protected_package(x) for x in names),'DEPLOY_PACKAGE_PROTECTED')
    names=sorted(set(names))
    names=[name for name in names if APT_TOOL_REPLACEMENTS.get(name) not in names]
    call(['apt-get','update'],timeout=600)
    common,args=apt_preview(names,call)
    call([*common,'-y','install',*args],timeout=3600)
    for name in names:
        state=call(['dpkg-query','-W','-f=${Status}',name],capture=True,timeout=20).strip()
        need(state=='install ok installed','DEPLOY_PACKAGE_NOT_INSTALLED / '+name)


def env_db_command(argv, data=None, capture=False, env=None, timeout=3600, sensitive=False):
    clean={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','HOME':'/root','LC_ALL':'C.UTF-8'}
    clean.update(env or {})
    try:
        p=subprocess.run(argv,stdin=data if data is not None else subprocess.DEVNULL,stdout=subprocess.PIPE if capture else None,stderr=subprocess.DEVNULL if sensitive else None,env=clean,timeout=timeout,check=False,text=capture)
    except (OSError,subprocess.TimeoutExpired):raise Failure('DEPLOY_DATABASE_COMMAND_FAILED / '+argv[0]) from None
    need(p.returncode==0,'DEPLOY_DATABASE_COMMAND_FAILED / '+argv[0]+' / rc='+str(p.returncode))
    return p.stdout if capture else None


def env_database_restore(root,item,inventory,call=deploy_command,dbcall=env_db_command):
    kind=item['kind'];name=item['name'];need(ENV_DB.fullmatch(name),'DEPLOY_DB_NAME_INVALID')
    source=deploy_inside(root,inventory['_deploy_capture']['base']+'/'+item['file'])
    need(stat.S_ISREG(source.lstat().st_mode),'DEPLOY_DB_DUMP_MISSING')
    # A PostgreSQL archive is trusted input from the user's backup. Import
    # into a new database; never restore cluster roles or overwrite a DB.
    if kind=='postgresql':
        call(['systemctl','start','postgresql.service'],timeout=120)
        admin=['runuser','-u','postgres','--'];psql=[*admin,'psql','-X','-v','ON_ERROR_STOP=1','-At','--dbname=postgres']
        exists=dbcall([*psql,'-c',"SELECT 1 FROM pg_database WHERE datname='"+name+"'"],capture=True,timeout=30)
        need(not exists.strip(),'DEPLOY_DATABASE_EXISTS / '+name)
        import secrets
        role='rfs_restore_'+secrets.token_hex(8);password=secrets.token_hex(24)
        # Connect as a new non-superuser over the existing local PostgreSQL
        # endpoint. No changes to pg_hba.conf; never execute dump as postgres.
        sql="CREATE ROLE "+role+" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION PASSWORD '"+password+"';\n"
        with tempfile.TemporaryFile() as secret:
            secret.write(sql.encode());secret.seek(0);dbcall(psql,data=secret,timeout=60,sensitive=True)
        try:
            dbcall([*admin,'createdb','--owner='+role,'--',name],timeout=60)
            with source.open('rb') as f:dbcall(['pg_restore','--host=127.0.0.1','--username='+role,'--no-password','--exit-on-error','--single-transaction','--no-owner','--no-acl','--dbname='+name],data=f,env={'PGPASSWORD':password})
            check=dbcall([*admin,'psql','-X','-v','ON_ERROR_STOP=1','-At','--dbname='+name,'-c',"SELECT count(*) FROM pg_catalog.pg_tables WHERE schemaname NOT IN ('pg_catalog','information_schema')"],capture=True,timeout=30)
            need(check.strip().isdigit(),'DEPLOY_DATABASE_VERIFY_FAILED')
        finally:dbcall([*psql,'-c','ALTER ROLE '+role+' NOLOGIN PASSWORD NULL'],timeout=60)
        return {'database':name,'credentials_restored':False,'owner':role,'tables':int(check.strip())}
    need(kind=='mysql','DEPLOY_DATABASE_KIND_INVALID')
    service='mysql.service' if item['package']=='mysql-server' else 'mariadb.service'
    call(['systemctl','start',service],timeout=120)
    # Use a restricted database-specific account for the import, not root.
    # The source dump can contain CREATE DATABASE/USE, routines and triggers.
    # Grant on this new schema only. Unsupported DEFINERs fail explicitly.
    import secrets
    user='rfs_restore_'+secrets.token_hex(8);password=secrets.token_hex(24)
    client=['mysql','--no-defaults','--protocol=socket','--user=root','--batch','--skip-column-names','--local-infile=0']
    def admin_sql(sql):return dbcall([*client,'-e',sql],capture=True,timeout=60)
    need(not admin_sql("SELECT SCHEMA_NAME FROM INFORMATION_SCHEMA.SCHEMATA WHERE SCHEMA_NAME='"+name+"'").strip(),'DEPLOY_DATABASE_EXISTS / '+name)
    admin_sql('CREATE DATABASE `'+name+'`')
    # MySQL/MariaDB database grants treat underscores as wildcards; escape.
    grant=name.replace('_','\\_')
    # Password via stdin, never argv or a log. The user is retained locked
    # after import because routines may use its DEFINER identity.
    sql="CREATE USER '"+user+"'@'localhost' IDENTIFIED BY '"+password+"'; GRANT ALL PRIVILEGES ON `"+grant+"`.* TO '"+user+"'@'localhost';"
    with tempfile.TemporaryFile() as secret:
        secret.write(sql.encode());secret.seek(0);dbcall(client,data=secret,timeout=60,sensitive=True)
    try:
        with tempfile.TemporaryDirectory(prefix='rfs-db-import-') as d:
            cfg=Path(d)/'client.cnf';fd=os.open(cfg,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            with os.fdopen(fd,'w') as f:f.write('[client]\nuser='+user+'\npassword='+password+'\nprotocol=socket\n')
            with source.open('rb') as f:dbcall(['mysql','--defaults-file='+str(cfg),'--binary-mode','--batch','--local-infile=0','--database='+name],data=f)
        check=admin_sql("SELECT COUNT(*) FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_SCHEMA='"+name+"'").strip()
        need(check.isdigit(),'DEPLOY_DATABASE_VERIFY_FAILED')
    finally:admin_sql("ALTER USER '"+user+"'@'localhost' ACCOUNT LOCK")
    return {'database':name,'credentials_restored':False,'owner':user,'tables':int(check)}


def env_restore_unit(root,item,target,call=deploy_command):
    name=item['name'];need(ENV_UNIT.fullmatch(name) and not ENV_CONTROL_UNIT.match(name),'DEPLOY_UNIT_UNSUPPORTED')
    src=deploy_inside(root,'/etc/systemd/system/'+name);dst=deploy_inside(target,'/etc/systemd/system/'+name)
    exe=deploy_inside(target,item['executable']);need(exe.is_file() and bool(exe.stat().st_mode&0o111),'DEPLOY_UNIT_EXECUTABLE_MISSING')
    need(not deploy_exists(dst) and dst.parent.is_dir(),'DEPLOY_TARGET_CHANGED')
    state=call(['systemctl','show','--property=LoadState','--value',name],capture=True,timeout=20).strip()
    need(state=='not-found','DEPLOY_UNIT_ALREADY_EXISTS')
    # Copy to the target directory under a private temp name and publish with
    # no-replace. Verify systemd syntax before activating. Preserve no source
    # enabled symlinks; enable only this newly installed unit if requested.
    with tempfile.TemporaryDirectory(prefix='.rfs-unit-',dir=dst.parent) as tmp:
        p=Path(tmp)/name;p.write_bytes(src.read_bytes());p.chmod(0o644)
        call(['systemd-analyze','verify',str(p)],timeout=60)
        deploy_rename_new(p,dst)
    try:
        call(['systemctl','daemon-reload'],timeout=30)
        if item['enabled']:
            call(['systemctl','start',name],timeout=120)
            verify_started_unit(name,call)
            call(['systemctl','enable',name],timeout=60)
    except Exception:
        # Only the new unit is removed; keep application files and the backup.
        try:call(['systemctl','stop',name],timeout=60)
        except Failure:pass
        try:call(['systemctl','disable',name],timeout=60)
        except Failure:pass
        dst.unlink(missing_ok=True);call(['systemctl','daemon-reload'],timeout=30);raise
    return {'active':item['enabled'],'enabled':item['enabled']}


# W4.16A: additive web data recovery and portable standalone containers.
# No live OS, control-plane configuration, or existing application files are replaced.
def env_archive_path(root,path):
    # Resolve links inside the archive namespace, including absolute links.
    need(isinstance(path,str) and path.startswith('/') and len(path)<=1024 and not any(x in path for x in ('\x00','\n','\r')),'DEPLOY_PATH_INVALID')
    todo=path.split('/')[1:];parts=[];links=0
    while todo:
        leaf=todo.pop(0)
        if leaf in ('','.'):continue
        if leaf=='..':
            need(parts,'DEPLOY_PATH_LINK_OR_ESCAPE');parts.pop();continue
        current=root.joinpath(*parts,leaf)
        if current.is_symlink():
            links+=1;need(links<=24,'DEPLOY_PATH_LINK_OR_ESCAPE')
            value=os.readlink(current)
            if value.startswith('/'):parts=[]
            todo=value.split('/')+todo
        else:parts.append(leaf)
    return '/'+ '/'.join(parts)


def env_app_bind(root,source):
    need('/../' not in source and '/./' not in source and not source.endswith(('/..','/.')),'DEPLOY_PATH_INVALID')
    resolved=env_archive_path(root,source)
    if resolved!=source:
        prefix=next((x for x in ('/opt/','/srv/','/etc/','/var/lib/') if source.startswith(x)),None)
        need(prefix,'DEPLOY_CONTAINER_BIND_LINK')
        app=source[len(prefix):].split('/')[0]
        need(DEPLOY_NAME.fullmatch(app) and 'routerforge' not in app.lower() and
             any(resolved.startswith(p+app+'/') for p in ('/opt/','/srv/','/etc/','/var/lib/')),'DEPLOY_CONTAINER_BIND_LINK')
    return resolved


def env_service_asset(root,path):
    resolved=env_archive_path(root,path)
    if path!=resolved:
        app=Path(path).name
        need(path.startswith(('/usr/local/bin/','/usr/local/sbin/')) and app in ENV_APP_DIRS and
             resolved.startswith(('/opt/'+app+'/','/srv/'+app+'/','/usr/local/'+app+'/')),'DEPLOY_UNIT_ASSET_UNSAFE')
    return deploy_inside(root,resolved)


def env_host_modules():
    # Mount only the running target kernel's module tree, never source modules.
    modules=Path('/lib/modules').resolve()
    need(modules in (Path('/lib/modules'),Path('/usr/lib/modules')) and (modules/os.uname().release).is_dir(),'DEPLOY_TARGET_MODULES_MISSING')
    return str(modules)


def env_bind_items(root,target,items,completed):
    # Only missing application paths, never the Docker socket or a host tree.
    try: base=deploy_inside(root,'/var/lib/docker/containers')
    except Failure:return
    if not base.is_dir():return
    paths=set()
    for entry in base.iterdir():
        try:
            cfg,_=env_container_config(root,entry.name)
            for m in (cfg.get('MountPoints') or {}).values():
                if isinstance(m,dict) and m.get('Type')=='bind' and isinstance(m.get('Source'),str):paths.add(m['Source'])
        except (Failure,OSError,ValueError,TypeError,AttributeError):continue
    for original in sorted(paths,key=lambda p:(p.count('/'),p)):
        try:name=recovery_bind(root,env_app_bind(root,original))
        except (Failure,OSError):continue
        if not re.fullmatch(r'/(?:opt|srv|var/www|root|etc|var/lib)/[A-Za-z0-9._/-]+',name):continue
        if name.startswith('/root/') and name.count('/')==2:continue
        if name.startswith(('/etc/','/var/lib/')) and not any(name.startswith(p+'/') for p in ENV_EXTRA_ROOTS):continue
        if any(name==p or name.startswith(p+'/') for p in DEPLOY_PROTECTED) or '/.' in name or 'routerforge' in name.lower():continue
        if any(x['state'] in ('ready','restored') and (name==x['name'] or name.startswith(x['name']+'/')) for x in items):continue
        try:
            src=deploy_inside(root,name);dst=deploy_inside(target,name)
            if not (src.is_dir() or src.is_file()):continue
            parent=dst.parent
            while not parent.exists() and parent!=target:parent=parent.parent
            if parent==target:continue
            if not dst.parent.exists() and not name.startswith(('/srv/','/opt/')):continue
            if src.is_file() and src.stat().st_mode&0o7000:continue
            env_safe_config_dir(parent)
            ident=deploy_item_id('bind',name)
            if deploy_exists(dst) and ident not in completed:
                if not (src.is_file() and dst.is_file() and src.stat().st_size<=16777216 and env_config_same(src,dst)):continue
            items.append(dict(kind='data',id=ident,name=name,account=None,bind_only=True,default_select=False,state='restored' if deploy_exists(dst) else 'ready'))
        except (Failure,OSError):continue


def env_merge_allowed(name):
    return name not in DEPLOY_PROTECTED and (name.startswith(('/var/www/','/opt/','/srv/')) or name in ENV_EXTRA_ROOTS or name in {prefix+'/'+app for prefix in ('/srv','/opt','/root') for app in ENV_APP_DIRS})


def env_web_merge_items(items,root,target,completed):
    for index,item in enumerate(items):
        name=item['name']
        if item['kind']!='data' or item['state']!='TARGET_EXISTS' or not env_merge_allowed(name):continue
        try:
            src=deploy_inside(root,name);dst=deploy_inside(target,name)
            if not src.is_dir() or not dst.is_dir():continue
            if name.startswith(("/opt/","/srv/")) and not any(src.iterdir()):continue
            st=dst.stat();parent=dst.parent.stat()
            if st.st_uid!=os.geteuid() or st.st_mode&0o022 or parent.st_uid!=os.geteuid() or parent.st_mode&0o022 or os.path.ismount(dst):continue
            ident=deploy_item_id('merge',name)
            items[index]={'id':ident,'kind':'merge','name':name,'state':'restored' if ident in completed else 'ready','policy':'missing-only','default_select':name.startswith('/var/www/')}
        except (Failure,OSError):continue


def env_merge_tree(source,dest):
    """Publish only absent entries. Existing directories, files and links remain untouched.
    Dirfd-relative no-replace operations do not follow a target symlink.
    A non-private/writable subdirectory or mount is a preserved conflict.
    """
    import ctypes
    libc=ctypes.CDLL(None,use_errno=True);rename=getattr(libc,'renameat2',None)
    need(rename is not None,'DEPLOY_ATOMIC_PUBLISH_UNAVAILABLE')
    rename.argtypes=[ctypes.c_int,ctypes.c_char_p,ctypes.c_int,ctypes.c_char_p,ctypes.c_uint];rename.restype=ctypes.c_int
    flags=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW
    report={'added_entries':0,'preserved_entries':0,'preserved_paths':[]}
    def preserve(rel):
        report['preserved_entries']+=1
        if len(report['preserved_paths'])<20:report['preserved_paths'].append(rel[:256])
    def mount_id(fd):
        return next(line.split()[1] for line in Path("/proc/self/fdinfo/"+str(fd)).read_text().splitlines() if line.startswith("mnt_id:"))
    def walk(src,fd,relative,device,mount):
        for p in sorted(src.iterdir()):
            rel=relative+p.name;ss=p.lstat()
            try:ds=os.stat(p.name,dir_fd=fd,follow_symlinks=False)
            except FileNotFoundError:
                rc=rename(-100,os.fsencode(p),fd,os.fsencode(p.name),1)
                if rc==0:report['added_entries']+=1;continue
                if ctypes.get_errno()==17:preserve(rel);continue
                raise Failure('DEPLOY_MERGE_PUBLISH_FAILED / errno='+str(ctypes.get_errno()))
            if stat.S_ISDIR(ss.st_mode) and stat.S_ISDIR(ds.st_mode) and ds.st_uid==os.geteuid() and not ds.st_mode&0o022 and ds.st_dev==device:
                child=os.open(p.name,flags,dir_fd=fd)
                try:
                    opened=os.fstat(child)
                    need((opened.st_dev,opened.st_ino)==(ds.st_dev,ds.st_ino),'DEPLOY_MERGE_TARGET_CHANGED')
                    # Even a same-device bind mount must not be modified.
                    if mount_id(child)!=mount:preserve(rel)
                    else:walk(p,child,rel+'/',device,mount)
                finally:os.close(child)
            else:preserve(rel)
    fd=os.open(dest,flags)
    try:
        st=os.fstat(fd);need(st.st_uid==os.geteuid() and not st.st_mode&0o022 and not os.path.ismount(dest),'DEPLOY_MERGE_TARGET_UNSAFE')
        walk(source,fd,'',st.st_dev,mount_id(fd))
    finally:os.close(fd)
    return report


def env_merge_restore(root,item,target,inventory,call=deploy_command):
    name=item['name'];need(env_merge_allowed(name) and item.get('policy')=='missing-only','DEPLOY_MERGE_UNSUPPORTED')
    src=deploy_inside(root,name);dst=deploy_inside(target,name)
    need(src.is_dir() and dst.is_dir(),'DEPLOY_MERGE_TARGET_CHANGED')
    parent=dst.parent.stat();need(parent.st_uid==os.geteuid() and not parent.st_mode&0o022,'DEPLOY_MERGE_TARGET_UNSAFE')
    with tempfile.TemporaryDirectory(prefix='.rfs-merge-',dir=dst.parent) as tmp:
        staging=Path(tmp)/'data';staging.mkdir(mode=0o700)
        deploy_rsync(src,staging,call,excludes=[p[len(name):] for p in sorted(staged_swap_files(root)) if p.startswith(name+'/')])
        count=deploy_sqlite(root,inventory,name,staging)
        # Do not publish an archived symlink pointing outside the restored web tree.
        for directory,dirs,files in os.walk(staging,followlinks=False):
            for leaf in dirs+files:
                p=Path(directory)/leaf
                if p.is_symlink():
                    # Skip an identical link without following any destination link.
                    rel=p.relative_to(staging)
                    parent=dst/rel.parent
                    if parent.resolve()==parent:
                        old=dst/rel
                        if old.is_symlink() and os.readlink(old)==os.readlink(p):
                            p.unlink()
                            continue
                    raise Failure('DEPLOY_MERGE_SYMLINK_REQUIRES_REVIEW')
        report=env_merge_tree(staging,dst)
    report.update(policy='missing-only',sqlite_copies_prepared=count)
    return report


ENV_CONTAINER_ID=re.compile(r'[a-f0-9]{64}\Z')
ENV_IMAGE_ID=re.compile(r'sha256:[a-f0-9]{64}\Z')
# Only portable standalone containers are reconstructed. Never replay the old
# daemon's storage metadata, privileged/host-access settings or network identity.
ENV_DOCKER_CONFIG=set('Hostname Domainname User AttachStdin AttachStdout AttachStderr ExposedPorts Tty OpenStdin StdinOnce Env Cmd Healthcheck Image Volumes WorkingDir Entrypoint NetworkDisabled Labels StopSignal StopTimeout Shell'.split())
ENV_DOCKER_HOST=set('PortBindings RestartPolicy ReadonlyRootfs CapDrop Dns DnsOptions DnsSearch ExtraHosts GroupAdd OomScoreAdj ShmSize CpuShares Memory NanoCpus BlkioWeight BlkioWeightDevice BlkioDeviceReadBps BlkioDeviceWriteBps BlkioDeviceReadIOps BlkioDeviceWriteIOps CpuPeriod CpuQuota CpusetCpus CpusetMems MemoryReservation MemorySwap MemorySwappiness OomKillDisable PidsLimit Ulimits Init MaskedPaths ReadonlyPaths LogConfig'.split())
ENV_DOCKER_DEFAULT={'NetworkMode':('','default','bridge'),'Runtime':('','runc'),'IpcMode':('','private','shareable'),'CgroupnsMode':('','private'),'Isolation':('','default'),'VolumeDriver':('','local'),'ConsoleSize':([0,0],[]),'MemorySwappiness':(-1,None)}


# W4.16D: recover Docker network intent without overwriting target networking.
# Old RFF archives have endpoints but not network definitions. An explicitly
# selected legacy bridge reconstruction is not an exact driver/options restore.
def bridge_options(row):
    opts=row.get('Options')
    if opts is False or opts is None:opts={}
    need(isinstance(opts,dict),'DEPLOY_CONTAINER_NETWORK_DRIVER_UNSUPPORTED')
    for key,value in opts.items():
        valid=False
        if key=='com.docker.network.driver.mtu':
            valid=isinstance(value,str) and bool(re.fullmatch('[1-9][0-9]{2,4}',value)) and 576<=int(value)<=65535
        elif key in ('com.docker.network.bridge.enable_ip_masquerade','com.docker.network.bridge.enable_icc'):
            valid=value in ('true','false')
        elif key=='com.docker.network.bridge.name':
            valid=isinstance(value,str) and bool(re.fullmatch(r'(?:br-|amn|awg)[a-zA-Z0-9_-]{1,12}',value))
        need(valid,'DEPLOY_CONTAINER_NETWORK_DRIVER_UNSUPPORTED')
    return opts


def env_network_recipe(config,host,inventory):
    import ipaddress
    mode=host.get('NetworkMode') or 'default'
    nets=(config.get('NetworkSettings') or {}).get('Networks') or {}
    if isinstance(nets,dict):
        nets={k:({**v,**v['EndpointSettings']} if isinstance(v,dict) and isinstance(v.get('EndpointSettings'),dict) else v) for k,v in nets.items()}
    need(isinstance(mode,str) and isinstance(nets,dict),'DEPLOY_CONTAINER_NETWORK_METADATA_INVALID')
    if mode in ('host','none'):
        need(set(nets)<={mode},'DEPLOY_CONTAINER_NETWORK_MODE_CONFLICT')
        need(not any(not isinstance(n,dict) or any(n.get(k) for k in ('IPAMConfig','Links','Aliases','DriverOpts')) for n in nets.values()),'DEPLOY_CONTAINER_NETWORK_ENDPOINT_UNSUPPORTED')
        need(mode!='host' or not host.get('PortBindings'),'DEPLOY_CONTAINER_HOST_PORT_BINDINGS_UNSUPPORTED')
        return mode,{},[]
    if mode in ('default','bridge') and set(nets)<= {'bridge'}:
        need(all(isinstance(n,dict) and not any(n.get(k) for k in ('IPAMConfig','Links','Aliases','DriverOpts')) for n in nets.values()),'DEPLOY_CONTAINER_NETWORK_ENDPOINT_UNSUPPORTED')
        return 'bridge',{},[]
    # A Docker network connect/disconnect can leave a stale primary mode.
    builtin=False
    if mode in ('default','bridge') and nets:
        if 'bridge' in nets:
            bridge=nets['bridge']
            need(isinstance(bridge,dict) and not any(bridge.get(k) for k in ('IPAMConfig','Links','Aliases','DriverOpts')),'DEPLOY_CONTAINER_NETWORK_ENDPOINT_UNSUPPORTED')
            nets={k:v for k,v in nets.items() if k!='bridge'}
            builtin=True
        need(builtin or len(nets)==1,'DEPLOY_CONTAINER_NETWORK_MODE_UNSUPPORTED')
        mode=next(iter(nets))
    # Docker can store the network ID rather than its name in HostConfig.
    if mode not in nets and re.fullmatch(r'[a-f0-9]{12,64}',mode):
        matches=[name for name,ep in nets.items() if isinstance(ep,dict) and isinstance(ep.get('NetworkID'),str) and ep['NetworkID'].startswith(mode)]
        need(len(matches)==1,'DEPLOY_CONTAINER_NETWORK_MODE_UNSUPPORTED');mode=matches[0]
    need(mode in nets and mode not in ('default','bridge') and 1<=len(nets)<=16,'DEPLOY_CONTAINER_NETWORK_MODE_UNSUPPORTED')
    definitions=inventory.get('docker',{}).get('networks') or []
    need(isinstance(definitions,list),'DEPLOY_CONTAINER_NETWORK_METADATA_INVALID')
    endpoints={};profiles=[]
    for name,ep in sorted(nets.items()):
        need(isinstance(name,str) and DEPLOY_NAME.fullmatch(name) and name not in ('host','none','bridge') and isinstance(ep,dict),'DEPLOY_CONTAINER_NETWORK_NAME_UNSUPPORTED')
        need(not any(ep.get(k) for k in ('Links','DriverOpts','GlobalIPv6Address','IPv6Gateway','LinkLocalIPs')),'DEPLOY_CONTAINER_NETWORK_ENDPOINT_UNSUPPORTED')
        aliases=ep.get('Aliases') or []
        need(isinstance(aliases,list) and len(aliases)<=64 and all(isinstance(a,str) and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}',a) for a in aliases),'DEPLOY_CONTAINER_NETWORK_ALIAS_INVALID')
        ipam=ep.get('IPAMConfig') or {};need(isinstance(ipam,dict) and not any(v for k,v in ipam.items() if k!='IPv4Address'),'DEPLOY_CONTAINER_NETWORK_IPAM_UNSUPPORTED')
        source_id=ep.get('NetworkID') or ''
        rows=[x for x in definitions if isinstance(x,dict) and x.get('Name')==name]
        if rows:
            need(len(rows)==1 and (not source_id or rows[0].get('Id')==source_id),'DEPLOY_CONTAINER_NETWORK_METADATA_INVALID')
            row=rows[0];legacy=False
            need(row.get('Driver')=='bridge' and row.get('Scope')=='local' and not row.get('EnableIPv6') and not row.get('Internal') and not row.get('Ingress') and not row.get('ConfigOnly'),'DEPLOY_CONTAINER_NETWORK_DRIVER_UNSUPPORTED')
            need(not row.get('UnsupportedOptions'),'DEPLOY_BRIDGE_OPTIONS_UNSUPPORTED')
            # Old catalogs retained only a flag. Keep the known IPAM config and
            # require a reviewed bridge reconstruction rather than inventing flags.
            missing_options=row.get('Options') is True
            options={} if missing_options else bridge_options(row)
            alloc=row.get('IPAM') or {};pool=alloc.get('Config') or []
            need(alloc.get('Driver','default')=='default' and not alloc.get('Options') and isinstance(pool,list) and len(pool)==1 and isinstance(pool[0],dict) and not any(v for k,v in pool[0].items() if k not in ('Subnet','Gateway')),'DEPLOY_CONTAINER_NETWORK_IPAM_UNSUPPORTED')
            subnet=ipaddress.IPv4Network(pool[0]['Subnet']);gateway=ipaddress.IPv4Address(pool[0]['Gateway'])
        else:
            # Never infer a driver silently; the UI labels this approximation
            # and excludes it from recommended selection.
            legacy=True
            if not ep.get('IPAddress') and not ep.get('Gateway') and not ipam.get('IPv4Address') and not ep.get('IPPrefixLen'):
                endpoints[name]={'Aliases':aliases} if aliases else {}
                profiles.append(dict(name=name,legacy=True,dynamic=True))
                continue
            try:address=ipaddress.IPv4Address(ep.get('IPAddress') or ipam.get('IPv4Address',''))
            except ValueError:raise Failure('DEPLOY_CONTAINER_NETWORK_IPAM_UNSUPPORTED') from None
            prefix=ep.get('IPPrefixLen')
            need(type(prefix) is int and 8<=prefix<=30,'DEPLOY_CONTAINER_NETWORK_IPAM_UNSUPPORTED')
            subnet=ipaddress.IPv4Network((address,prefix),strict=False);gateway=ipaddress.IPv4Address(ep.get('Gateway',''))
        need(8<=subnet.prefixlen<=30 and subnet.is_private and gateway in subnet and gateway not in (subnet.network_address,subnet.broadcast_address),'DEPLOY_CONTAINER_NETWORK_IPAM_UNSUPPORTED')
        requested=ipam.get('IPv4Address') or (ep.get('IPAddress') if legacy else None)
        endpoint={}
        if aliases:endpoint['Aliases']=aliases
        if requested:
            addr=ipaddress.IPv4Address(requested);need(addr in subnet and addr not in (gateway,subnet.network_address,subnet.broadcast_address),'DEPLOY_CONTAINER_NETWORK_IPAM_UNSUPPORTED')
            endpoint['IPAMConfig']={'IPv4Address':str(addr)}
        endpoints[name]=endpoint
        profiles.append({'name':name,'subnet':str(subnet),'gateway':str(gateway),'legacy':legacy})
        if not legacy and missing_options:profiles[-1].update(legacy=True,options_missing=True)
        if not legacy and options:profiles[-1]['options']=options
    if builtin:
        endpoints={'bridge':{},**endpoints}
        mode='bridge'
    return mode,endpoints,profiles


def env_network_ensure(profiles,docker,call=deploy_command):
    import ipaddress
    created=[]
    try:
        for p in profiles:
            if p.get('dynamic'):
                name=p['name'];label=hashlib.sha256(('dynamic:'+name).encode()).hexdigest()
                if name not in docker('network','ls','--format','{{.Name}}',capture=True,timeout=30).splitlines():
                    nid=docker('network','create','--driver','bridge','--label','com.routerforge.recovery.network='+label,name,capture=True,timeout=60).strip()
                    need(ENV_CONTAINER_ID.fullmatch(nid),'DEPLOY_NETWORK_CREATE_RESPONSE_INVALID');created.append(nid)
                rows=json.loads(docker('network','inspect',name,capture=True,timeout=30))
                need(len(rows)==1 and rows[0].get('Name')==name and rows[0].get('Driver')=='bridge' and rows[0].get('Scope')=='local' and not rows[0].get('Internal') and (rows[0].get('Labels') or {}).get('com.routerforge.recovery.network')==label,'DEPLOY_TARGET_NETWORK_CONFLICT')
                continue
            name=p['name'];subnet=ipaddress.IPv4Network(p['subnet']);gateway=p['gateway']
            label=hashlib.sha256((name+'\0'+str(subnet)+'\0'+gateway).encode()).hexdigest()
            names=docker('network','ls','--format','{{.Name}}',capture=True,timeout=30).splitlines()
            if name not in names:
                routes=json.loads(call(['ip','-j','-4','route','show','table','all'],capture=True,timeout=20))
                need(isinstance(routes,list),'DEPLOY_TARGET_ROUTE_INVENTORY_INVALID')
                for r in routes:
                    dst=r.get('dst','default')
                    if dst=='default':continue
                    try:other=ipaddress.IPv4Network(dst,strict=False)
                    except ValueError:raise Failure('DEPLOY_TARGET_ROUTE_INVENTORY_INVALID') from None
                    need(not subnet.overlaps(other),'DEPLOY_NETWORK_SUBNET_CONFLICT / '+name)
                opts=bridge_options({'Options':p.get('options')})
                iface=opts.get('com.docker.network.bridge.name')
                if iface:need(not deploy_exists(Path('/sys/class/net')/iface),'DEPLOY_TARGET_NETWORK_CONFLICT / '+name)
                args=[v for k in sorted(opts) for v in ('--opt',k+'='+opts[k])]
                nid=docker('network','create','--driver','bridge',*args,'--subnet',str(subnet),'--gateway',gateway,'--label','com.routerforge.recovery.network='+label,name,capture=True,timeout=60).strip()
                need(ENV_CONTAINER_ID.fullmatch(nid),'DEPLOY_NETWORK_CREATE_RESPONSE_INVALID');created.append(nid)
            rows=json.loads(docker('network','inspect',name,capture=True,timeout=30))
            need(isinstance(rows,list) and len(rows)==1 and isinstance(rows[0],dict),'DEPLOY_TARGET_NETWORK_CONFLICT')
            row=rows[0];pool=(row.get('IPAM') or {}).get('Config') or []
            need(row.get('Name')==name and row.get('Driver')=='bridge' and row.get('Scope')=='local' and not row.get('Internal') and not row.get('EnableIPv6') and (row.get('Options') or {})==p.get('options',{}) and (row.get('Labels') or {}).get('com.routerforge.recovery.network')==label and len(pool)==1 and pool[0].get('Subnet')==str(subnet) and pool[0].get('Gateway')==gateway,'DEPLOY_TARGET_NETWORK_CONFLICT / '+name)
        return created
    except Exception:
        env_network_cleanup(created,docker);raise


def env_network_cleanup(created,docker):
    for nid in reversed(created):
        try:docker('network','rm',nid,capture=True,timeout=30)
        except Failure:print('WARNING: DEPLOY_NETWORK_CLEANUP_FAILED',flush=True)


def env_network_verify(container,mode,endpoints,docker):
    if mode=='bridge' and not endpoints:return
    rows=json.loads(docker('inspect',container,capture=True,timeout=30));need(isinstance(rows,list) and len(rows)==1,'DEPLOY_NETWORK_VERIFY_FAILED')
    row=rows[0];live=(row.get('NetworkSettings') or {}).get('Networks') or {}
    actual=(row.get('HostConfig') or {}).get('NetworkMode');need(actual==mode or mode in live and actual==live[mode].get('NetworkID') and bool(actual),'DEPLOY_NETWORK_VERIFY_FAILED')
    if endpoints:
        need(set(live)==set(endpoints),'DEPLOY_NETWORK_VERIFY_FAILED')
        for name,ep in endpoints.items():
            got=live[name];need(set(ep.get('Aliases',[]))<=set(got.get('Aliases') or []),'DEPLOY_NETWORK_VERIFY_FAILED')
            if ep.get('IPAMConfig'):
                expected=ep['IPAMConfig']['IPv4Address'];need((got.get('IPAMConfig') or {}).get('IPv4Address')==expected and (not got.get('IPAddress') or got['IPAddress']==expected),'DEPLOY_NETWORK_VERIFY_FAILED')


@plan_read
def env_container_config(root,ident):
    need(isinstance(ident,str) and ENV_CONTAINER_ID.fullmatch(ident),'DEPLOY_CONTAINER_ID_INVALID')
    base='/var/lib/docker/containers/'+ident
    config=json.loads(deploy_read(root,base+'/config.v2.json',2*1024*1024));host=json.loads(deploy_read(root,base+'/hostconfig.json',2*1024*1024))
    need(isinstance(config,dict) and isinstance(host,dict) and config.get('ID')==ident,'DEPLOY_CONTAINER_CONFIG_INVALID')
    return config,host


def recovery_bind(root,source):
    path=deploy_inside(root,source)
    if path.exists():return source
    # Match a moved configuration within the same application only.
    parts=source.split('/')
    if len(parts)!=5 or parts[1] not in ('opt','srv') or parts[-1]!='config.toml':return source
    app=parts[2]
    if not DEPLOY_NAME.fullmatch(app) or 'routerforge' in app.lower():return source
    matches=[]
    for base in ('opt','srv','etc','var/lib'):
        folder=root/base/app
        if folder.resolve()!=folder or not folder.is_dir():continue
        for sub in ('','config','conf',app,parts[3],parts[3]+'/config',parts[3]+'/conf','config/'+parts[3]):
            candidate=folder/sub/'config.toml'
            if candidate.resolve()==candidate and candidate.is_file() and candidate not in matches:matches.append(candidate)
    if len(matches)!=1:return source
    return '/'+matches[0].relative_to(root).as_posix()


def optional_env(texts,path):
    refs=[line.strip() for text in texts for line in text.splitlines() if path in line and not line.lstrip().startswith(('#',';'))]
    return bool(refs) and all(re.fullmatch(r'EnvironmentFile\s*=\s*-'+re.escape(path),line) for line in refs)


def awg_loaded():
    return any(Path('/sys/module',n).is_dir() for n in ('amneziawg','awg'))


def dkms_tree_hash(folder):
    # No symlink traversal, devices, or foreign-owned build inputs.
    h=hashlib.sha256();size=0
    need(folder.is_dir() and not folder.is_symlink(),'DEPLOY_DKMS_SOURCE_MISSING')
    for f in sorted(folder.rglob('*')):
        st=f.lstat()
        need(st.st_uid==os.geteuid() and not st.st_mode&0o6022 and
             (stat.S_ISDIR(st.st_mode) or stat.S_ISREG(st.st_mode)),'DEPLOY_DKMS_SOURCE_INVALID')
        h.update(os.fsencode(str(f.relative_to(folder)))+b'\0'+str(st.st_mode).encode()+b'\0')
        if stat.S_ISREG(st.st_mode):
            size+=st.st_size
            need(size<=256*1024*1024,'DEPLOY_DKMS_SOURCE_INVALID')
            h.update(file_digest(f)[1].encode())
    need((folder/'dkms.conf').is_file() and ((folder/'Makefile').is_file() or (folder/'src/Makefile').is_file()),'DEPLOY_DKMS_SOURCE_INCOMPLETE')
    return h.hexdigest()


def archived_awg(root,inventory):
    # Use the source kernel's installed version, never sort Git hashes by date.
    src=deploy_inside(root,'/usr/src')
    versions={f.name[len("amneziawg-"):]:f for f in src.glob('amneziawg-*') if re.fullmatch(r'amneziawg-[a-zA-Z0-9][a-zA-Z0-9._+~-]{0,80}',f.name)}
    if not versions:return None
    target=recovery_os(Path('/etc/os-release').read_text())
    source=recovery_os(inventory.get('os_release',''))
    need(source['ID']==target['ID'] and inventory.get('machine',os.uname().machine)==os.uname().machine,'DEPLOY_DKMS_PLATFORM_MISMATCH')
    kernel=inventory.get('kernel')
    dkms=inventory.get('commands',{}).get('dkms',{})
    known=set()
    for line in (dkms.get('output') or '').splitlines():
        m=re.match(r'^amneziawg(?:/|,\s*)([^,]+),\s*([^,]+),\s*[^:]+:\s*installed(?:\s|$)',line)
        if m and m[2]==kernel:known.add(m[1])
    arch=inventory.get('machine',os.uname().machine)
    if kernel and re.fullmatch(r'[A-Za-z0-9._+~-]+',kernel):
        folder=deploy_inside(root,'/var/lib/dkms/amneziawg')
        link=folder/('kernel-'+kernel+'-'+arch)
        if link.is_symlink():
            raw=os.readlink(link)
            for version in versions:
                suffix=version+'/'+kernel+'/'+arch
                if raw.rstrip('/') in (suffix,'./'+suffix,'/var/lib/dkms/amneziawg/'+suffix):
                    known.add(version)
    if not known and len(versions)==1:known=set(versions)
    need(len(known)==1,'DEPLOY_DKMS_VERSION_AMBIGUOUS')
    version=next(iter(known))
    need(version in versions,'DEPLOY_DKMS_SOURCE_MISSING')
    return dict(version=version,sha256=dkms_tree_hash(versions[version]),kernel=os.uname().release)


def build_archived_awg(root,inventory,recipe,call,target=Path('/')):
    need(recipe and recipe==archived_awg(root,inventory),'DEPLOY_DKMS_SOURCE_CHANGED')
    version=recipe['version'];kernel=recipe['kernel']
    source=deploy_inside(root,'/usr/src/amneziawg-'+version)
    parent=deploy_inside(target,'/usr/src')
    env_safe_config_dir(parent)
    dst=parent/source.name
    if not (target/'lib/modules'/kernel/'build/Makefile').is_file():
        need(re.fullmatch(r'[0-9][a-z0-9.+-]+',kernel),'DEPLOY_DKMS_KERNEL_INVALID')
        headers='linux-headers-'+kernel
        call(['apt-get','update'],timeout=600)
        preview=call([*APT_RECOVERY_FLAGS,'-s','install',headers],capture=True,timeout=180)
        for line in preview.splitlines():
            if line.startswith('Inst '):
                pkg=line.split()[1].partition(':')[0]
                need(' [' not in line and (not protected_package(pkg) or pkg.startswith('linux-headers-')),'DEPLOY_DKMS_HEADERS_CONFLICT')
            need(not line.startswith('Remv '),'DEPLOY_DKMS_HEADERS_CONFLICT')
        call([*APT_RECOVERY_FLAGS,'-y','install',headers],timeout=1800)
        need((target/'lib/modules'/kernel/'build/Makefile').is_file(),'DEPLOY_DKMS_HEADERS_MISSING')
    if not shutil.which('dkms') or not shutil.which('make') or not shutil.which('gcc'):
        env_apt_apply(['dkms','build-essential'],call)
    if not deploy_exists(dst):
        with tempfile.TemporaryDirectory(dir=parent) as tmp:
            stage=Path(tmp)/'source'
            shutil.copytree(source,stage,symlinks=True)
            need(dkms_tree_hash(stage)==recipe['sha256'],'DEPLOY_DKMS_SOURCE_CHANGED')
            deploy_rename_new(stage,dst)
    need(dkms_tree_hash(dst)==recipe['sha256'],'DEPLOY_DKMS_SOURCE_CONFLICT')
    print('DKMS / amneziawg /',version,'/ target kernel',kernel,flush=True)
    spec=['-m','amneziawg','-v',version]
    link=target/'var/lib/dkms/amneziawg'/version/'source'
    if deploy_exists(link):
        need(link.is_symlink() and link.resolve()==dst,'DEPLOY_DKMS_SOURCE_CONFLICT')
    else:call(['dkms','add',*spec],timeout=120)
    call(['dkms','install',*spec,'-k',kernel],timeout=1800)
    call(['depmod','-a',kernel],timeout=120)
    call(['modprobe','amneziawg'],timeout=45)
    need(awg_loaded(),'DEPLOY_AWG_MODULE_REQUIRED')


def build_archived_dkms(root,item,call=deploy_command,target=Path('/')):
    """Build one selected archived DKMS source for the live target kernel."""
    need(target==Path('/'),'DEPLOY_DKMS_LIVE_REQUIRED')
    name,version,source=item.get('name'),item.get('version'),item.get('source')
    need(isinstance(name,str) and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._+~_-]{0,100}',name),
         'DEPLOY_DKMS_MODULE_INVALID')
    need(isinstance(version,str) and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._+~_-]{0,100}',version),
         'DEPLOY_DKMS_VERSION_INVALID')
    need(isinstance(source,str) and re.fullmatch(r'/usr/src/[A-Za-z0-9][A-Za-z0-9._+~_-]{0,100}',source),
         'DEPLOY_DKMS_SOURCE_INVALID')
    src=deploy_inside(root,source)
    need(dkms_tree_hash(src)==item.get('sha256'),'DEPLOY_DKMS_SOURCE_CHANGED')
    kernel=os.uname().release
    target_source=deploy_inside(target,source)
    env_safe_config_dir(target_source.parent)
    if deploy_exists(target_source):
        need(dkms_tree_hash(target_source)==item.get('sha256'),'DEPLOY_DKMS_SOURCE_CONFLICT')
    else:
        with tempfile.TemporaryDirectory(dir=target_source.parent) as tmp:
            staged=Path(tmp)/src.name
            shutil.copytree(src,staged,symlinks=True)
            need(dkms_tree_hash(staged)==item.get('sha256'),'DEPLOY_DKMS_SOURCE_CHANGED')
            deploy_rename_new(staged,target_source)
    if not (Path('/lib/modules')/kernel/'build/Makefile').is_file():
        headers='linux-headers-'+kernel
        call(['apt-get','update'],timeout=600)
        preview=call([*APT_RECOVERY_FLAGS,'-s','install',headers],capture=True,timeout=180)
        need(not any(line.startswith(('Remv ','Purg ')) for line in preview.splitlines()),
             'DEPLOY_DKMS_HEADERS_CONFLICT')
        call([*APT_RECOVERY_FLAGS,'-y','install',headers],timeout=1800)
        need((Path('/lib/modules')/kernel/'build/Makefile').is_file(),'DEPLOY_DKMS_HEADERS_MISSING')
    if not shutil.which('dkms') or not shutil.which('make') or not shutil.which('gcc'):
        env_apt_apply(['dkms','build-essential'],call)
    spec=['-m',name,'-v',version]
    link=Path('/var/lib/dkms')/name/version/'source'
    if deploy_exists(link):
        need(link.is_symlink() and link.resolve()==target_source,'DEPLOY_DKMS_SOURCE_CONFLICT')
    else:
        call(['dkms','add',*spec],timeout=120)
    status=call(['dkms','status',*spec,'-k',kernel],capture=True,timeout=30)
    installed=any(re.match(r'^\s*'+re.escape(name)+r'(?:/|,\s*)'+re.escape(version)+
                           r',\s*'+re.escape(kernel)+r',.*:\s*installed',line)
                  for line in status.splitlines())
    if not installed:call(['dkms','install',*spec,'-k',kernel],timeout=1800)
    call(['depmod','-a',kernel],timeout=120)
    modules=item.get('built_modules') or [name]
    loaded=[]
    for module in modules:
        need(isinstance(module,str) and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._+~_-]{0,100}',module),
             'DEPLOY_DKMS_BUILT_MODULE_INVALID')
        need(call(['modinfo','-k',kernel,module],capture=True,timeout=30).strip(),
             'DEPLOY_DKMS_MODULE_METADATA_MISSING / '+module)
        if item.get('required',True):
            call(['modprobe',module],timeout=45)
            need(Path('/sys/module',module).is_dir(),'DEPLOY_DKMS_MODULE_LOAD_FAILED / '+module)
            loaded.append(module)
    return dict(kernel=kernel,registered=True,built=True,installed=True,loaded=loaded,
                autoinstall=bool(item.get('autoinstall')))


def awg_action(call=deploy_command):
    if awg_loaded():return 'loaded'
    for name in ('amneziawg','awg'):
        try:
            if call(['modinfo','-F','filename',name],capture=True,timeout=8).strip():return name
        except Failure:pass
    if (Path('/lib/modules')/os.uname().release/'build/Makefile').is_file():
        try:
            policy=call(['apt-cache','policy','amneziawg-dkms'],capture=True,timeout=15)
            if re.search(r'^\s*Candidate:\s+[0-9]',policy,re.M):return 'amneziawg-dkms'
        except Failure:pass
    return ''


def prepare_awg(action,call):
    if awg_loaded():return
    try:
        if action=='amneziawg-dkms':
            env_apt_apply([action],call)
            action='amneziawg'
        need(action in ('amneziawg','awg'),'DEPLOY_AWG_MODULE_REQUIRED')
        if not awg_loaded():call(['modprobe',action],timeout=45)
        need(awg_loaded(),'DEPLOY_AWG_MODULE_REQUIRED')
    except Failure as exc:raise Failure('DEPLOY_AWG_SETUP_FAILED / '+str(exc)) from None


def portable_caps(caps,mode,points,awg=False,planned=False):
    if not isinstance(caps,list):raise Failure('DEPLOY_CONTAINER_HOST_OPTION_UNSUPPORTED / CapAdd')
    need(isinstance(points,dict),'DEPLOY_CONTAINER_MOUNTS_INVALID')
    result=[]
    for cap in caps:
        name=cap.upper().removeprefix('CAP_') if isinstance(cap,str) else ''
        if name=='SYS_MODULE' and mode=='bridge' and awg and any(isinstance(m,dict) and m.get('Source')=='/lib/modules' for m in points.values()):
            need(planned or awg_loaded(),'DEPLOY_AWG_MODULE_REQUIRED')
            continue
        need(name in ('NET_ADMIN','NET_RAW','NET_BIND_SERVICE','IPC_LOCK'),'DEPLOY_CONTAINER_HOST_OPTION_UNSUPPORTED / CapAdd.'+(name if re.fullmatch('[A-Z_]{1,40}',name) else 'unknown'))
        result.append(cap)
    return result


def awg_portable_profile(name,host,points,mode):
    # The kernel module is provided by the target. Neither privileged mode
    # nor a disabled container label belongs in the resulting Engine request.
    if mode!='bridge' or not re.fullmatch(r'amnezia-awg[0-9]*',name):return False
    mount=points.get('/lib/modules')
    if not isinstance(mount,dict) or mount.get('Type')!='bind' or mount.get('Source')!='/lib/modules':return False
    caps={c.upper().removeprefix('CAP_') for c in host.get('CapAdd') or [] if isinstance(c,str)}
    return caps=={'NET_ADMIN','SYS_MODULE'} and not host.get('CapDrop') and host.get('Privileged') is True


def docker_option_names(value):
    # Only field names are exposed. No option values, argv or environment.
    return ', '.join(x for x in value.split(', ')[:8] if re.fullmatch(r'[A-Za-z0-9._-]{1,80}',x))


def env_container_spec(root,ident,name,inventory,items,planned=False):
    config,host=env_container_config(root,ident)
    diff=env_overlay_diff(root,ident)
    need(config.get('Name')=='/'+name and isinstance(config.get('Config'),dict),'DEPLOY_CONTAINER_CONFIG_INVALID')
    cfg=config['Config'];image=cfg.get('Image');image_id=config.get('Image')
    need(isinstance(image,str) and bool(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_./:@-]{0,255}',image)) and isinstance(image_id,str) and ENV_IMAGE_ID.fullmatch(image_id),'DEPLOY_CONTAINER_IMAGE_UNSUPPORTED')
    if env_overlay_has_changes(diff):env_overlay_recipe(root,ident,image_id)
    need(all(k in ENV_DOCKER_CONFIG or not v for k,v in cfg.items()),'DEPLOY_CONTAINER_CONFIG_UNSUPPORTED')
    try:mode,endpoints,profiles=env_network_recipe(config,host,inventory)
    except (ValueError,TypeError,KeyError,AttributeError):raise Failure('DEPLOY_CONTAINER_NETWORK_METADATA_INVALID') from None
    caps=host.get('CapAdd') or [];devices=host.get('Devices') or []
    # A validated user-defined bridge is also a bridge for capability handling.
    cap_mode='bridge' if profiles and all(not p.get('dynamic') for p in profiles) else mode
    caps=portable_caps(caps,cap_mode,config.get('MountPoints') or {},name.startswith('amnezia-awg'),planned)
    need(isinstance(devices,list) and all(isinstance(x,dict) and set(x)<={'PathOnHost','PathInContainer','CgroupPermissions'} and x.get('PathOnHost')==x.get('PathInContainer')=='/dev/net/tun' and isinstance(x.get('CgroupPermissions'),str) and bool(x['CgroupPermissions']) and set(x['CgroupPermissions'])<=set('rwm') for x in devices),'DEPLOY_CONTAINER_HOST_OPTION_UNSUPPORTED / Devices')
    sysctls=host.get('Sysctls') or {}
    need(isinstance(sysctls,dict) and (not sysctls or mode not in ('host','none') and all(k in ('net.ipv4.conf.all.src_valid_mark','net.ipv4.ip_forward','net.ipv6.conf.all.disable_ipv6','net.ipv6.conf.all.forwarding','net.ipv6.conf.default.disable_ipv6','net.ipv6.conf.default.forwarding','net.ipv4.conf.all.route_localnet') and v in ('0','1') for k,v in sysctls.items())),'DEPLOY_CONTAINER_HOST_OPTION_UNSUPPORTED / Sysctls')
    adapted=awg_portable_profile(name,host,config.get('MountPoints') or {},cap_mode)
    blocked=[]
    for k,v in host.items():
        if k=='Sysctls':continue
        if k in ENV_DOCKER_HOST or k in ('Binds','Mounts','CapAdd','Devices','NetworkMode'):continue
        if k in ENV_DOCKER_DEFAULT and v in ENV_DOCKER_DEFAULT[k]:continue
        if adapted and (k=='Privileged' or (k=='SecurityOpt' and v==['label=disable'])):continue
        if v:blocked.append(k if re.fullmatch(r'[A-Za-z0-9._-]{1,80}',k) else 'unknown')
    if blocked:raise Failure('DEPLOY_CONTAINER_HOST_OPTION_UNSUPPORTED / '+', '.join(sorted(blocked)[:8]))
    need(not host.get('AutoRemove'),'DEPLOY_CONTAINER_AUTOREMOVE_UNSUPPORTED')
    log=host.get('LogConfig') or {}
    need(isinstance(log,dict) and log.get('Type','json-file') in ('','json-file','local','none') and set(log.get('Config') or {})<= {'max-size','max-file','compress'},'DEPLOY_CONTAINER_LOG_DRIVER_UNSUPPORTED')
    # The archived mounts are reconstructed from resolved MountPoints, not by
    # passing arbitrary HostConfig.Binds or daemon paths back to Docker.
    volumes={v.get('name'):v for v in inventory.get('docker',{}).get('volumes',[]) if isinstance(v,dict)}
    points=config.get('MountPoints') or {};need(isinstance(points,dict),'DEPLOY_CONTAINER_MOUNTS_INVALID')
    mounts=[];volume_names=[];depends=set();destinations=set()
    for dest,m in sorted(points.items()):
        need(isinstance(m,dict) and isinstance(dest,str) and dest.startswith('/') and dest!='/' and all(x not in ('','.','..') for x in dest.split('/')[1:]) and m.get('Destination',dest)==dest,'DEPLOY_CONTAINER_MOUNT_INVALID')
        mount_mode=m.get('Mode')
        if mount_mode is None:mount_mode=''
        need(m.get('Propagation','') in ('','rprivate','private') and isinstance(mount_mode,str) and set(mount_mode.split(','))<= {'','ro','rw','rprivate','private'},'DEPLOY_CONTAINER_MOUNT_OPTION_UNSUPPORTED')
        need(type(m.get('RW')) is bool or (adapted and dest=='/lib/modules' and 'RW' not in m),'DEPLOY_CONTAINER_MOUNT_INVALID')
        typ=m.get('Type');spec=m.get('Spec') or {}
        need(isinstance(spec,dict) and not spec.get('Consistency') and not spec.get('BindOptions') and not spec.get('TmpfsOptions') and not spec.get('ImageOptions'),'DEPLOY_CONTAINER_MOUNT_OPTION_UNSUPPORTED')
        if typ=='volume':
            source=m.get('Name');v=volumes.get(source,{}) if isinstance(source,str) else {}
            need(isinstance(source,str) and DEPLOY_NAME.fullmatch(source) and v.get('driver')=='local' and m.get('Driver','local')=='local' and v.get('mountpoint')=='/var/lib/docker/volumes/'+source+'/_data' and m.get('Source')==v['mountpoint'],'DEPLOY_CONTAINER_VOLUME_UNSUPPORTED')
            opts=spec.get('VolumeOptions') or {};need(isinstance(opts,dict) and set(opts)<= {'NoCopy'},'DEPLOY_CONTAINER_VOLUME_OPTION_UNSUPPORTED')
            need(deploy_inside(root,v['mountpoint']).is_dir(),'DEPLOY_CONTAINER_VOLUME_DATA_MISSING');volume_names.append(source)
            mount={'Type':'volume','Source':source,'Target':dest,'ReadOnly':not m['RW'],'VolumeOptions':{'NoCopy':True}}
        elif typ=='bind':
            source=m.get('Source');need(isinstance(source,str) and not spec.get('VolumeOptions'),'DEPLOY_CONTAINER_BIND_INVALID')
            if source.rstrip('/')=='/lib/modules':
                need(dest=='/lib/modules' and mode!='host','DEPLOY_CONTAINER_BIND_INVALID')
                mounts.append({'Type':'bind','Source':env_host_modules(),'Target':dest,'ReadOnly':True})
                destinations.add(dest);continue
            source=env_app_bind(root,source)
            source=recovery_bind(root,source)
            need(deploy_inside(root,source).exists(),'DEPLOY_BIND_SOURCE_MISSING')
            owner=next((x for x in items if x['kind'] in ('data','merge') and x['state'] in ('ready','restored') and (source==x['name'] or source.startswith(x['name']+'/'))),None)
            need(owner,'DEPLOY_CONTAINER_BIND_NOT_PORTABLE');depends.add(owner['id'])
            mount={'Type':'bind','Source':source,'Target':dest,'ReadOnly':not m['RW']}
        else:raise Failure('DEPLOY_CONTAINER_MOUNT_TYPE_UNSUPPORTED')
        destinations.add(dest);mounts.append(mount)
    need(set(cfg.get('Volumes') or {})<=destinations,'DEPLOY_CONTAINER_ANONYMOUS_VOLUME_UNSUPPORTED')
    # Explicit bind/mount declarations must correspond to resolved destinations.
    for bind in host.get('Binds') or []:
        need(isinstance(bind,str) and len(bind.split(':')) in (2,3) and bind.split(':')[1] in destinations,'DEPLOY_CONTAINER_MOUNT_UNRESOLVED')
    for mount in host.get('Mounts') or []:
        need(isinstance(mount,dict) and mount.get('Target') in destinations,'DEPLOY_CONTAINER_MOUNT_UNRESOLVED')
    body={k:v for k,v in cfg.items() if k in ENV_DOCKER_CONFIG}
    if body.get('Hostname')==ident[:12]:body.pop('Hostname')
    # Pin the verified local image ID, not a mutable tag, for actual creation.
    body['Image']=image_id
    body['HostConfig']={k:v for k,v in host.items() if k in ENV_DOCKER_HOST and v is not None}
    need(mode!='host' or not caps and not devices,'DEPLOY_CONTAINER_HOST_NETWORK_PRIVILEGES_UNSUPPORTED')
    body['HostConfig'].update(NetworkMode=mode,Mounts=mounts)
    if endpoints:body['NetworkingConfig']={'EndpointsConfig':endpoints}
    if sysctls:body['HostConfig']['Sysctls']=sysctls
    if adapted:
        need(len(caps)==1 and caps[0].upper().removeprefix('CAP_')=='NET_ADMIN','DEPLOY_CONTAINER_HOST_OPTION_UNSUPPORTED / CapAdd')
        caps=['NET_ADMIN']
        body['HostConfig']['Privileged']=False
    if caps:body['HostConfig']['CapAdd']=caps
    if devices:body['HostConfig']['Devices']=devices
    for key in ('IpcMode','CgroupnsMode','Runtime'):
        if host.get(key):body['HostConfig'][key]=host[key]
    return body,image,image_id,sorted(set(volume_names)),sorted(depends)


def env_existing_containers(items,call):
    try:
        names=set(call(['docker','--host','unix:///var/run/docker.sock','ps','-a','--format','{{.Names}}'],capture=True,timeout=10).splitlines())
    except Failure:return  # Docker may be installed by the dependency stage.
    for item in items:
        if item['state']=='ready' and item['name'] in names:
            item.update(state='TARGET_EXISTS',default_select=False)


def env_standalone_items(root,inventory,data_items,completed):
    docker=inventory.get('docker',{});rows=docker.get('containers',[]) if isinstance(docker,dict) else [];result=[]
    if not isinstance(rows,list):return result
    by_name={}
    try:base=deploy_inside(root,'/var/lib/docker/containers')
    except Failure:base=None
    if base and base.is_dir():
        for p in sorted(base.iterdir()):
            if not ENV_CONTAINER_ID.fullmatch(p.name) or p.is_symlink() or not p.is_dir():continue
            try:
                c,_=env_container_config(root,p.name);name=c.get('Name')
                if isinstance(name,str):by_name.setdefault(name,[]).append(p.name)
            except (Failure,OSError,ValueError,TypeError):continue
    for row in rows[:128]:
        if not isinstance(row,dict) or row.get('compose_project'):continue
        name=row.get('name')
        if not isinstance(name,str) or not DEPLOY_NAME.fullmatch(name):continue
        ident=deploy_item_id('container',name);matches=by_name.get('/'+name,[])
        item={'id':ident,'kind':'container','name':name,'state':'ready','depends':[]}
        if isinstance(row.get('status'),str):
            item['source_running']=row['status'].startswith('Up ')
            if not item['source_running']:item['default_select']=False
        try:
            need(len(matches)==1,'DEPLOY_CONTAINER_METADATA_MISSING_OR_AMBIGUOUS')
            source_cfg,source_host=env_container_config(root,matches[0]);source_mode=source_host.get('NetworkMode') or 'default'
            if isinstance(source_mode,str) and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}',source_mode):item['network_mode']=source_mode
            points=source_cfg.get('MountPoints') or {}
            if isinstance(points,dict):
                item['bind_paths']=[m['Source'] for m in points.values() if isinstance(m,dict) and m.get('Type')=='bind' and isinstance(m.get('Source'),str)]
            if name.startswith('amnezia-awg') and source_mode not in ('host','none') and any(isinstance(c,str) and c.upper().removeprefix('CAP_')=='SYS_MODULE' for c in source_host.get('CapAdd') or []):
                action=awg_action()
                if not action:
                    recipe=archived_awg(root,inventory)
                    if recipe:
                        action='archive-dkms'
                        item['dkms_recipe']=recipe
                need(action,'DEPLOY_AWG_MODULE_REQUIRED')
                item.update(awg_action=action,default_select=False,network_review=True)
            body,_,_,volumes,depends=env_container_spec(root,matches[0],name,inventory,data_items,planned=bool(item.get('awg_action')))
            if any(isinstance(c,str) and c.upper().removeprefix('CAP_')=='SYS_MODULE' for c in source_host.get('CapAdd') or []):item['target_module']=True
            if body['HostConfig'].get('Privileged') is False:item.update(awg_adapted=True,default_select=False,network_review=True)
            item['resolved_binds']=[m['Source'] for m in body['HostConfig']['Mounts'] if m['Type']=='bind' and m['Target']!='/lib/modules' and m['Source'] not in item.get('bind_paths',[])]
            status=row.get('status','');need(isinstance(status,str) and (status.startswith(('Up ','Exited ','Created')) or status=='Created') and '(Paused)' not in status and '(Restarting)' not in status,'DEPLOY_CONTAINER_STATE_UNSUPPORTED')
            item.update(source_id=matches[0],depends=depends,volumes=volumes,start=status.startswith('Up '),image_mode='overlay-rebuild' if env_overlay_has_changes(env_overlay_diff(root,matches[0])) else 'exact-image')
            cfg,host=env_container_config(root,matches[0]);mode,endpoints,profiles=env_network_recipe(cfg,host,inventory)
            item.update(network_mode=mode,network_reconstructed=any(p['legacy'] for p in profiles),network_profiles=profiles,network_endpoints=endpoints)
            if any(p.get('options_missing') for p in profiles):item.update(network_defaults=True,network_review=True)
            if item.get('bind_paths'):item['default_select']=False
            if mode=='host' or profiles or body['HostConfig'].get('Sysctls') or body['HostConfig'].get('CapAdd') or body['HostConfig'].get('Devices'):item.update(default_select=False,host_access_review=True)
            if ident in completed:item['state']='restored'
        except (Failure,OSError,ValueError,TypeError,KeyError) as exc:
            item['state']=str(exc).split(' / ')[0] if isinstance(exc,Failure) else 'DEPLOY_CONTAINER_METADATA_INVALID'
            option=str(exc).partition(' / ')[2]
            if item['state']=='DEPLOY_CONTAINER_HOST_OPTION_UNSUPPORTED':
                item['host_option']=docker_option_names(option) or 'unknown'
        result.append(item)
    counts={}
    for item in result:
        if item['state']=='ready':
            for v in item.get('volumes',[]):counts[v]=counts.get(v,0)+1
    for item in result:
        if item['state']=='ready' and any(counts[v]>1 for v in item.get('volumes',[])):item['state']='DEPLOY_CONTAINER_SHARED_VOLUME_REVIEW'
    return result


def env_docker_create(name,body):
    # Use the local Engine API for vector entrypoints, commands and environment;
    # never place archived secrets on a command line or in an operation log.
    import http.client
    class Local(http.client.HTTPConnection):
        def connect(self):
            self.sock=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);self.sock.settimeout(self.timeout);self.sock.connect('/var/run/docker.sock')
    need(DEPLOY_NAME.fullmatch(name),'DEPLOY_CONTAINER_NAME_INVALID')
    conn=Local('localhost',timeout=120)
    try:
        raw=json.dumps(body,ensure_ascii=True,separators=(',',':')).encode();need(len(raw)<=4*1024*1024,'DEPLOY_CONTAINER_CONFIG_TOO_LARGE')
        conn.request('POST','/containers/create?name='+urllib.parse.quote(name,safe=''),body=raw,headers={'Content-Type':'application/json'})
        reply=conn.getresponse();data=reply.read(1024*1024+1)
        need(reply.status==201 and len(data)<=1024*1024,'DEPLOY_DOCKER_CREATE_FAILED / HTTP '+str(reply.status))
        ident=json.loads(data).get('Id');need(isinstance(ident,str) and ENV_CONTAINER_ID.fullmatch(ident),'DEPLOY_DOCKER_CREATE_RESPONSE_INVALID');return ident
    except (OSError,http.client.HTTPException,ValueError):raise Failure('DEPLOY_DOCKER_CREATE_UNAVAILABLE') from None
    finally:conn.close()


def awg_interface_status(container,docker,call):
    # Use host tools in the network namespace. A running entrypoint alone
    # does not prove that the tunnel is up. Do not query keys or peers.
    deadline=time.monotonic()+30
    while True:
        state=docker('inspect','--format','{{.State.Status}} {{.State.Pid}} {{.HostConfig.Privileged}}',container,capture=True,timeout=10).split()
        need(len(state)==3 and state[0]=='running' and state[2]=='false' and re.fullmatch('[1-9][0-9]*',state[1]),'DEPLOY_AWG_RUNTIME_FAILED')
        try:
            links=json.loads(call(['nsenter','--target',state[1],'--net','--','ip','-j','-d','link','show'],capture=True,timeout=5))
            if not isinstance(links,list):return 'unverified'
            for link in links:
                if isinstance(link,dict) and (link.get('linkinfo') or {}).get('info_kind') in ('amneziawg','awg') and 'UP' in (link.get('flags') or []):
                    return 'up'
        except (Failure,ValueError,TypeError,AttributeError):return 'unverified'
        if time.monotonic()>=deadline:return 'not-up'
        time.sleep(2)


def env_container_restore(root,item,inventory,roots,target,call=deploy_command,create=env_docker_create):
    name=item['name'];ident=item['source_id']
    def docker(*args,**kwargs):return call(['docker','--host','unix:///var/run/docker.sock',*args],**kwargs)
    existing=docker('ps','-a','--format','{{.Names}}',capture=True,timeout=30).splitlines();need(name not in existing,'DEPLOY_CONTAINER_EXISTS')
    if item.get('awg_action')=='archive-dkms':
        if not awg_loaded():
            try:build_archived_awg(root,inventory,item.get('dkms_recipe'),call,target)
            except (OSError,Failure,ValueError) as exc:raise Failure('DEPLOY_AWG_SETUP_FAILED / '+str(exc)) from None
    elif item.get('awg_action'):prepare_awg(item['awg_action'],call)
    data_items=[{'kind':'data','name':'/'+str(x.relative_to(target)),'id':'restored','state':'restored'} for x in roots]
    body,image,image_id,volumes,_=env_container_spec(root,ident,name,inventory,data_items)
    cfg,host=env_container_config(root,ident);mode,endpoints,profiles=env_network_recipe(cfg,host,inventory)
    for m in body['HostConfig']['Mounts']:
        if m['Type']=='bind':
            if m['Target']=='/lib/modules' and m['ReadOnly'] and m['Source'] in ('/lib/modules','/usr/lib/modules'):
                need(m['Source']==env_host_modules(),'DEPLOY_TARGET_MODULES_MISSING')
            else:deploy_path_in_roots(m['Source'],roots,target)
    present=set(docker('volume','ls','--format','{{.Name}}',capture=True,timeout=30).splitlines());need(not present.intersection(volumes),'DEPLOY_TARGET_VOLUME_EXISTS')
    for dev in body['HostConfig'].get('Devices',[]):
        st=Path(dev['PathOnHost']).stat();need(stat.S_ISCHR(st.st_mode) and (os.major(st.st_rdev),os.minor(st.st_rdev))==(10,200),'DEPLOY_CONTAINER_TUN_UNAVAILABLE')
    rebuilt=False;layer_report=None
    if env_overlay_has_changes(env_overlay_diff(root,ident)):
        body['Image'],layer_report=env_restore_overlay_image(root,ident,image_id,docker);rebuilt=True
    else:
        try:found=docker('image','inspect','--format','{{.Id}}',image,capture=True,timeout=30).strip()
        except Failure:
            docker('pull',image,timeout=1800);found=docker('image','inspect','--format','{{.Id}}',image,capture=True,timeout=30).strip()
        need(found==image_id,'DEPLOY_CONTAINER_IMAGE_VERSION_CHANGED')
    adapted=body['HostConfig'].get('Privileged') is False
    need(adapted==bool(item.get('awg_adapted')),'DEPLOY_AWG_PROFILE_CHANGED')
    if adapted:print('AWG / host module / NET_ADMIN / read-only modules / privileged=false',flush=True)
    tunnel=None
    token=uuid.uuid4().hex;created=[];container=None;networks_created=[]
    def owned(v):return docker('volume','inspect','--format','{{index .Labels "com.routerforge.recovery"}}',v,capture=True,timeout=30).strip()==token
    try:
        networks_created=env_network_ensure(profiles,docker,call)
        for v in volumes:
            docker('volume','create','--label','com.routerforge.recovery='+token,v,capture=True,timeout=30)
            need(owned(v),'DEPLOY_TARGET_VOLUME_EXISTS');created.append(v)
            location='/var/lib/docker/volumes/'+v+'/_data'
            need(docker('volume','inspect','--format','{{.Mountpoint}}',v,capture=True,timeout=30).strip()==location,'DEPLOY_TARGET_VOLUME_LOCATION_UNSUPPORTED')
            dst=deploy_inside(target,location);need(dst.is_dir() and not any(dst.iterdir()),'DEPLOY_TARGET_VOLUME_NOT_EMPTY')
            deploy_rsync(deploy_inside(root,location),dst,call);deploy_sqlite(root,inventory,location,dst)
        container=create(name,body)
        if item['start']:
            docker('start',container,capture=True,timeout=120)
            deadline=time.monotonic()+180
            while True:
                state=docker('inspect','--format','{{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}',container,capture=True,timeout=30).strip()
                if docker_health_line(state)=='ready':break
                need(docker_health_line(state)=='waiting' and time.monotonic()<deadline,'DEPLOY_CONTAINER_NOT_RUNNING_OR_HEALTHY');time.sleep(2)
        else:need(docker('inspect','--format','{{.State.Status}}',container,capture=True,timeout=30).strip()=='created','DEPLOY_CONTAINER_STATE_VERIFY_FAILED')
        env_network_verify(container,mode,endpoints,docker)
        if adapted and item['start']:
            tunnel=awg_interface_status(container,docker,call)
            print('AWG / interface /',tunnel,flush=True)
    except Exception:
        if container:
            try:docker('rm','-f',container,capture=True,timeout=60)
            except Failure:print('WARNING: DEPLOY_CONTAINER_CLEANUP_FAILED',flush=True)
        for v in created:
            try:
                if owned(v):docker('volume','rm',v,capture=True,timeout=60)
            except Failure:print('WARNING: DEPLOY_VOLUME_CLEANUP_FAILED / '+v,flush=True)
        env_network_cleanup(networks_created,docker)
        raise
    result={'running':bool(item['start']),'volumes':len(volumes),'image_verified':True,'image_rebuilt':rebuilt,'network_mode':mode,'network_reconstructed':any(p['legacy'] for p in profiles)}
    if adapted:result.update(awg_adapted=True,awg_interface=tunnel)
    if any(p.get('options_missing') for p in profiles):result['network_defaults']=True
    if rebuilt:result.update(source_image_id=image_id,target_image_id=body['Image'],layer_report=layer_report)
    return result


# W4.16B: reconstruct Docker image changesets from a verified staged overlay2
# filesystem. Never install Docker's private metadata into the target daemon.
# The rebuilt image has its own identity: serialized layer DiffIDs can change.
def env_overlay_diff(root,ident):
    need(isinstance(ident,str) and ENV_CONTAINER_ID.fullmatch(ident),'DEPLOY_CONTAINER_ID_INVALID')
    try:
        mount=deploy_read(root,'/var/lib/docker/image/overlay2/layerdb/mounts/'+ident+'/mount-id',256).strip()
        need(bool(ENV_CONTAINER_ID.fullmatch(mount)),'DEPLOY_CONTAINER_WRITABLE_LAYER_UNKNOWN')
        diff=deploy_inside(root,'/var/lib/docker/overlay2/'+mount+'/diff')
        need(diff.is_dir(),'DEPLOY_CONTAINER_WRITABLE_LAYER_UNKNOWN')
    except (Failure,OSError):raise Failure('DEPLOY_CONTAINER_WRITABLE_LAYER_UNKNOWN') from None
    return diff


def env_overlay_has_changes(diff):
    return any(diff.iterdir()) or any(k.startswith(('trusted.overlay.','user.overlay.')) for k in os.listxattr(diff,follow_symlinks=False))


def env_overlay_recipe(root,ident,image_id):
    import platform
    need(isinstance(image_id,str) and ENV_IMAGE_ID.fullmatch(image_id),'DEPLOY_CONTAINER_IMAGE_UNSUPPORTED')
    diff=env_overlay_diff(root,ident)
    store='/var/lib/docker/image/overlay2/'
    try:
        cfg=deploy_inside(root,store+'imagedb/content/sha256/'+image_id[7:])
        need(cfg.is_file() and cfg.stat().st_size<=4*1024*1024,'DEPLOY_CONTAINER_IMAGE_METADATA_MISSING')
        raw=cfg.read_bytes();need('sha256:'+hashlib.sha256(raw).hexdigest()==image_id,'DEPLOY_CONTAINER_IMAGE_METADATA_DIGEST')
        config=json.loads(raw,object_pairs_hook=unique_pairs)
        need(isinstance(config,dict) and config.get('os')=='linux','DEPLOY_CONTAINER_IMAGE_OS_UNSUPPORTED')
        arch={'x86_64':'amd64','aarch64':'arm64','armv7l':'arm','i686':'386','ppc64le':'ppc64le','s390x':'s390x'}.get(platform.machine())
        need(arch and config.get('architecture')==arch,'DEPLOY_CONTAINER_IMAGE_ARCH_UNSUPPORTED')
        rootfs=config.get('rootfs');need(isinstance(rootfs,dict) and rootfs.get('type')=='layers','DEPLOY_CONTAINER_IMAGE_ROOTFS_INVALID')
        ids=rootfs.get('diff_ids');need(isinstance(ids,list) and len(ids)<=127 and all(isinstance(x,str) and ENV_IMAGE_ID.fullmatch(x) for x in ids),'DEPLOY_CONTAINER_IMAGE_ROOTFS_INVALID')
        layers=[];parent=None
        for digest in ids:
            chain=digest if parent is None else 'sha256:'+hashlib.sha256((parent+' '+digest).encode('ascii')).hexdigest()
            db=store+'layerdb/sha256/'+chain[7:]+'/'
            need(deploy_read(root,db+'diff',256).strip()==digest,'DEPLOY_CONTAINER_LAYER_CHAIN_INVALID')
            if parent is not None:need(deploy_read(root,db+'parent',256).strip()==parent,'DEPLOY_CONTAINER_LAYER_CHAIN_INVALID')
            cache=deploy_read(root,db+'cache-id',256).strip()
            need(bool(ENV_CONTAINER_ID.fullmatch(cache)),'DEPLOY_CONTAINER_LAYER_CHAIN_INVALID')
            p=deploy_inside(root,'/var/lib/docker/overlay2/'+cache+'/diff')
            need(p.is_dir() and p not in layers and p!=diff,'DEPLOY_CONTAINER_LAYER_DATA_MISSING');layers.append(p);parent=chain
        mountdb=store+'layerdb/mounts/'+ident+'/'
        if parent is not None:need(deploy_read(root,mountdb+'parent',256).strip()==parent,'DEPLOY_CONTAINER_LAYER_CHAIN_INVALID')
        history=config.get('history')
        need(history is None or isinstance(history,list) and all(isinstance(x,dict) for x in history) and sum(not x.get('empty_layer',False) for x in history)==len(ids),'DEPLOY_CONTAINER_IMAGE_HISTORY_INVALID')
        return config,layers+[diff]
    except FileNotFoundError:raise Failure('DEPLOY_CONTAINER_LAYER_DATA_MISSING') from None
    except (ValueError,TypeError,KeyError,UnicodeError):raise Failure('DEPLOY_CONTAINER_IMAGE_METADATA_INVALID') from None


def env_layer_tar(source,output):
    """OverlayFS diff -> OCI tar changeset. Whiteouts and opaque dirs are
    translated, not copied as host devices. Never dereference a source link.
    Unsupported overlay redirect/metacopy metadata fails rather than silently
    producing a wrong image. Preserve numeric ids, mode, links and PAX xattrs.
    """
    import tarfile
    need(source.is_dir() and source.resolve()==source,'DEPLOY_CONTAINER_LAYER_DATA_MISSING')
    device=source.stat().st_dev
    counters={'entries':0,'whiteouts':0,'opaque_dirs':0}
    def white(tar,name,st):
        ti=tarfile.TarInfo(name);ti.uid=st.st_uid;ti.gid=st.st_gid;ti.mode=0;ti.mtime=st.st_mtime
        tar.addfile(ti);counters['whiteouts']+=1
    def attrs(path):
        values={};opaque=False;whiteout=False
        for key in os.listxattr(path,follow_symlinks=False):
            value=os.getxattr(path,key,follow_symlinks=False)
            if key.startswith(('trusted.overlay.','user.overlay.')):
                field=key.split('.',2)[2]
                if field=='opaque':
                    need(value in (b'y',b'x'),'DEPLOY_CONTAINER_OVERLAY_METADATA_UNSUPPORTED');opaque=opaque or value==b'y'
                elif field=='whiteout':whiteout=True
                elif field in ('origin','impure','nlink','upper','uuid'):pass
                else:raise Failure('DEPLOY_CONTAINER_OVERLAY_METADATA_UNSUPPORTED / '+field)
            else:values['SCHILY.xattr.'+key]=value.decode('utf-8','surrogateescape')
        return values,opaque,whiteout
    with tarfile.open(output,'w',format=tarfile.PAX_FORMAT,dereference=False) as tar:
        def visit(p,name):
            st=p.lstat();need(st.st_dev==device,'DEPLOY_CONTAINER_LAYER_MOUNT_UNSUPPORTED')
            need(p==source or not p.name.startswith('.wh.'),'DEPLOY_CONTAINER_LAYER_RESERVED_NAME')
            counters['entries']+=1;need(counters['entries']<=2000000,'DEPLOY_CONTAINER_LAYER_TOO_MANY_ENTRIES')
            pax,opaque,xwhite=attrs(p)
            iswhite=stat.S_ISCHR(st.st_mode) and os.major(st.st_rdev)==0 and os.minor(st.st_rdev)==0 or xwhite
            if iswhite:
                need(p!=source and not opaque and (not xwhite or stat.S_ISREG(st.st_mode) and st.st_size==0),'DEPLOY_CONTAINER_WHITEOUT_INVALID')
                parent,_,leaf=name.rpartition('/');white(tar,(parent+'/' if parent else '')+'.wh.'+leaf,st);return
            need(not opaque or stat.S_ISDIR(st.st_mode),'DEPLOY_CONTAINER_OVERLAY_METADATA_UNSUPPORTED')
            ti=tar.gettarinfo(str(p),arcname=name);need(ti is not None,'DEPLOY_CONTAINER_LAYER_SPECIAL_FILE_UNSUPPORTED')
            ti.uname=ti.gname='';ti.pax_headers.update(pax)
            if ti.isreg():
                need(shutil.disk_usage(output.parent).free>ti.size+16*1024*1024,'DEPLOY_CONTAINER_IMAGE_SPACE')
                fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
                with os.fdopen(fd,'rb') as f:
                    opened=os.fstat(f.fileno());need((opened.st_dev,opened.st_ino,opened.st_size)==(st.st_dev,st.st_ino,st.st_size),'DEPLOY_CONTAINER_LAYER_CHANGED')
                    tar.addfile(ti,f)
            else:tar.addfile(ti)
            if stat.S_ISDIR(st.st_mode):
                if opaque:
                    white(tar,('' if name=='.' else name+'/')+'.wh..wh..opq',st);counters['opaque_dirs']+=1
                for child in sorted(p.iterdir()):visit(child,child.name if name=='.' else name+'/'+child.name)
        visit(source,'.')
    return counters


def env_image_archive(recipe,output,tag):
    import tarfile
    import io
    need(isinstance(tag,str) and re.fullmatch(r'routerforge-recovery:[a-f0-9]{32}',tag),'DEPLOY_CONTAINER_REBUILT_TAG_INVALID')
    config,layers=recipe
    config=dict(config);config.pop('parent',None);config.pop('Parent',None)
    history=config.get('history')
    if history is None:history=[{'created_by':'RouterForge recovered base layer'} for _ in layers[:-1]]
    config['history']=list(history)+[{'created_by':'RouterForge recovered container writable layer'}]
    diffs=[];names=[];total={'entries':0,'whiteouts':0,'opaque_dirs':0}
    def add_bytes(tar,name,data):
        ti=tarfile.TarInfo(name);ti.size=len(data);ti.mode=0o600;tar.addfile(ti,io.BytesIO(data))
    with tarfile.open(output,'w',format=tarfile.PAX_FORMAT) as outer:
        for i,source in enumerate(layers):
            with tempfile.TemporaryDirectory(prefix='layer-',dir=output.parent) as tmp:
                path=Path(tmp)/'layer.tar';stats=env_layer_tar(source,path)
                h=hashlib.sha256()
                with path.open('rb') as f:
                    for block in iter(lambda:f.read(1024*1024),b''):h.update(block)
                diffs.append('sha256:'+h.hexdigest());name='layers/'+str(i)+'/layer.tar';names.append(name)
                need(shutil.disk_usage(output.parent).free>path.stat().st_size+16*1024*1024,'DEPLOY_CONTAINER_IMAGE_SPACE')
                outer.add(path,arcname=name,recursive=False)
                for key in total:total[key]+=stats[key]
        config['rootfs']={'type':'layers','diff_ids':diffs}
        raw=json.dumps(config,sort_keys=True,ensure_ascii=True,separators=(',',':')).encode('utf-8')
        digest=hashlib.sha256(raw).hexdigest();name=digest+'.json'
        add_bytes(outer,name,raw)
        # A unique recovery tag is independent of the daemon image store's ID semantics.
        add_bytes(outer,'manifest.json',json.dumps([{'Config':name,'RepoTags':[tag],'Layers':names}],separators=(',',':')).encode())
    total['diff_ids']=diffs
    return 'sha256:'+digest,total


def env_load_rebuilt_image(recipe,archive,docker):
    # Classic Docker returns the config digest as Id; the containerd store
    # can return a manifest digest instead. Do not look up a config digest as
    # an image reference. Load under an unused, private recovery tag and
    # verify the actual image's complete ordered uncompressed layer digests.
    tag='routerforge-recovery:'+uuid.uuid4().hex
    existing=docker('image','ls','--format','{{.Repository}}:{{.Tag}}',capture=True,timeout=30).splitlines()
    need(tag not in existing,'DEPLOY_CONTAINER_REBUILT_TAG_EXISTS')
    config_digest,stats=env_image_archive(recipe,archive,tag)
    expected=stats.pop('diff_ids')
    print('DEPLOY / REBUILD IMAGE / layers='+str(len(expected))+' / whiteouts='+str(stats['whiteouts']),flush=True)
    docker('image','load','-i',str(archive),capture=True,timeout=3600)
    try:
        result=json.loads(docker('image','inspect','--format','{{json .}}',tag,capture=True,timeout=30))
    except (ValueError,TypeError):raise Failure('DEPLOY_CONTAINER_REBUILT_IMAGE_VERIFY_FAILED') from None
    need(isinstance(result,dict),'DEPLOY_CONTAINER_REBUILT_IMAGE_VERIFY_FAILED')
    actual=result.get('Id');fs=result.get('RootFS');tags=result.get('RepoTags')
    need(isinstance(actual,str) and ENV_IMAGE_ID.fullmatch(actual) and isinstance(tags,list) and tag in tags,'DEPLOY_CONTAINER_REBUILT_IMAGE_VERIFY_FAILED')
    need(isinstance(fs,dict) and fs.get('Type')=='layers' and fs.get('Layers')==expected,'DEPLOY_CONTAINER_REBUILT_LAYER_DIGEST_MISMATCH')
    need(result.get('Os')==recipe[0].get('os') and result.get('Architecture')==recipe[0].get('architecture'),'DEPLOY_CONTAINER_REBUILT_PLATFORM_MISMATCH')
    # Keep the new tag for reference and later recovery diagnostics. It does
    # not replace a source tag. The container is created using the daemon ID.
    stats.update(config_digest=config_digest,image_tag=tag)
    print('DEPLOY / REBUILT IMAGE VERIFIED / daemon='+actual+' / config='+config_digest,flush=True)
    return actual,stats


def env_restore_overlay_image(root,ident,image_id,docker):
    recipe=env_overlay_recipe(root,ident,image_id)
    with tempfile.TemporaryDirectory(prefix='.rfs-image-',dir=root.parent) as tmp:
        return env_load_rebuilt_image(recipe,Path(tmp)/'image.tar',docker)


# W4.16C: application configuration recovery. The target operating system,
# SSH and RFS configuration are not replaced. Existing non-pristine files
# remain conflicts. Complex systemd definitions are an explicit install-only
# operation; arbitrary source scripts are not executed automatically.
ENV_CONFIG_NAME=re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\Z')


def env_safe_config_dir(path):
    st=path.lstat();need(stat.S_ISDIR(st.st_mode) and not path.is_symlink() and path.resolve()==path and st.st_uid==os.geteuid() and not st.st_mode&0o022 and not os.path.ismount(path),'DEPLOY_CONFIG_DIRECTORY_UNSAFE')


def env_config_same(a,b):
    if a.is_symlink() or b.is_symlink():return a.is_symlink() and b.is_symlink() and os.readlink(a)==os.readlink(b)
    if a.is_dir() or b.is_dir():return a.is_dir() and b.is_dir()
    if not a.is_file() or not b.is_file() or a.stat().st_size!=b.stat().st_size:return False
    with a.open('rb') as fa,b.open('rb') as fb:
        while True:
            x=fa.read(1024*1024);y=fb.read(1024*1024)
            if x!=y:return False
            if not x:return True


def env_source_tree(source):
    for directory,dirs,files in os.walk(source,followlinks=False):
        for leaf in sorted(dirs+files):
            p=Path(directory)/leaf;st=p.lstat()
            if stat.S_ISLNK(st.st_mode):
                link=os.readlink(p)
                need(not os.path.isabs(link) and within(p.resolve(),source) and p.resolve().exists(),'DEPLOY_CERTIFICATE_LINK_UNSUPPORTED')
            else:need(stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode),'DEPLOY_CONFIG_SPECIAL_FILE_UNSUPPORTED')
            yield p


def env_cert_conflicts(src,dst):
    conflicts=[]
    if deploy_exists(dst):env_safe_config_dir(dst)
    for p in env_source_tree(src):
        relative=p.relative_to(src);q=dst/relative
        # Source directories are visited before descendants. Any target symlink
        # in a parent is a conflict, never traversed into a different tree.
        try:
            if q.parent.resolve()!=q.parent:conflicts.append(str(relative));continue
            if deploy_exists(q):
                if p.is_dir() and not p.is_symlink():env_safe_config_dir(q)
                if not env_config_same(p,q):conflicts.append(str(relative))
        except (Failure,OSError):conflicts.append(str(relative))
    return conflicts


def env_cert_restore(root,target,call=deploy_command):
    src=deploy_inside(root,'/etc/letsencrypt');dst=deploy_inside(target,'/etc/letsencrypt')
    need(src.is_dir() and not env_cert_conflicts(src,dst),'DEPLOY_CERTIFICATE_TARGET_CONFLICT')
    env_safe_config_dir(dst.parent)
    # Validate each archived live lineage using resolved files inside the source
    # tree. No private key or certificate content is emitted into run history.
    checked=0;live=src/'live'
    if live.is_dir():
        for lineage in sorted(live.iterdir()):
            if not lineage.is_dir() or lineage.is_symlink():continue
            cert=lineage/'cert.pem';key=lineage/'privkey.pem'
            need(cert.is_file() and key.is_file() and within(cert.resolve(),src) and within(key.resolve(),src),'DEPLOY_CERTIFICATE_PAIR_MISSING')
            a=call(['openssl','x509','-in',str(cert),'-pubkey','-noout'],capture=True,timeout=20)
            b=call(['openssl','pkey','-in',str(key),'-pubout'],capture=True,timeout=20)
            need(a.strip()==b.strip() and a.strip(),'DEPLOY_CERTIFICATE_KEY_MISMATCH');checked+=1
    with tempfile.TemporaryDirectory(prefix='.rfs-certs-',dir=dst.parent) as tmp:
        staging=Path(tmp)/'data';staging.mkdir(mode=0o700);deploy_rsync(src,staging,call)
        if deploy_exists(dst):report=env_merge_tree(staging,dst)
        else:deploy_rename_new(staging,dst);report={'added_entries':1,'preserved_entries':0,'preserved_paths':[]}
    need(not env_cert_conflicts(src,dst) and all(deploy_exists(dst/p.relative_to(src)) for p in env_source_tree(src)),'DEPLOY_CERTIFICATE_COPY_INCOMPLETE')
    return dict(report,certificate_pairs_verified=checked,renewal_verified=False)


def env_pristine_config(target,path):
    # Recognize an unmodified dpkg conffile on the TARGET, not a filename that
    # happens to be called default. Refuse all user-modified configurations.
    if path.is_symlink() or not path.is_file() or path.stat().st_size>4*1024*1024:return False
    try:status=deploy_read(target,'/var/lib/dpkg/status',64*1024*1024)
    except (Failure,OSError,UnicodeError):return False
    name='/'+str(path.relative_to(target));current=hashlib.md5(path.read_bytes(),usedforsecurity=False).hexdigest()
    return any(line.split()==[name,current] for line in status.splitlines() if line.startswith(' '))


def env_nginx_entries(root,target):
    import posixpath
    rows=[];conflicts=[]
    for folder in ('sites-available','snippets','conf.d','sites-enabled'):
        try:base=deploy_inside(root,'/etc/nginx/'+folder)
        except Failure:continue
        if not base.is_dir():continue
        for src in sorted(base.iterdir()):
            if 'routerforge' in src.name.lower():continue
            name='/etc/nginx/'+folder+'/'+src.name
            if not ENV_CONFIG_NAME.fullmatch(src.name) or (folder in ('conf.d','snippets') and not src.name.endswith('.conf')):
                conflicts.append(name);continue
            if src.is_symlink():
                link=os.readlink(src)
                normalized=posixpath.normpath(link if link.startswith('/') else posixpath.join('/etc/nginx/'+folder,link))
                if folder!='sites-enabled' or normalized!='/etc/nginx/sites-available/'+src.name:
                    conflicts.append(name);continue
                linked=deploy_inside(root,normalized)
                if not linked.is_file():conflicts.append(name);continue
                link='../sites-available/'+src.name
            elif src.is_file() and src.stat().st_size<=4*1024*1024:
                link=None
                # The RFS endpoint and target global nginx.conf stay target-owned.
                if b'RouterForge Server managed HTTPS' in src.read_bytes():continue
            else:conflicts.append(name);continue
            dst=target/name.lstrip('/')
            if dst.parent.resolve()!=dst.parent:conflicts.append(name);continue
            action='add'
            if deploy_exists(dst):
                if link is not None:
                    same=dst.is_symlink() and posixpath.normpath(os.readlink(dst) if os.readlink(dst).startswith('/') else posixpath.join('/etc/nginx/'+folder,os.readlink(dst)))=='/etc/nginx/sites-available/'+src.name
                else:same=env_config_same(src,dst)
                if same:action='same'
                elif link is None and env_pristine_config(target,dst):action='replace-pristine'
                else:conflicts.append(name);continue
            rows.append((name,src,dst,link,action))
    return rows,conflicts


def env_nginx_health(target):
    if target==Path('/'):
        import https_api
        state=https_api.read_state()
        if state and state['enabled']:https_api.local_health(state)


def env_nginx_restore(root,target,call=deploy_command):
    rows,conflicts=env_nginx_entries(root,target)
    need(rows and not conflicts,'DEPLOY_NGINX_CONFIG_CONFLICT')
    # Validate the target before any change, including its managed HTTPS route.
    call(['nginx','-t'],timeout=60);env_nginx_health(target)
    active='nginx.service' in deploy_control_state(call);changed=[];verified=False
    env_safe_config_dir(target/'etc/nginx')
    with tempfile.TemporaryDirectory(prefix='.rfs-nginx-',dir=target/'etc/nginx') as tmp:
        work=Path(tmp)
        try:
            for i,(name,src,dst,link,action) in enumerate(rows):
                if action=='same':continue
                env_safe_config_dir(dst.parent)
                new=work/('new-'+str(i));old=work/('old-'+str(i))
                if link is not None:new.symlink_to(link)
                else:shutil.copyfile(src,new);new.chmod(0o644)
                if action=='replace-pristine':
                    need(env_pristine_config(target,dst),'DEPLOY_NGINX_TARGET_CHANGED');shutil.copy2(dst,old);os.replace(new,dst)
                else:deploy_rename_new(new,dst)
                changed.append((dst,old if action=='replace-pristine' else None))
            call(['nginx','-t'],timeout=60)
            if active:call(['systemctl','reload','nginx.service'],timeout=60)
            env_nginx_health(target);verified=True
        finally:
            if not verified:
                for dst,old in reversed(changed):
                    if old is None:dst.unlink(missing_ok=True)
                    else:os.replace(old,dst)
                if changed:
                    call(['nginx','-t'],timeout=60)
                    if active:call(['systemctl','reload','nginx.service'],timeout=60)
                    env_nginx_health(target)
    return {'added_entries':sum(a=='add' for _,_,_,_,a in rows),'replaced_pristine':sum(a=='replace-pristine' for _,_,_,_,a in rows),'nginx_validated':True,'reloaded':active}


def env_settings_items(root,target,completed):
    items=[];notes=[]
    try:
        source=deploy_inside(root,'/etc/letsencrypt')
        if source.is_dir() and any(source.iterdir()):
            dest=deploy_inside(target,'/etc/letsencrypt');ident=deploy_item_id('certificates','/etc/letsencrypt')
            conflicts=env_cert_conflicts(source,dest)
            state='CERTIFICATE_TARGET_CONFLICT' if conflicts else ('restored' if ident in completed else 'ready')
            items.append({'id':ident,'kind':'certificates','name':'/etc/letsencrypt','state':state,'conflicts':conflicts[:20]})
    except (Failure,OSError,ValueError):notes.append('Settings / manual review: /etc/letsencrypt')
    try:
        rows,conflicts=env_nginx_entries(root,target)
        if rows or conflicts:
            ident=deploy_item_id('nginx','/etc/nginx');cert=next((x for x in items if x['kind']=='certificates'),None)
            state='NGINX_CONFIG_CONFLICT' if conflicts else ('restored' if ident in completed else 'ready')
            if cert and cert['state'] not in ('ready','restored'):state='CERTIFICATE_TARGET_CONFLICT'
            items.append({'id':ident,'kind':'nginx','name':'/etc/nginx','state':state,'depends':[cert['id']] if cert else [],'conflicts':conflicts[:20],'config_files':len(rows)})
    except (Failure,OSError,ValueError):notes.append('Settings / manual review: /etc/nginx')
    # Global nginx configuration and foreign distribution APT sources are not
    # replayed. Cron and vendor repositories are handled explicitly later.
    for name in ('/etc/caddy','/etc/haproxy'):
        try:
            p=deploy_inside(root,name)
            if p.is_dir() and any(p.iterdir()):notes.append('Settings / manual review: '+name)
        except (Failure,OSError):pass
    return items,notes


def env_installed_cli_link(root,target,path):
    # cli_copy publishes an absolute canonical link. Never write through it.
    if str(Path(path).parent) not in ('/usr/local/bin','/usr/local/sbin'):return False
    link=deploy_inside(target,str(Path(path).parent))/Path(path).name
    if not link.is_symlink():return False
    try:
        src=env_service_asset(root,path)
        expected='/'+src.relative_to(root).as_posix()
        if expected!=path and os.readlink(link)==expected:
            if cli_digest(src)==cli_digest(deploy_inside(target,expected)):return True
    except (Failure,OSError,RuntimeError,ValueError):pass
    raise Failure('DEPLOY_UNIT_ASSET_CONFLICT / '+path)


def env_unit_definitions(root,target,items,completed,omitted):
    # Complex definitions may be restored as disabled files, not represented as
    # working services. All activation is separate from this install-only item.
    result=[]
    for note in omitted:
        if not note.startswith('systemd: '):continue
        name=note[9:]
        if not ENV_UNIT.fullmatch(name) or ENV_CONTROL_UNIT.match(name):continue
        try:
            src=deploy_inside(root,'/etc/systemd/system/'+name);dst=deploy_inside(target,'/etc/systemd/system/'+name)
            need(src.is_file() and src.stat().st_size<=64*1024,'DEPLOY_UNIT_UNSUPPORTED')
            files=[name];drop=src.with_name(name+'.d')
            if deploy_exists(drop):
                need(drop.is_dir() and not drop.is_symlink(),'DEPLOY_UNIT_DROPINS_UNSUPPORTED')
                for p in sorted(drop.iterdir()):
                    need(not p.is_symlink() and p.is_file() and ENV_CONFIG_NAME.fullmatch(p.name) and p.name.endswith('.conf') and p.stat().st_size<=64*1024,'DEPLOY_UNIT_DROPINS_UNSUPPORTED');files.append(name+'.d/'+p.name)
            texts=[deploy_read(root,'/etc/systemd/system/'+rel,64*1024) for rel in files]
            need(any(re.search(r'^\s*ExecStart\s*=\s*\S',text,re.M) for text in texts),'DEPLOY_UNIT_EXECUTABLE_MISSING')
            depends=[];assets=[];conflict=False;paths=[];replace_assets={}
            for row in items:
                if row['kind'] not in ('data','merge'):continue
                pattern=re.escape(row['name'])+r'(?=/|[\s\"\';]|$)'
                if any(re.search(pattern,text) for text in texts):
                    if row['state'] in ('ready','restored'):depends.append(row['id'])
                    else:conflict=True;paths.append(row['name'])
            for path in sorted(set(re.findall(r'/(?:usr/local/(?:bin|sbin)|etc/default|etc/sysconfig)/[A-Za-z0-9_.-]+', '\n'.join(texts)))):
                if 'routerforge' in path.lower() or path in DEPLOY_PROTECTED:conflict=True;paths.append(path);continue
                try:
                    if env_installed_cli_link(root,target,path):assets.append(path);continue
                    asset=env_service_asset(root,path);dest=deploy_inside(target,path)
                    if not deploy_exists(asset) and not deploy_exists(dest) and optional_env(texts,path):continue
                    if not asset.is_file():
                        if not dest.is_file():conflict=True;paths.append(path)
                        continue
                    st=asset.stat();need(st.st_uid==os.geteuid() and not st.st_mode&0o7022 and st.st_size<=64*1024*1024,'DEPLOY_UNIT_ASSET_UNSAFE')
                    if deploy_exists(dest) and not env_config_same(asset,dest):
                        need(dest.is_file() and dest.stat().st_size<=64*1024*1024,'DEPLOY_UNIT_ASSET_UNSAFE')
                        env_safe_config_dir(dest.parent)
                        replace_assets[path]=hashlib.sha256(dest.read_bytes()).hexdigest()
                        paths.append(path)
                    if not dest.parent.is_dir():conflict=True;paths.append(path);continue
                    assets.append(path)
                except (Failure,OSError):conflict=True;paths.append(path)
            ident=deploy_item_id('unit-definition',name)
            exists=deploy_exists(dst) or deploy_exists(dst.with_name(name+'.d'))
            matches=exists and not conflict and env_unit_definition_matches(root,target,name,files,assets)
            state='restored' if matches else ('TARGET_EXISTS' if exists else 'ready')
            if state=='ready' and conflict:state='UNIT_ASSET_CONFLICT'
            replacement={}
            if state=='TARGET_EXISTS' and not conflict and dst.is_file() and not deploy_exists(dst.with_name(name+'.d')) and len(files)==1 and dst.stat().st_size<=65536:
                replacement={'replace_hash':hashlib.sha256(dst.read_bytes()).hexdigest()}
                state='ready'
            result.append({'replace_assets':replace_assets,'conflicts':paths,**replacement,'id':ident,'kind':'unit-definition','name':name,'state':state,'files':files,'assets':assets,'depends':sorted(set(depends)),'default_select':False,'activation_pending':True})
        except (Failure,OSError,ValueError):continue
    return result


def env_unit_definition_matches(root,target,name,files,assets):
    # Recognize an already-installed definition, not an already-running service.
    # Extra drop-ins or missing assets can change behavior and remain conflicts.
    try:
        prefix='/etc/systemd/system/'
        drop=deploy_inside(target,prefix+name+'.d')
        expected={rel.split('/',1)[1] for rel in files if '/' in rel}
        if deploy_exists(drop):
            env_safe_config_dir(drop)
            if {p.name for p in drop.iterdir()}!=expected:return False
        elif expected:return False
        for path in [prefix+rel for rel in files]+list(assets):
            if env_installed_cli_link(root,target,path):continue
            src=env_service_asset(root,path);dst=deploy_inside(target,path)
            if not src.is_file() or not dst.is_file():return False
            st=dst.stat()
            if st.st_uid!=os.geteuid() or st.st_mode&0o7022 or not env_config_same(src,dst):return False
        return True
    except (Failure,OSError,ValueError):return False


@contextlib.contextmanager
def env_replace_file(item,dst):
    if not item.get('replace_hash'):
        yield None
        return
    env_safe_config_dir(dst.parent)
    need(not dst.is_symlink() and dst.is_file() and hashlib.sha256(dst.read_bytes()).hexdigest()==item['replace_hash'],'DEPLOY_TARGET_CHANGED')
    old=dst.with_name('.rfs-previous-'+uuid.uuid4().hex)
    deploy_rename_new(dst,old)
    try:yield old
    except Exception:
        if not deploy_exists(dst):deploy_rename_new(old,dst)
        raise


def env_unit_definition_restore(root,item,target,call=deploy_command):
    with contextlib.ExitStack() as stack:
        previous=[]
        for path,h in item.get('replace_assets',{}).items():
            need(path in item['assets'] and 'routerforge' not in path.lower() and path not in DEPLOY_PROTECTED,'DEPLOY_UNIT_ASSET_UNSAFE')
            if env_installed_cli_link(root,target,path):continue
            dst=deploy_inside(target,path)
            if env_config_same(env_service_asset(root,path),dst):continue
            previous.append(str(stack.enter_context(env_replace_file({'replace_hash':h},dst))))
        result=env_publish_definition(root,item,target,call)
        if previous:result['previous_assets']=previous
        return result


def env_publish_definition(root,item,target,call=deploy_command):
    if not item.get('replace_hash'):return env_install_definition(root,item,target,call)
    name=item['name'];need(ENV_UNIT.fullmatch(name) and not ENV_CONTROL_UNIT.match(name),'DEPLOY_UNIT_UNSUPPORTED')
    dst=deploy_inside(target,'/etc/systemd/system/'+name)
    need(call(['systemctl','show','--property=ActiveState','--value',name],capture=True,timeout=20).strip() in ('inactive','failed'),'DEPLOY_UNIT_ALREADY_ACTIVE')
    need(call(['systemctl','show','--property=UnitFileState','--value',name],capture=True,timeout=20).strip() in ('disabled','static'),'DEPLOY_UNIT_ALREADY_ENABLED')
    try:
        with env_replace_file(item,dst) as old:
            result=env_install_definition(root,item,target,call)
            return dict(result,previous=str(old))
    except Exception:
        call(['systemctl','daemon-reload'],timeout=30)
        raise


def env_install_definition(root,item,target,call=deploy_command):
    name=item['name'];need(ENV_UNIT.fullmatch(name) and not ENV_CONTROL_UNIT.match(name),'DEPLOY_UNIT_UNSUPPORTED')
    parent=deploy_inside(target,'/etc/systemd/system');env_safe_config_dir(parent)
    need(not deploy_exists(parent/name) and not deploy_exists(parent/(name+'.d')),'DEPLOY_TARGET_CHANGED')
    if not item.get('replace_hash'):need(call(['systemctl','show','--property=LoadState','--value',name],capture=True,timeout=20).strip()=='not-found','DEPLOY_UNIT_ALREADY_EXISTS')
    published=[]
    with tempfile.TemporaryDirectory(prefix='.rfs-unit-definition-',dir=parent) as tmp:
        work=Path(tmp)
        for rel in item['files']:
            need(rel==name or rel.startswith(name+'.d/') and ENV_CONFIG_NAME.fullmatch(rel.split('/',1)[1]),'DEPLOY_UNIT_PATH_INVALID')
            src=deploy_inside(root,'/etc/systemd/system/'+rel);need(src.is_file() and src.stat().st_size<=64*1024,'DEPLOY_UNIT_SOURCE_INVALID')
            out=work/rel;out.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(src,out);out.chmod(0o644)
        # Verification may depend on application data; those are copied first.
        # No enable/start is performed for arbitrary complex source units.
        try:
            for path in item.get('assets',[]):
                need(bool(re.fullmatch(r'/(?:usr/local/(?:bin|sbin)|etc/default|etc/sysconfig)/[A-Za-z0-9_.-]+',path)) and 'routerforge' not in path.lower() and path not in DEPLOY_PROTECTED,'DEPLOY_UNIT_ASSET_UNSAFE')
                if env_installed_cli_link(root,target,path):continue
                src=env_service_asset(root,path);dst=deploy_inside(target,path);env_safe_config_dir(dst.parent)
                st=src.stat();need(src.is_file() and st.st_uid==os.geteuid() and not st.st_mode&0o7022 and st.st_size<=64*1024*1024,'DEPLOY_UNIT_ASSET_UNSAFE')
                if deploy_exists(dst):need(env_config_same(src,dst),'DEPLOY_UNIT_ASSET_CONFLICT');continue
                with tempfile.TemporaryDirectory(prefix='.rfs-unit-asset-',dir=dst.parent) as temp:
                    f=Path(temp)/'asset';shutil.copy2(src,f);deploy_rename_new(f,dst);published.append(dst)
            for p in (work/(name+'.d'),work/name):
                if p.exists():dst=parent/p.name;deploy_rename_new(p,dst);published.append(dst)
            call(['systemd-analyze','verify',str(parent/name)],timeout=90)
            call(['systemctl','daemon-reload'],timeout=30)
        except Exception:
            for p in reversed(published):
                if p.is_dir():shutil.rmtree(p)
                else:p.unlink(missing_ok=True)
            call(['systemctl','daemon-reload'],timeout=30);raise
    return {'definition_installed':True,'active':False,'enabled':False,'activation_pending':True}


def env_cron_source(root,path):
    p=deploy_inside(root,path);need(p.is_file() and p.stat().st_size<=1024*1024,'DEPLOY_CRON_SOURCE_INVALID')
    raw=p.read_text(encoding='utf-8');need('\x00' not in raw and raw.endswith('\n'),'DEPLOY_CRON_SYNTAX_INVALID')
    system=path.startswith('/etc/cron.d/')
    for line in raw.splitlines():
        line=line.strip()
        if not line or line.startswith('#') or re.match(r'^[A-Za-z_][A-Za-z0-9_]*\s*=',line):continue
        fields=line.split(None,(2 if system else 1) if line.startswith('@') else (6 if system else 5))
        if line.startswith('@'):
            need(fields[0] in ('@reboot','@yearly','@annually','@monthly','@weekly','@daily','@midnight','@hourly') and len(fields)==(3 if system else 2),'DEPLOY_CRON_SYNTAX_INVALID')
        else:need(len(fields)==(7 if system else 6) and all(re.fullmatch(r'[A-Za-z0-9*/,-]+',x) for x in fields[:5]),'DEPLOY_CRON_SYNTAX_INVALID')
        if system:need(re.fullmatch(r'[A-Za-z_][A-Za-z0-9_-]{0,31}',fields[-2]),'DEPLOY_CRON_USER_INVALID')
    return p


def cron_jobs_match(a,b):
    # Keep order, duplicate jobs, environment and command whitespace intact.
    def jobs(path):
        raw=path.read_bytes()
        if not raw.endswith(b'\n'):return None
        return [line for line in raw.split(b'\n') if line.strip() and not line.lstrip().startswith(b'#')]
    if not b.is_file() or b.is_symlink() or b.stat().st_size>1024*1024:return False
    source=jobs(a)
    return source is not None and source==jobs(b)


def env_cron_items(root,target,completed,items):
    rows=[];notes=[]
    for base in ('/etc/cron.d','/var/spool/cron/crontabs'):
        try:p=deploy_inside(root,base)
        except Failure:continue
        if not p.is_dir():continue
        for f in sorted(p.iterdir()):
            name=base+'/'+f.name
            if f.name.startswith('.') or 'routerforge' in f.name.lower():continue
            try:
                need(bool(re.fullmatch(r'[A-Za-z0-9_-]{1,96}',f.name)),'DEPLOY_CRON_NAME_INVALID')
                env_cron_source(root,name);dst=deploy_inside(target,name);ident=deploy_item_id('schedule',name);depends=[]
                state='ready'
                if deploy_exists(dst):state='restored' if cron_jobs_match(f,dst) and not dst.stat().st_mode & 0o022 else 'TARGET_EXISTS'
                if base.endswith('crontabs') and f.name!='root':
                    if target==Path('/'):
                        import pwd
                        try:pwd.getpwnam(f.name)
                        except KeyError:
                            owner=next((x for x in items if x['kind']=='data' and x['name']=='/home/'+f.name and x.get('account') and x['state'] in ('ready','restored')),None)
                            if owner:depends=[owner['id']]
                            else:state='ACCOUNT_NOT_PORTABLE'
                replacement={}
                if state=='TARGET_EXISTS' and base=='/etc/cron.d' and dst.is_file() and dst.stat().st_size<=65536:
                    replacement={'replace_hash':hashlib.sha256(dst.read_bytes()).hexdigest()}
                    state='ready'
                rows.append({**replacement,'id':ident,'kind':'schedule','name':name,'state':state,'depends':depends,'default_select':False})
            except (Failure,OSError,UnicodeError,ValueError):notes.append('Settings / manual review: '+name)
    return rows,notes


def install_user_crontab(src,user,call):
    # Feed the validated file directly to cron. Never pass the staging path.
    with src.open('rb') as stream:
        call(['crontab','-u',user,'-'],stdin=stream,timeout=30)


def env_cron_restore(root,item,target,call=deploy_command):
    name=item['name'];need(name.startswith(('/etc/cron.d/','/var/spool/cron/crontabs/')),'DEPLOY_CRON_PATH_INVALID')
    src=env_cron_source(root,name);dst=deploy_inside(target,name)
    env_safe_config_dir(dst.parent) if name.startswith('/etc/cron.d/') else None
    if cron_jobs_match(src,dst) and not dst.stat().st_mode & 0o022:
        return {'schedule_installed':True,'execution_verified':False,'reused':True}
    if not item.get('replace_hash'):need(not deploy_exists(dst),'DEPLOY_CRON_TARGET_CHANGED')
    if name.startswith('/etc/cron.d/'):
        with tempfile.TemporaryDirectory(prefix='.rfs-cron-',dir=dst.parent) as tmp, env_replace_file(item,dst) as old:
            p=Path(tmp)/'job';shutil.copyfile(src,p);p.chmod(0o644);deploy_rename_new(p,dst)
    else:
        need(target==Path('/'),'DEPLOY_CRONTAB_LIVE_TARGET_REQUIRED')
        import pwd
        try:pwd.getpwnam(dst.name)
        except KeyError:raise Failure('DEPLOY_CRON_USER_MISSING') from None
        install_user_crontab(src,dst.name,call)
    need(dst.is_file() and not dst.is_symlink(),'DEPLOY_CRON_COPY_FAILED')
    return {'schedule_installed':True,'execution_verified':False,**({'previous':str(old)} if item.get('replace_hash') else {})}


def env_ipset_input(root,target,texts,apply=False):
    path='/etc/ipset.conf'
    if not any(re.search(r'^\s*ExecStart\s*=\s*/usr/sbin/ipset\s+restore\s+-exist\s+-f\s+/etc/ipset[.]conf\s*$',text,re.M) for text in texts):return ''
    try:
        dst=deploy_inside(target,path)
        existing=deploy_exists(dst)
        src=dst if existing else deploy_inside(root,path)
        if not deploy_exists(src):return 'IPSET_INPUT_MISSING'
        st=src.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.geteuid() or st.st_mode&0o7022 or not 0<st.st_size<=64*1024*1024:return 'IPSET_INPUT_INVALID'
        if existing:return 'target'
        if apply:
            env_safe_config_dir(dst.parent)
            with tempfile.TemporaryDirectory(prefix='.rfs-ipset-',dir=dst.parent) as tmp:
                f=Path(tmp)/'config'
                shutil.copyfile(src,f);f.chmod(0o600);deploy_rename_new(f,dst)
        return 'backup'
    except (Failure,OSError):return 'IPSET_INPUT_INVALID'


def boot_links(base,name,texts):
    # Only reproduce install relationships that existed on the source.
    folder=deploy_inside(base,'/etc/systemd/system')
    links=set()
    for key,value in re.findall(r'^[ \t]*(WantedBy|RequiredBy)[ \t]*=[ \t]*([^\n]*)','\n'.join(texts),re.M):
        for unit in value.split():
            if not re.fullmatch(r'[A-Za-z0-9_.@-]+[.](service|target)',unit) or ENV_CONTROL_UNIT.match(unit):continue
            directory=unit+('.wants' if key=='WantedBy' else '.requires')
            parent=deploy_inside(base,'/etc/systemd/system/'+directory)
            link=parent/name
            if link.is_symlink() and os.readlink(link) in ('../'+name,'/etc/systemd/system/'+name):
                links.add(directory)
    return sorted(links)


def env_unit_activation_items(root,target,inventory,definitions,completed):
    # Activation is deliberately an explicit selection. It is not safe to run
    # arbitrary old root scripts automatically as part of default environment
    # migration. Directives that can stop/alias control services are excluded.
    raw=inventory.get('commands',{}).get('units',{}).get('output','')
    enabled={x.split()[0] for x in raw.splitlines() if len(x.split())>=2 and x.split()[1]=='enabled'} if isinstance(raw,str) else set()
    result=[]
    for row in definitions:
        name=row['name']
        if row['state'] not in ('ready','restored'):continue
        ident=deploy_item_id('unit-activate',name);state='ready'
        try:
            texts=[deploy_read(root,'/etc/systemd/system/'+rel,64*1024) for rel in row['files']]
            links=boot_links(root,name,texts)
            if name not in enabled and not links:continue
            # Refuse directives that could directly stop unrelated target units,
            # create aliases, load arbitrary additional unit files or change the
            # execution root. Normal Requires/Wants/After dependencies remain.
            review=sorted({key for text in texts for key in re.findall(r'^\s*(Alias|Also|Conflicts|OnFailure|OnSuccess|PropagatesStopTo|PartOf|RootDirectory|RootImage|RequiredBy)\s*=',text,re.M)})
            if 'Conflicts' in review:
                conflicts=[line.split('=',1)[1].strip() for text in texts for line in text.splitlines() if re.match(r'^\s*Conflicts\s*=',line)]
                if conflicts and all(value in ('','shutdown.target') for value in conflicts):review.remove('Conflicts')
            start_only=review==['RequiredBy']
            if start_only:review=[]
            if review:state='UNIT_ACTIVATION_REVIEW_REQUIRED'
            network=False
            if re.search(r'(?:firewall|ipset|iptables|nftables|netplan|netfilter|antiscan|zapret)',name,re.I) or any(re.search(r'\b(?:iptables|ipset|nft|ufw|firewall-cmd|netplan|wg-quick)\b',x) for x in texts):network=True
            if ident in completed and row['state']=='restored' and set(links)<=set(boot_links(target,name,texts)):state='restored'
            config=env_ipset_input(root,target,texts) if state=='ready' else ''
            if config.startswith('IPSET_'):state=config
            result.append({'id':ident,'kind':'unit-activate',**({'ipset_input':config} if config else {}),'network_review':network,'start_only':start_only and not links,'boot_links':links,'review_directives':review,'name':name,'state':state,'depends':sorted(set([row['id'],*row.get('depends',[])])),'default_select':False,'files':row['files']})
        except (Failure,OSError,ValueError):continue
    return result


def env_unit_activate(root,item,target,call=deploy_command):
    name=item['name'];need(ENV_UNIT.fullmatch(name) and not ENV_CONTROL_UNIT.match(name),'DEPLOY_UNIT_UNSUPPORTED')
    parent=deploy_inside(target,'/etc/systemd/system')
    for rel in item['files']:
        src=deploy_inside(root,'/etc/systemd/system/'+rel);dst=deploy_inside(target,'/etc/systemd/system/'+rel)
        need(src.is_file() and dst.is_file() and env_config_same(src,dst),'DEPLOY_UNIT_DEFINITION_CHANGED')
    call(['systemd-analyze','verify',str(parent/name)],timeout=90)
    env_nginx_health(target);control=deploy_control_state(call)
    links=item.get('boot_links',[])
    active=False
    if links or item.get('network_review'):
        prior=call(['systemctl','show','--property=ActiveState','--value',name],capture=True,timeout=20).strip()
        active=bool(links and prior=='active')
        need(active or prior in ('inactive','failed'),'DEPLOY_UNIT_ALREADY_ACTIVE')
        enabled=call(['systemctl','show','--property=UnitFileState','--value',name],capture=True,timeout=20).strip()
        need(enabled in ('disabled','enabled'),'DEPLOY_UNIT_ENABLE_STATE')
    texts=[deploy_read(root,'/etc/systemd/system/'+rel,64*1024) for rel in item['files']]
    if links:need(links==boot_links(root,name,texts),'DEPLOY_UNIT_DEFINITION_CHANGED')
    config=env_ipset_input(root,target,texts,apply=True)
    need(not config.startswith('IPSET_'),'DEPLOY_UNIT_START_FAILED / '+name+' / '+config)
    if config:print('IPSET / /etc/ipset.conf /',config,flush=True)
    created=[]
    try:
        try:
            if not active:call(['systemctl','start',name],timeout=120)
        except Failure as exc:
            if not str(exc).startswith('DEPLOY_COMMAND_FAILED / systemctl / rc='):raise
            detail=[]
            try:
                raw=call(['systemctl','show','--property=Result,ExecMainCode,ExecMainStatus',name],capture=True,timeout=10)
                detail=[line for line in raw.splitlines() if re.fullmatch(r'(Result|ExecMainCode|ExecMainStatus)=[a-z0-9_-]{1,48}',line)]
            except Failure:pass
            raise Failure('DEPLOY_UNIT_START_FAILED / '+name+' / '+(' '.join(detail) or str(exc))) from None
        status=call(['systemctl','show','--property=ActiveState,SubState,Result,Type','--value',name],capture=True,timeout=20).splitlines()
        # systemctl show property order is not guaranteed. A successful
        # oneshot can be inactive by design, other services must be active.
        need('success' in status and ('active' in status or 'oneshot' in status and 'inactive' in status),'DEPLOY_UNIT_NOT_ACTIVE')
        if links:
            for directory in links:
                if directory in boot_links(target,name,texts):continue
                parent_dir=deploy_inside(target,'/etc/systemd/system/'+directory)
                parent_dir.mkdir(mode=0o755,exist_ok=True)
                env_safe_config_dir(parent_dir)
                link=parent_dir/name
                need(not deploy_exists(link),'DEPLOY_UNIT_ENABLE_VERIFY_FAILED')
                link.symlink_to('/etc/systemd/system/'+name);created.append(link)
            if created:call(['systemctl','daemon-reload'],timeout=30)
            need(set(links)<=set(boot_links(target,name,texts)),'DEPLOY_UNIT_ENABLE_VERIFY_FAILED')
        elif not item.get('start_only'):call(['systemctl','enable',name],timeout=60)
        if not item.get('start_only'):need(call(['systemctl','is-enabled',name],capture=True,timeout=20).strip()=='enabled','DEPLOY_UNIT_ENABLE_VERIFY_FAILED')
        need(set(control)<=set(deploy_control_state(call)),'DEPLOY_CONTROL_SERVICE_LOST');env_nginx_health(target)
    except Exception:
        for link in created:link.unlink(missing_ok=True)
        if created:
            try:call(['systemctl','daemon-reload'],timeout=30)
            except Failure:pass
        try:
            if not active:call(['systemctl','stop',name],timeout=60)
        except Failure:pass
        try:
            if not links and not item.get('start_only') and (not item.get('network_review') or enabled!='enabled'):call(['systemctl','disable',name],timeout=60)
        except Failure:pass
        raise
    return {'active':'active' in status,'enabled':not item.get('start_only'),'activation_pending':False}


def env_remaining_notes(root):
    notes=[]
    for path in ('/etc/nginx','/etc/caddy','/etc/haproxy','/etc/letsencrypt','/etc/cron.d','/var/spool/cron','/etc/apt/sources.list.d'):
        try:
            p=deploy_inside(root,path)
            if p.is_dir() and any(p.iterdir()):notes.append('Settings / manual review: '+path)
        except (Failure,OSError):pass
    return notes




def rff_parser(sub):
    a=sub.add_parser('portable-export'); a.add_argument('profile'); a.add_argument('snapshot'); a.add_argument('--compression',choices=tuple(PROFILES),default='balanced'); a.add_argument('--unencrypted',action='store_true'); a.add_argument('--key-file',type=Path)
    a=sub.add_parser('portable-import'); a.add_argument('file',help='Use - for binary stdin'); a.add_argument('--key-file',type=Path)
    a=sub.add_parser('portable-download'); a.add_argument('id')
    sub.add_parser('portable-list'); sub.add_parser('portable-stream')
    for command in ('recovery-inspect','recovery-stage'):
        a=sub.add_parser(command); a.add_argument('id');a.add_argument('--storage',default='server');a.add_argument('--key-file',type=Path)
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
    elif a.command in ('recovery-inspect','recovery-stage'):
        output(recovery_prepare(engine,a.id,a.storage,rff_key(a,False),a.command=='recovery-stage'))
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
        with rff_open(engine,ident,storage) as (path,meta),path.open('rb') as f:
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

# Direct RFF storage and tasks. A managed SFTP profile is not a Restic repo.
def direct_profile(spec):
    return spec.get('format') == 'rff'


def direct_supported(spec):
    return spec.get('backend','local') == 'local' or (spec.get('backend') == 'sftp' and bool(spec.get('sftp')))


def direct_local_add(e, name, repository, mount, create):
    repo=absolute(repository); mp=absolute(mount) if mount else None
    need(repo!=Path('/') and not any(within(repo,x) or within(x,repo) for x in (e.root,e.capture)), 'INVALID_REPOSITORY_LOCATION')
    need(mp or not any(within(repo,Path(x)) for x in ('/mnt','/media')), 'MOUNT_REQUIRED_FOR_NAS_PATH')
    if mp: need(mp!=Path('/') and os.path.ismount(mp) and within(repo,mp) and repo!=mp,'REQUIRED_MOUNT_UNAVAILABLE')
    for old in e.list_profiles():
        if old.get('backend','local')!='local': continue
        other=absolute(old['repository'])
        need(not within(repo,other) and not within(other,repo),'OVERLAPPING_REPOSITORIES')
    if create: repo.mkdir(parents=True,exist_ok=True)
    record={'id':name,'repository':str(repo),'mount':str(mp) if mp else None,'format':'rff'}
    # The standard destination gate also checks filesystem identity.
    e.destination(record)
    p=private_dir(e.profile_path(name));atomic_json(p/'profile.json',record)
    return record


def direct_sftp_add(e,spec):
    name=spec['id']; path=sftp_path(spec['repository']); secret=spec['credentials']
    need(spec['mount'] is None,'REMOTE_MOUNT_NOT_SUPPORTED')
    *_,alias=sftp_credentials(secret); repo='sftp:'+alias+':'+path
    need(not any(x['repository']==repo for x in e.list_profiles()),'REPOSITORY_ALREADY_REGISTERED')
    p=e.profile_path(name);need(not p.exists(),'PROFILE_ALREADY_EXISTS');private_dir(p)
    try:
        alias,meta=sftp_configure(p,secret)
        try: sftp_batch(p,alias,['cd '+path,'ls -1a'])
        except Failure as exc:
            if not spec['initialize'] or str(exc)!='SFTP_DIRECTORY_NOT_FOUND': raise
            sftp_mkdir_parents(p,alias,path)
            sftp_batch(p,alias,['cd '+path,'ls -1a'])
        probe=path+'/.rfs-probe-'+uuid.uuid4().hex
        sftp_batch(p,alias,['mkdir '+probe,'rmdir '+probe])
        record={'id':name,'repository':repo,'backend':'sftp','mount':None,'sftp':meta,'format':'rff'}
        atomic_json(p/'profile.json',record);return record
    except BaseException:
        for f in p.iterdir():f.unlink()
        p.rmdir();raise


def remote_rff(engine, storage):
    require(rff_storage_valid(storage),'RFF_STORAGE_INVALID')
    if not storage.startswith('nas:'): return None
    spec=engine.profile(storage[4:])
    if spec.get('backend')!='sftp': return None
    require(spec.get('sftp'),'RFF_MANAGED_SFTP_REQUIRED')
    _,alias,path=spec['repository'].split(':',2)
    # Keep archives outside any existing Restic repository.
    base=path if direct_profile(spec) else path+'.routerforge-rff'
    return engine.profile_path(spec['id']),alias,sftp_path(base)


def sftp_quote(path):
    # OpenSSH's batch parser interprets double quotes and backslashes.
    return '"'+str(path).replace('\\','\\\\').replace('"','\\"')+'"'


def remote_catalog_ensure(remote):
    p,alias,base=remote
    try: sftp_batch(p,alias,['cd '+base])
    except Failure as exc:
        if str(exc)!='SFTP_DIRECTORY_NOT_FOUND':raise
        sftp_batch(p,alias,['mkdir '+base,'cd '+base])


def file_digest(path,progress=None):
    h=hashlib.sha256();size=0
    with path.open('rb') as f:
        for block in iter(lambda:f.read(1024*1024),b''):
            h.update(block);size+=len(block)
            if progress:progress.report(bytes_done=size)
    if progress:progress.report(force=True,bytes_done=size)
    return size,h.hexdigest()


def remote_publish(remote, entry, details, work, progress=None):
    if progress:progress.begin('upload',archive_size=details['bytes'],total_bytes=details['bytes'])
    remote_catalog_ensure(remote)
    p,alias,base=remote; ident=details['id']; partial=base+'/.partial-'+ident; final=base+'/'+ident
    sftp_batch(p,alias,['mkdir '+partial])
    try:
        print('PHASE: SFTP UPLOAD',file=sys.stderr,flush=True)
        with (progress.observe_upload(p,alias,partial+'/archive.rff',details['bytes']) if progress else contextlib.nullcontext()):
            sftp_batch(p,alias,['put '+sftp_quote(entry/'archive.rff')+' '+partial+'/archive.rff',
                               'put '+sftp_quote(entry/'metadata.json')+' '+partial+'/metadata.json'],timeout=None)
        # Read back stored bytes, not just a successful SSH command or local hash.
        print('PHASE: SFTP VERIFY',file=sys.stderr,flush=True)
        verify=entry/'archive.rff';verify.unlink()
        sidecar=work/'remote-metadata.json'
        if progress:progress.begin('readback',bytes_done=0,total_bytes=details['bytes'])
        with (progress.observe_download(verify,details['bytes']) if progress else contextlib.nullcontext()):
            sftp_batch(p,alias,['get '+partial+'/archive.rff '+sftp_quote(verify),
                               'get '+partial+'/metadata.json '+sftp_quote(sidecar)],timeout=None)
        if progress:progress.begin('hash',bytes_done=0,total_bytes=details['bytes'])
        require(file_digest(verify,progress=progress)==(details['bytes'],details['sha256']) and sidecar.read_bytes()==(entry/'metadata.json').read_bytes(),'RFF_REMOTE_VERIFY_FAILED')
        if progress:progress.begin('publish',archive_size=details['bytes'])
        sftp_batch(p,alias,['rename '+partial+' '+final])
    except BaseException:
        # Only the unique staging directory from this operation is eligible.
        try:sftp_batch(p,alias,['-rm '+partial+'/archive.rff','-rm '+partial+'/metadata.json','-rmdir '+partial])
        except (Failure,OSError,subprocess.SubprocessError):pass
        raise


def remote_metadata(remote, ident, work):
    p,alias,base=remote; require(RFF_ID.fullmatch(ident),'RFF_ID_INVALID')
    dst=work/(ident+'.json')
    sftp_batch(p,alias,['get '+base+'/'+ident+'/metadata.json '+sftp_quote(dst)])
    require(dst.stat().st_size<=65536,'RFF_CATALOG_INVALID')
    meta=json.loads(dst.read_text(encoding='utf-8'),object_pairs_hook=unique_pairs)
    require(isinstance(meta,dict) and meta.get('id')==ident and type(meta.get('bytes')) is int and meta['bytes']>0 and isinstance(meta.get('sha256'),str) and RFF_SNAPSHOT.fullmatch(meta['sha256']) and isinstance(meta.get('snapshot'),dict) and isinstance(meta.get('format'),dict),'RFF_CATALOG_INVALID')
    return meta


def direct_key_path(e,t):
    return private_dir(e.root/'rff-task-keys')/(t['identity']+'.key')


def direct_task_key(e,t):
    if not t.get('encrypted'):return None
    p=direct_key_path(e,t);st=p.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_uid==os.geteuid() and st.st_mode&0o077==0,'RFF_KEY_FILE_INVALID')
    key=p.read_text(encoding='ascii');protection(key,ENVELOPE_MAGIC+b'\0'*32,b'',True);return key


def direct_owned_path(e,t):
    return private_dir(e.root/'rff-rotation')/(t['identity']+'.json')


def direct_owned(e,t):
    p=direct_owned_path(e,t)
    return json.loads(p.read_text(encoding='utf-8')) if p.exists() else []


def direct_remove(e,storage,ident,identity):
    # Compare immutable task identity before deleting any archive. Only known
    # archive and sidecar filenames are removed; never recursive remote delete.
    remote=remote_rff(e,storage)
    if remote:
        with tempfile.TemporaryDirectory(prefix='.metadata-',dir=e.root) as d:
            meta=remote_metadata(remote,ident,Path(d))
        require(meta.get('id')==ident and meta.get('task_identity')==identity,'RFF_ROTATION_OWNERSHIP_CHANGED')
        p,alias,base=remote;path=base+'/'+ident;retired=base+'/.retired-'+ident
        sftp_batch(p,alias,['rename '+path+' '+retired])
        sftp_batch(p,alias,['rm '+retired+'/archive.rff','rm '+retired+'/metadata.json','rmdir '+retired])
    else:
        archive,meta=rff_entry(e,ident,storage)
        require(meta.get('task_identity')==identity,'RFF_ROTATION_OWNERSHIP_CHANGED')
        require(set(p.name for p in archive.parent.iterdir())=={'archive.rff','metadata.json'},'RFF_ROTATION_UNRELATED_FILES')
        # Rename out of the public catalogue before unlinking the two owned files.
        target=archive.parent.with_name('.retired-'+ident);archive.parent.rename(target)
        (target/'archive.rff').unlink();(target/'metadata.json').unlink();target.rmdir()


def direct_rotate(e,t,new,progress=None):
    warnings=0
    target=storage_target(e,new['storage'])
    registry=direct_owned(e,t);registry.append({'id':new['id'],'storage':new['storage'],'created_epoch':new['created_epoch'],'pinned':False,'target':target})
    p=direct_owned_path(e,t);atomic_json(p,registry)
    keep=t['retention']['last'];days=t.get('max_age_days',0)
    ordinary=sorted((r for r in registry if r['storage']==new['storage'] and r.get('target',target)==target and not r.get('pinned') and r['id']!=new['id']),key=lambda r:r['created_epoch'],reverse=True)
    for index,r in enumerate(ordinary):
        expired=days>0 and r['created_epoch']<new['created_epoch']-days*86400
        if (keep>0 and index>=keep-1) or expired:
            try:
                direct_remove(e,r['storage'],r['id'],t['identity'])
            except (Failure,RFFError,OSError,ValueError,subprocess.SubprocessError):
                # New backup is already durable. Retain the record for retry;
                # never turn a cleanup failure into deletion of other copies.
                print('WARNING: RFF ROTATION FAILED '+r['id'],flush=True);warnings+=1;continue
            registry.remove(r);atomic_json(p,registry)
    if progress:progress.report(force=True,rotation_warnings=warnings)
    return new


def direct_rotation_preview(e,t):
    storage='nas:'+t['profile'];target=storage_target(e,storage)
    rows=[r for r in direct_owned(e,t) if r['storage']==storage and r.get('target',target)==target]
    return {'preview':json.dumps({'keep':t['retention']['last'],'max_age_days':t.get('max_age_days',0),'owned_archives':len(rows),'pinned':sum(bool(x.get('pinned')) for x in rows)},ensure_ascii=False,indent=2),'applied':False}


def direct_archive_action(e,storage,ident,action):
    require(rff_storage_valid(storage) and RFF_ID.fullmatch(ident),'RFF_ID_INVALID')
    root=private_dir(e.root/'rff-rotation');target=storage_target(e,storage)
    for p in root.glob('*.json'):
        if not RFF_ID.fullmatch(p.stem):continue
        rows=json.loads(p.read_text(encoding='utf-8'))
        row=next((x for x in rows if x['id']==ident and x['storage']==storage and x.get('target',target)==target),None)
        if row is None:continue
        if action=='delete':
            require(not row.get('pinned'),'RFF_ARCHIVE_PINNED')
            direct_remove(e,storage,ident,p.stem);rows.remove(row)
        else:row['pinned']=action=='pin'
        atomic_json(p,rows);return {'id':ident,'action':action}
    raise Failure('RFF_ARCHIVE_NOT_OWNED_BY_TASK')


def direct_walk(source, excludes, skip_roots):
    # List exact entries, without following symlinks or crossing mount devices.
    # GNU tar then preserves sparse files, hard links, ACLs and xattrs.
    root=Path(source);dev=root.lstat().st_dev;stack=[root]
    excluded=set(excludes)
    if any(p in excluded for p in root.parents):return
    while stack:
        path=stack.pop()
        if path in excluded or path!=root and path in skip_roots:continue
        st=path.lstat()
        if stat.S_ISSOCK(st.st_mode):continue
        yield path
        if stat.S_ISDIR(st.st_mode) and st.st_dev==dev:
            with os.scandir(path) as children: stack.extend(Path(x.path) for x in children)


STATE_PREFIXES=('/etc/','/opt/','/var/lib/','/srv/')


def freeze_state_file(path,pool,quota):
    # Stable, independent copies of small application state files. Databases
    # continue to use their dedicated capture paths. Never follow a final link.
    if not quota[0] or not quota[1] or not (path.name.endswith(('.json','.jsonl','.gob')) or path.name=='quota' or (path.name.endswith('.txt') and '/diff/' in str(path))):return None
    if not str(path).startswith(STATE_PREFIXES):return None
    if str(path).startswith(('/var/lib/docker/','/var/lib/containerd/')) and '/diff/' not in str(path):return None
    dest=pool/str(path)[1:]
    for _ in range(2):
        try:
            st=path.lstat()
            if (not stat.S_ISREG(st.st_mode) or st.st_nlink!=1 or st.st_mode&0o7000 or
                not 0<st.st_size<=min(quota[1],4*1024**2) or st.st_blocks*512<st.st_size or
                st.st_mtime<time.time()-86400 or path.resolve()!=path):return None
            with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as src:
                if not os.path.samestat(st,os.fstat(src.fileno())):continue
                if os.listxattr(src.fileno()):return None
                raw=src.read(st.st_size+1)
                if len(raw)!=st.st_size or st.st_ctime_ns!=os.fstat(src.fileno()).st_ctime_ns:continue
            end=path.lstat()
            if not os.path.samestat(st,end) or st.st_ctime_ns!=end.st_ctime_ns:continue
            dest.parent.mkdir(parents=True,exist_ok=True)
            with dest.open('xb') as copy:
                copy.write(raw);copy.flush()
                if (st.st_uid,st.st_gid)!=(os.geteuid(),os.getegid()):os.fchown(copy.fileno(),st.st_uid,st.st_gid)
                os.fchmod(copy.fileno(),stat.S_IMODE(st.st_mode))
                os.utime(copy.fileno(),ns=(st.st_atime_ns,st.st_mtime_ns))
                if os.listxattr(copy.fileno()):raise OSError('inherited attributes')
            quota[0]-=1;quota[1]-=len(raw)
            return dest,hashlib.sha256(raw).hexdigest()
        except (OSError,RuntimeError):
            with contextlib.suppress(OSError):dest.unlink()
            return None
    return None


def direct_pack(plan,work,output,compression,key,progress=None):
    with tempfile.TemporaryDirectory(prefix='.rff-live-',dir='/tmp') as tmp:
        return pack_frozen(plan,work,output,compression,key,Path(tmp),progress)


def pack_frozen(plan,work,output,compression,key,pool,progress=None):
    marker=work/MARKER;empty=work/'empty';empty.mkdir()
    rel=lambda p:str(p.relative_to('/'))
    # No shell interpolation. Transform only member/hardlink names, not symlink targets.
    def escape(v):return re.sub(r'([\\.^$*\[\],])',r'\\\1',v)
    transform='flags=rh;s,^,payload/,;s,^payload/'+escape(rel(marker))+'$,'+MARKER+',;s,^payload/'+escape(rel(empty))+r'/*$,payload,;s,^payload/\.$,payload,'
    sources=list(dict.fromkeys(Path(p) for p in plan['sources'])); roots=set(sources)
    excludes=[Path(p) for p in plan['excludes']]
    boundaries={Path(p) for p in plan.get('mount_boundaries',[])}
    local_mounts={Path(p) for p in plan.get('local_mounts',[])}
    names=work/'names'
    tar_input=pool/'input'
    excludes.append(pool)
    pool=pool/'files'
    transform+=';s,^payload/'+escape(rel(pool))+'/,payload/,'
    quota=[512,64*1024**2]
    entries=0
    if progress:progress.begin('scan',entries=0)
    with names.open('wb') as out,tar_input.open('xb') as paths,(work/'source-hashes').open('x',encoding='ascii') as hashes:
        def add(p,copy=None):
            data=os.fsencode(rel(p))+b'\0'
            out.write(data)
            paths.write(data if copy is None else os.fsencode(rel(copy))+b'\0')
        add(marker)
        if Path('/') not in roots:add(empty)
        for root in sorted(sources,key=lambda p:(len(p.parts),str(p))):
            # For explicitly selected local disks beneath /mnt or /media,
            # lift only that generic mount-tree exclusion for that source.
            effective=[x for x in excludes if not (root in local_mounts and x in (Path('/mnt'),Path('/media')) and within(root,x))]
            for path in direct_walk(root,effective,(roots|boundaries)-{root}):
                frozen=freeze_state_file(path,pool,quota)
                if frozen:
                    copy,digest=frozen
                    add(path,copy)
                    hashes.write(json.dumps([str(path),None,digest,copy.stat().st_size,0,0])+'\n')
                else:
                    add(path);capture_hash(path,hashes)
                entries+=1
                if progress:progress.report(entries=entries)
    if progress:
        progress.report(force=True,entries=entries)
        progress.begin('pack',entries=entries,archive_bytes=0)
    cmd=['tar','--format=pax','--numeric-owner','--acls','--xattrs','--xattrs-include=*','--sparse','--no-recursion','--null','--verbatim-files-from','--transform='+transform,'-C','/','-cf','-','-T',str(tar_input)]
    if quota[0]!=512:print('RFF / STABLE STATE COPIES /',512-quota[0],flush=True)
    live=[]
    total=rff_pack_command(cmd,output,compression,key,key is not None,live)
    if live:(work/'live-tar').write_text(json.dumps(live),encoding='ascii')
    return total


def direct_backup(e,t,plan,queued_key=None):
    key=queued_key if queued_key is not None else direct_task_key(e,t);storage='nas:'+t['profile'];compression=t['compression']
    rff_dependencies();remote=remote_rff(e,storage)
    progress=RFFProgress(bool(remote))
    catalog=rff_catalog(e) if remote else rff_catalog(e,storage)
    with tempfile.TemporaryDirectory(prefix='.direct-',dir=catalog) as tmp:
        work=Path(tmp);entry=work/'entry';entry.mkdir(mode=0o700)
        meta={'type':'server-direct-backup-v1','snapshot':uuid.uuid4().hex+uuid.uuid4().hex,'time':utc(),'paths':plan['sources']}
        (work/MARKER).write_text(json.dumps(meta,ensure_ascii=False),encoding='utf-8')
        print('PHASE: DIRECT RFF CAPTURE',flush=True)
        with (entry/'archive.rff').open('xb') as out:
            writer=RFFArchiveWriter(out,progress);total=direct_pack(plan,work,writer,compression,key,progress);out.flush();os.fsync(out.fileno())
        progress.report(force=True,archive_bytes=writer.size)
        print('PHASE: VERIFY RFF',flush=True)
        progress.begin('verify',bytes_done=0,total_bytes=writer.size)
        with (entry/'archive.rff').open('rb') as src, open(os.devnull,'wb') as sink:
            reader=RFFProgressReader(src,progress);verified=rff_verify(reader,sink,work,key)
            progress.report(force=True,bytes_done=reader.size)
        require(verified['snapshot']==meta,'RFF_CAPTURE_VERIFY_FAILED')
        changes=verified.get('live_changes',0)+verified.get('sparse_excluded',0)
        if changes:print('WARNING / CAPTURE / FILES WITHOUT STABLE HASH /',changes,flush=True)
        details={'snapshot':meta,'format':{'version':2,'profile':compression,'encrypted':key is not None,'compressed_bytes':total},'task_identity':t['identity'],'task_id':t['id'],'created_epoch':time.time()}
        details.update(source_kernel=os.uname().release,required_stage_bytes=verified.get('required_stage_bytes',0),live_changes=verified.get('live_changes',0),sparse_excluded=verified.get('sparse_excluded',0))
        result=rff_commit(catalog,work,details,writer,storage,remote=remote,progress=progress)
        # Only after archive verification AND storage commit can rotation run.
        progress.begin('rotate',archive_size=writer.size,integrity_warnings=changes)
        if plan.get('capture_warnings') or verified.get('live_changes') and (work/'live-tar').exists():
            print('WARNING: PREVIOUS BACKUPS RETAINED / CAPTURE WARNINGS',flush=True)
            progress.report(force=True,rotation_warnings=plan.get('capture_warnings',0)+int((work/'live-tar').exists()))
            direct_rotate(e,{**t,'retention':{'last':0},'max_age_days':0},result)
        else:direct_rotate(e,t,result,progress=progress)
        return result['id']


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
    export=sub.add_parser('shared-storage-export'); export.add_argument('profile')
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
    if a.command=='shared-storage-export':
        try: output({'ok':True,'result':shared_storage_export(e,a.profile)})
        except (Failure,OSError,ValueError,KeyError): output({'ok':False,'error':'SHARED_STORAGE_EXPORT_FAILED'})
        return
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
