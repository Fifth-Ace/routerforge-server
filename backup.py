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

ROOT = Path('/var/lib/routerforge-server/backup-engine')
ID = re.compile(r'[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}\Z')
SNAPSHOT = re.compile(r'[0-9a-f]{64}\Z')
EXCLUDED = ('/dev', '/proc', '/sys', '/run', '/tmp', '/var/tmp', '/mnt', '/media', '/lost+found', '/swapfile', '/swap.img')

class Failure(Exception):
    pass

def need(ok, message):
    if not ok:
        raise Failure(message)

def within(path, root):
    return path == root or root in path.parents

def absolute(value):
    need(isinstance(value, str) and value.startswith('/') and not any(c in value for c in '\n\r\x00*?[]\\'), 'INVALID_PATH')
    p = Path(value)
    need(p == p.resolve(), 'PATH_MUST_BE_CANONICAL')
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
        env = {k:v for k,v in os.environ.items() if not k.startswith('RESTIC_')}
        env['RESTIC_PASSWORD_FILE'] = str(pw)
        cmd = [self.restic, '--repo', str(repo), '--no-cache', *args]
        res = subprocess.run(cmd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE if capture else None, text=True, check=False)
        if check: need(res.returncode == 0, 'RESTIC_EXIT_' + str(res.returncode))
        return res

    def add(self, name, repository, mount, password, initialize):
        p = self.profile_path(name)
        need(not p.exists(), 'PROFILE_ALREADY_EXISTS')
        repo = absolute(repository)
        need(repo != Path('/') and not within(repo, self.root) and not within(self.root, repo), 'INVALID_REPOSITORY_LOCATION')
        for old in self.list_profiles():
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

    def plan(self, mode, paths):
        excludes = [Path(p) for p in EXCLUDED] + [self.root]
        excludes += [absolute(p['repository']) for p in self.list_profiles()]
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
            data['state'] = 'failed'; data['error'] = str(e) if isinstance(e, Failure) else type(e).__name__
            raise
        finally:
            data['finished'] = utc(); atomic_json(file, data)

    def backup(self, spec, mode, paths):
        plan = self.plan(mode, paths)
        with self.job('backup', spec['id']) as data:
            data['plan'] = plan
            args = ['backup', '--one-file-system', '--tag', 'rfs-' + mode, '--tag', 'rfs-job-' + data['id']]
            for p in plan['excludes']: args.extend(['--exclude', p])
            self.run(spec, *args, '--', *plan['sources'])
            # A partial backup (restic exit 3) is a failure, never a successful job.
            found = json.loads(self.run(spec, 'snapshots', '--tag', 'rfs-job-' + data['id'], '--json', capture=True).stdout)
            need(isinstance(found, list) and len(found) == 1 and SNAPSHOT.fullmatch(found[0]['id']), 'SNAPSHOT_NOT_VERIFIED')
            data['snapshot'] = found[0]['id']
            print('SNAPSHOT: ' + data['snapshot'], flush=True)

    def restore(self, spec, snapshot):
        need(SNAPSHOT.fullmatch(snapshot), 'EXACT_FULL_SNAPSHOT_ID_REQUIRED')
        with self.job('restore', spec['id']) as data:
            target = private_dir(self.restores / data['id'])
            data['target'] = str(target); data['snapshot'] = snapshot
            self.run(spec, 'restore', snapshot, '--target', str(target), '--verify')
            print('RESTORED_TO: ' + str(target), flush=True)

    def check(self, spec):
        with self.job('check', spec['id']): self.run(spec, 'check', '--read-data')

    def history(self):
        records = []
        for path in self.jobs.glob('*.json'):
            with path.open(encoding='utf-8') as f: rec = json.load(f)
            if rec['state'] == 'running': rec['state'] = 'interrupted'
            records.append(rec)
        return sorted(records, key=lambda x:x['started'], reverse=True)[:100]

def output(obj): print(json.dumps(obj, ensure_ascii=False, indent=2))

def parser():
    p = argparse.ArgumentParser(description='RFS Backup Engine / local or mounted repository')
    sub = p.add_subparsers(dest='command', required=True)
    sub.add_parser('profiles'); sub.add_parser('history'); sub.add_parser('status')
    for cmd in ['init','attach']:
        a=sub.add_parser(cmd); a.add_argument('profile'); a.add_argument('repository'); a.add_argument('--mount'); a.add_argument('--password-file', type=Path)
    for cmd in ['plan','create']:
        a=sub.add_parser(cmd); a.add_argument('profile'); a.add_argument('mode', choices=['files','config','system']); a.add_argument('paths', nargs='*')
    for cmd in ['snapshots','check','restore']:
        a=sub.add_parser(cmd); a.add_argument('profile')
        if cmd == 'restore': a.add_argument('snapshot')
    return p

def main():
    a=parser().parse_args()
    need(os.geteuid() == 0, 'ROOT_REQUIRED')
    e=Engine()
    with e.lock():
        if a.command=='status': output({'restic_available':bool(e.restic),'profiles':len(e.list_profiles()),'system_mode':'live-root-filesystem','bare_metal_restore':False}); return
        if a.command=='profiles': output(e.list_profiles()); return
        if a.command=='history': output(e.history()); return
        if a.command in ('init','attach'):
            if a.password_file:
                st=a.password_file.lstat(); need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_mode & 0o077==0,'PRIVATE_PASSWORD_FILE_REQUIRED')
                password=a.password_file.read_text(encoding='utf-8').rstrip('\r\n')
            else:
                need(sys.stdin.isatty(),'PASSWORD_FILE_OR_TTY_REQUIRED'); password=getpass.getpass('Repository password: ')
                if a.command=='init': need(password==getpass.getpass('Repeat password: '),'PASSWORD_MISMATCH')
            output(e.add(a.profile,a.repository,a.mount,password,a.command=='init')); return
        spec=e.profile(a.profile)
        if a.command=='plan': e.destination(spec); output(e.plan(a.mode,a.paths))
        elif a.command=='create': e.backup(spec,a.mode,a.paths)
        elif a.command=='snapshots': output(json.loads(e.run(spec,'snapshots','--json',capture=True).stdout))
        elif a.command=='check': e.check(spec)
        elif a.command=='restore': e.restore(spec,a.snapshot)
    print('STATE: PASS',flush=True)

if __name__=='__main__':
    try: main()
    except (Failure,OSError,ValueError,KeyError) as exc:
        print('STATE: FAIL / '+str(exc),file=sys.stderr); sys.exit(1)
    except KeyboardInterrupt:
        print('STATE: FAIL / INTERRUPTED',file=sys.stderr); sys.exit(130)
