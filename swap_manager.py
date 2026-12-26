"""Manage the single RouterForge-owned swapfile and observe other swap devices."""
import argparse
import contextlib
import fcntl
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile

from backup import Failure, MANAGED_SWAP, atomic_json, linux_path, need, private_dir, read_swap_file

GIB = 1024**3
MARK = '# routerforge-swap'
ENTRY = f'{MANAGED_SWAP} none swap sw 0 0 {MARK}'


def swap_rows(content):
    rows = []
    for line in content.splitlines():
        fields = line.rsplit(None, 4)
        if len(fields) == 5 and fields[1] in ('file', 'partition'):
            rows.append(dict(path=linux_path(fields[0]), type=fields[1], size_bytes=int(fields[2])*1024,
                             used_bytes=int(fields[3])*1024, priority=int(fields[4])))
    return rows


def fstab_rows(content):
    for line in content.splitlines(keepends=True):
        fields = line.split('#', 1)[0].split()
        if len(fields) >= 3:
            yield line, linux_path(fields[0]), fields[2]


def write_config(path, original, content):
    need(not path.is_symlink() and (path.read_bytes() if path.exists() else None)==original,
         'SWAP_CONFIG_CHANGED')
    if original == content:
        return
    metadata = path.stat() if original is not None else None
    fd, temp = tempfile.mkstemp(dir=path.parent, prefix='.rfs-swap-')
    try:
        with os.fdopen(fd, 'wb') as stream:
            if metadata:
                os.fchown(stream.fileno(), metadata.st_uid, metadata.st_gid)
            os.fchmod(stream.fileno(), stat.S_IMODE(metadata.st_mode) if metadata else 0o644)
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, path)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


def size_gib(value):
    need(type(value) is int and value > 0, 'SWAP_INVALID_SIZE')
    return value


def recovery_policy(value):
    need(isinstance(value, dict) and value.get('mode') in ('preserve', 'auto', 'manual'), 'SWAP_INVALID_POLICY')
    need(set(value)==({'mode', 'gib'} if value['mode']=='manual' else {'mode'}), 'SWAP_INVALID_POLICY')
    if value['mode']=='manual':
        size_gib(value['gib'])
    return value


class SwapManager:
    def __init__(self, root=Path('/'), proc=Path('/proc'), run=subprocess.run):
        self.path = root / MANAGED_SWAP.lstrip('/')
        self.folder = self.path.parent
        self.fstab = root / 'etc/fstab'
        self.sysctl = root / 'etc/sysctl.d/99-routerforge-swap.conf'
        self.proc = proc
        self.run = run

    @contextlib.contextmanager
    def lock(self):
        private_dir(self.folder)
        fd = os.open(self.folder / '.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise Failure('SWAP_BUSY') from None
            yield
        finally:
            os.close(fd)

    def active(self):
        return {row['path']: row for row in swap_rows((self.proc/'swaps').read_text())}

    def memory(self):
        return {name: int(value.split()[0])*1024
                for name, value in (line.split(':', 1) for line in (self.proc/'meminfo').read_text().splitlines())}

    def recommended(self):
        gib = (self.memory()['MemTotal']+GIB-1)//GIB
        return next((n for n in (1, 2, 4, 8, 16) if n>=gib), 16)

    def policy(self):
        path = self.folder/'recovery.json'
        return recovery_policy(json.loads(path.read_text())) if path.is_file() else {'mode':'preserve'}

    def status(self):
        devices = self.active()
        fstab = list(fstab_rows(read_swap_file(self.fstab)))
        # fstab may use a stable identifier while /proc/swaps uses a kernel name.
        for _, name, kind in fstab:
            if kind!='swap':
                continue
            path = name
            tag, sep, value = name.partition('=')
            if sep and tag in ('UUID','LABEL','PARTUUID','PARTLABEL') and value and Path(value).name==value:
                path = str(Path('/dev/disk')/('by-'+tag.lower())/value)
            if path.startswith('/') and path!=MANAGED_SWAP:
                path = str(Path(path).resolve())
            row = devices.setdefault(path, dict(path=path, type=None, size_bytes=None, used_bytes=None))
            row['boot'] = True
        owned = (self.folder/'owner').is_file() and self.path.is_file() and not self.path.is_symlink()
        if owned:
            devices.setdefault(str(self.path), dict(path=str(self.path), type='file',
                                                   size_bytes=self.path.stat().st_size, used_bytes=None))
        for name, row in devices.items():
            row.update(active=row.get('priority') is not None, boot=row.get('boot', False),
                       managed=owned and name==str(self.path))
        return dict(devices=list(devices.values()), recommended_gib=self.recommended(),
                    swappiness=int((self.proc/'sys/vm/swappiness').read_text()), recovery=self.policy())

    def command(self, *args, timeout=45):
        try:
            self.run(args, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=timeout)
        except (OSError, subprocess.SubprocessError) as exc:
            raise Failure('SWAP_'+Path(args[0]).name.upper()+'_FAILED') from exc

    def existing(self):
        if not os.path.lexists(self.path):
            return None
        st = self.path.lstat()
        need((self.folder/'owner').is_file() and stat.S_ISREG(st.st_mode) and st.st_uid==0
             and stat.S_IMODE(st.st_mode)==0o600 and st.st_nlink==1, 'SWAP_UNMANAGED_FILE')
        return st

    def configuration(self, exists):
        need(self.fstab.is_file() and not self.fstab.is_symlink(), 'SWAP_FSTAB_INVALID')
        original = self.fstab.read_bytes()
        text = original.decode(errors='surrogateescape')
        lines = []
        for line in text.splitlines(keepends=True):
            fields = line.split('#', 1)[0].split()
            name = linux_path(fields[0]) if fields else ''
            if MARK in line or name==MANAGED_SWAP or name.startswith('/') and Path(name).resolve()==self.path:
                lines.append(line)
        need(not lines or (exists and len(lines)==1 and lines[0].strip()==ENTRY), 'SWAP_FSTAB_CONFLICT')
        return original

    def set_boot(self, original, enable):
        text = original.decode(errors='surrogateescape')
        if enable and any(line.strip()==ENTRY for line in text.splitlines()):
            return
        lines = [line for line in text.splitlines(keepends=True) if line.strip()!=ENTRY]
        text = ''.join(lines)
        if enable:
            if text and not text.endswith('\n'):
                text += '\n'
            text += ENTRY+'\n'
        write_config(self.fstab, original, text.encode(errors='surrogateescape'))

    def enable(self):
        with self.path.open('rb') as stream:
            st = os.fstat(stream.fileno())
            need(st.st_size>0 and st.st_blocks*512>=st.st_size
                 and os.lseek(stream.fileno(), 0, os.SEEK_HOLE)==st.st_size, 'SWAP_FILE_SPARSE')
        if str(self.path) not in self.active():
            self.command('/usr/sbin/swapon', str(self.path))
        need(str(self.path) in self.active(), 'SWAP_NOT_ACTIVE')

    def disable(self):
        active = self.active()
        row = active.pop(str(self.path), None)
        if row is None:
            return
        used = row['used_bytes']
        available = self.memory()['MemAvailable'] + sum(x['size_bytes']-x['used_bytes'] for x in active.values())
        need(used==0 or available>=used+64*1024**2, 'SWAPOFF_INSUFFICIENT_MEMORY')
        self.command('/usr/sbin/swapoff', str(self.path))
        need(str(self.path) not in self.active(), 'SWAP_STILL_ACTIVE')

    def provision(self, size, existing, original, activate=False):
        amount = size_gib(size)*GIB
        active = str(self.path) in self.active()
        if existing and existing.st_size == amount:
            return
        need(shutil.disk_usage(self.folder).free >= amount+16*1024**2, 'SWAP_INSUFFICIENT_SPACE')
        with tempfile.TemporaryDirectory(prefix='.resize-', dir=self.folder) as tmp:
            new = Path(tmp)/'new'
            previous = Path(tmp)/'previous'
            with new.open('xb') as stream:
                os.fchmod(stream.fileno(), 0o600)
                try:
                    # Check real allocation again before swapon. Btrfs needs a
                    # correctly configured, uncompressed NOCOW extent layout.
                    self.command('/usr/bin/dd', 'if=/dev/zero', f'of={new}', 'bs=1M',
                                 f'count={amount//(1024**2)}', 'conv=fsync', 'status=none', timeout=900)
                except Failure as exc:
                    raise Failure('SWAP_ALLOCATION_FAILED') from exc
            self.command('/usr/sbin/mkswap', str(new))
            if not existing:
                (self.folder/'owner').touch(mode=0o600, exist_ok=True)
            changed = False
            try:
                if existing:
                    self.disable()
                    os.link(self.path, previous)
                os.replace(new, self.path)
                changed = True
                if active or not existing or activate:
                    self.enable()
                if not existing or activate:
                    self.set_boot(original, True)
            except (OSError, Failure):
                try:
                    if changed:
                        self.disable()
                        if existing:
                            os.replace(previous, self.path)
                        else:
                            self.path.unlink()
                    if active:
                        self.enable()
                except (OSError, Failure) as exc:
                    if previous.exists():
                        os.replace(previous, self.folder/'swapfile.previous')
                    raise Failure('SWAP_ROLLBACK_FAILED') from exc
                raise

    def change(self, action, value=None):
        with self.lock():
            if action=='policy':
                atomic_json(self.folder/'recovery.json', recovery_policy(value))
                return self.status()
            if action=='swappiness':
                need(type(value) is int and 0<=value<=200, 'SWAP_INVALID_SWAPPINESS')
                need(not self.sysctl.is_symlink(), 'SWAP_SYSCTL_CONFLICT')
                saved = self.sysctl.read_bytes() if self.sysctl.exists() else None
                need(saved is None or re.fullmatch(rb'# routerforge-swap\nvm\.swappiness = [0-9]+\n', saved),
                     'SWAP_SYSCTL_CONFLICT')
                new = f'{MARK}\nvm.swappiness = {value}\n'.encode()
                write_config(self.sysctl, saved, new)
                try:
                    self.command('/usr/sbin/sysctl', '-w', f'vm.swappiness={value}')
                except Failure:
                    if saved is None:
                        self.sysctl.unlink()
                    else:
                        write_config(self.sysctl, new, saved)
                    raise
                return self.status()
            existing = self.existing()
            original = self.configuration(existing)
            if action=='enable' and (value is not None or not existing):
                size = self.recommended() if value in (None,'auto') else size_gib(value)
                if not existing or existing.st_size!=size*GIB:
                    self.provision(size, existing, original, activate=True)
                    return self.status()
            if action=='size':
                self.provision(self.recommended() if value=='auto' else value, existing, original)
            else:
                need(action in ('enable','disable','remove') and existing, 'SWAP_MANAGED_FILE_MISSING')
                active = str(self.path) in self.active()
                try:
                    if action=='enable':
                        self.enable()
                    else:
                        self.disable()
                    self.set_boot(original, action=='enable')
                except (OSError, Failure):
                    if active:
                        self.enable()
                    else:
                        self.disable()
                    raise
                if action=='remove':
                    self.path.unlink()
            return self.status()

    def recover(self, before, current=None):
        if current is None:
            current = {path:row['type'] for path,row in self.active().items()}
        need(all(current.get(path)==kind for path,kind in before.items()), 'SWAP_TARGET_LOST')
        policy = self.policy()
        if not current and policy['mode']!='preserve':
            size = policy.get('gib','auto')
            if self.existing():
                self.change('size',size)
                self.change('enable')
            else:
                self.change('size',size)
            current = self.active()
            need(str(self.path) in current, 'SWAP_NOT_ACTIVE')
        return {'active':len(current),'policy':policy['mode'],'preserved':len(before)}


def rpc(request):
    manager = SwapManager()
    action = request['action'].removeprefix('swap-')
    fields = {'size': 'gib', 'swappiness': 'value', 'policy': 'policy'}
    field = 'gib' if action=='enable' and 'gib' in request else fields.get(action)
    need(set(request)==({'action', field} if field else {'action'}), 'SWAP_INVALID_REQUEST')
    if action=='status':
        return manager.status()
    need(action in ('size','enable','disable','remove','swappiness','policy'), 'SWAP_INVALID_REQUEST')
    from migration import ROOT, recovery_target_lock
    try:
        lock = recovery_target_lock(private_dir(ROOT))
    except BlockingIOError:
        raise Failure('SWAP_BUSY') from None
    with lock:
        return manager.change(action, request.get(field))


def main():
    parser = argparse.ArgumentParser(prog='rfs swap')
    parser.add_argument('action', choices=('status','size','enable','disable','remove','swappiness','policy'))
    parser.add_argument('value', nargs='?')
    parser.add_argument('gib', nargs='?', type=int)
    parser.add_argument('--human', choices=('ru','en'))
    parser.add_argument('--size', metavar='GIB')
    args = parser.parse_args()
    if args.size is not None and args.action!='enable':parser.error('--size requires enable')
    try:
        request = {'action': 'swap-'+args.action}
        if args.action=='size':
            request['gib'] = 'auto' if args.value=='auto' else int(args.value)
        elif args.action=='swappiness':
            request['value'] = int(args.value)
        elif args.action=='policy':
            request['policy'] = dict(mode=args.value, **({'gib': args.gib} if args.gib is not None else {}))
        elif args.value is not None:
            parser.error('unexpected argument')
        elif args.size is not None:
            request['gib']='auto' if args.size=='auto' else int(args.size.upper().removesuffix('G'))
        value=rpc(request)
        if args.human:
            tr=lambda ru,en:en if args.human=='en' else ru
            print(tr('Рекомендуемый размер','Recommended size'),str(value['recommended_gib'])+' GiB')
            print('swappiness',value['swappiness'])
            print(tr('Политика восстановления','Recovery policy'),value['recovery']['mode'],value['recovery'].get('gib',''))
            for row in value['devices']:
                flags=[tr('Активен','Active') if row['active'] else tr('Выключен','Inactive')]
                if row['boot']:flags.append(tr('при загрузке','at boot'))
                if row['managed']:flags.append('RouterForge')
                size=row['size_bytes'];used=row['used_bytes']
                capacity=f'{used/1024**2:.0f} / {size/1024**2:.0f} MiB' if used is not None else (
                    f'{size/1024**2:.0f} MiB' if size is not None else '—')
                print(row['path'],capacity,' · '.join(flags))
        else:
            print(json.dumps(value, ensure_ascii=False, indent=2))
    except (Failure, OSError, TypeError, ValueError) as exc:
        parser.exit(1, str(exc)+'\n')


if __name__=='__main__':
    main()
