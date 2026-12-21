"""SSH pull for pre-provisioned application services."""
import json
import os
from pathlib import Path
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


def main(lang):
    import backup
    import software_inventory
    os.umask(0o077)
    root = backup.private_dir(Path('/var/lib/routerforge-server/migration'))
    state = root / 'current.json'
    choice = input('1 Start migration / 2 Resume / 3 Cancel / 0 Back > ' if lang == 'en' else
                   '1 Начать миграцию / 2 Продолжить миграцию / 3 Отменить миграцию / 0 Назад > ')
    if choice not in ('1','2','3'):
        return
    with backup.Engine().lock():
        s = json.loads(state.read_text()) if state.exists() else {}
        if choice == '1':
            require(not s or s['phase']=='cancelled', 'Existing operation')
            host = input('Trusted root SSH host > ')
            require(re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9.-]*',host), 'Host')
            s = dict(id=uuid.uuid4().hex,host=host,port=int(input('Port [22] > ') or 22),
                     key=input('Key path [password/default] > '),phase='inventory')
        require(s and s['phase']!='cancelled','No operation')
        job = backup.private_dir(root / s['id'])
        stage = backup.private_dir(job / 'stage')
        print(job)

        def phase(value):
            s['phase'] = value
            backup.atomic_json(state,s)
            print(value,flush=True)
            with (job / 'operation.log').open('a') as log:
                print(backup.utc(),value,file=log)

        phase(s['phase'])
        if choice=='3' and s['phase'] in ('inventory','initial','ready'):
            phase('cancelled')
            return
        ssh = ['ssh','-p',str(s['port']),'-o','ControlMaster=auto','-o','ControlPersist=60',
               '-S',str(job / 'ssh')]
        if s['key']:
            ssh.extend(['-i',s['key']])
        peer = 'root@'+s['host']

        def remote(*args):
            return call(*ssh,peer,shlex.join(args))

        def status(cmd,unit,prop):
            return cmd('systemctl','show','--value','-p',prop,unit).strip()

        if s['phase']=='inventory':
            src,dst = inventory(remote),inventory(call)
            require(src['machine'].strip() and src['machine']!=dst['machine'],'Same machine')
            dst['software'] = software_inventory.scan()
            backup.atomic_json(job/'source.json',src)
            backup.atomic_json(job/'target.json',dst)
            print(src['units'])
            units = sorted(set(input('Preinstalled application units > ').split()))
            names = sorted(set(x.lstrip('/') for x in input('New application directories > ').split()))
            validate(names,units)
            for name in names:
                path = Path('/') / name
                require(not os.path.lexists(path) and path.parent.resolve()==path.parent
                        and path.parent.is_dir(), name)
                remote('test','-d',str(path))
            for unit in units:
                print(remote('systemctl','cat',unit))
                require(status(remote,unit,'ActiveState')=='active' and
                        status(call,unit,'LoadState')=='loaded' and
                        status(call,unit,'ActiveState')=='inactive',unit)
            s.update(machine=src['machine'],units=units,names=names)
            phase('initial')

        require(remote('cat','/etc/machine-id')==s['machine'],'Source changed')
        units = s['units']

        def sync():
            subprocess.run(['rsync','-aHAXR','--partial','--delete','--info=progress2',
                            '-e',shlex.join(ssh),*(peer+':/'+n for n in s['names']),str(stage)+'/'],check=True)

        def control(cmd,stop):
            for unit in units:
                guard = '/etc/systemd/system/'+unit+'.d/90-rfs-'+s['id']+'.conf'
                if stop:
                    cmd('mkdir','-p',os.path.dirname(guard))
                    cmd('sh','-c','printf "[Unit]\\nConditionPathExists=/run/rfs-'+s['id']+
                        '\\n" > '+shlex.quote(guard))
                else:
                    cmd('rm','-f',guard)
            cmd('systemctl','daemon-reload')
            cmd('systemctl','stop' if stop else 'start',*units)
            for delay in ([0] if stop else [2,5,10]):
                time.sleep(delay)
                for unit in units:
                    require(status(cmd,unit,'ActiveState')==('inactive' if stop else 'active'),unit)

        if choice=='3' or s['phase']=='rollback':
            if input('Discard target writes and restart source? ROLLBACK > ')!='ROLLBACK':
                return
            phase('rollback')
            control(call,True)
            if s.get('publishing'):
                move(stage,Path('/'),s['names'],True)
            control(remote,False)
            phase('cancelled')
            return
        if s['phase']=='initial':
            sync()
            phase('ready')
        if s['phase']=='ready':
            if input('Stop selected source units? STOP > ')!='STOP':
                return
            phase('final')
        if s['phase']=='final':
            control(call,True)
            control(remote,True)
            sync()
            s['publishing']=True
            phase('publish')
        if s['phase']=='publish':
            move(stage,Path('/'),s['names'])
            phase('start')
        if s['phase']=='start':
            control(call,False)
            phase('done')
        print('DNS A/AAAA, client endpoints:',s['host'],'->',call('hostname','-I'))


if __name__=='__main__':
    main(sys.argv[1])
