"""Manage RFS-owned incoming allowances using the installed UFW backend."""
import argparse
import fcntl
import ipaddress
import os
from pathlib import Path
import re
import shlex
import subprocess


TAG = 'RouterForge-ports'
ENV = {'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C'}


def command(*args):
    p = subprocess.run(args,capture_output=True,text=True,env=ENV,timeout=30)
    if p.returncode:
        raise ValueError((p.stderr or p.stdout).strip() or 'PORT_COMMAND_FAILED')
    return p.stdout


def port_range(value):
    if not re.fullmatch(r'[0-9]{1,5}(?:[-:][0-9]{1,5})?',value):
        raise ValueError('PORT_RANGE_INVALID')
    first, _, last = value.replace('-',':').partition(':')
    lo, hi = int(first), int(last or first)
    if not 1<=lo<=hi<=65535:
        raise ValueError('PORT_RANGE_INVALID')
    return str(lo) if lo==hi else f'{lo}:{hi}'


def address(value):
    if value=='any':
        return value
    network=ipaddress.ip_network(value,strict=False)
    if '%' in value:
        raise ValueError('PORT_SOURCE_INVALID')
    return str(network.network_address) if network.num_addresses==1 else str(network)


def allow_spec(args):
    """Parse only unconditional incoming allowances with destination any."""
    if not args or args.pop(0)!='allow':
        return None
    if args and args[0]=='in':
        args.pop(0)
    fields={}
    keys={'from','to','port','proto','comment'}
    if args and re.fullmatch(r'[0-9:]+/(?:tcp|udp)',args[0]):
        fields['port'],fields['proto']=args.pop(0).split('/')
    while args:
        key=args.pop(0)
        if key not in keys or key in fields or not args:
            return None
        fields[key]=args.pop(0)
    if not {'port','proto'}<=fields.keys() or fields['proto'] not in ('tcp','udp') or fields.get('to','any')!='any':
        return None
    try:
        return (port_range(fields['port']),fields['proto'],address(fields.get('from','any'))),fields.get('comment')
    except ValueError:
        return None


def configured(call):
    rules={}
    for line in call('ufw','show','added').splitlines():
        if not line.startswith('ufw '):
            continue
        args=shlex.split(line)
        found=allow_spec(args[1:])
        if found:
            rule,comment=found
            rules.setdefault(rule,[]).append(comment)
    return rules


def change(action, port, proto, source, call=command):
    port,source=port_range(port),address(source)
    if 'Status: active' not in call('ufw','status','verbose').splitlines():
        raise ValueError('PORT_UFW_INACTIVE')
    schemes=('tcp','udp') if proto=='both' else (proto,)
    if action=='close' and 'tcp' in schemes:
        lo, _, hi=port.partition(':')
        ssh={22}
        for line in call('ss','-H','-ltnp').splitlines():
            fields=line.split()
            if len(fields)>5 and '"sshd"' in line:
                local=fields[3].rpartition(':')[2]
                if local.isdecimal():ssh.add(int(local))
        if any(int(lo)<=p<=int(hi or lo) for p in ssh):
            raise ValueError('PORT_SSH_PROTECTED')
    rules=configured(call)
    commands=[]
    for scheme in schemes:
        rule=(port,scheme,source)
        owned=rules.get(rule,[])
        # A family-specific allowance and an all-family allowance can overlap.
        if source in ('any','0.0.0.0/0','::/0'):
            overlap={'any','0.0.0.0/0','::/0'}-{source} if source=='any' else {'any'}
            if any(rules.get((port,scheme,other)) for other in overlap):
                raise ValueError('PORT_EXISTING_RULE')
        if owned and owned!=[TAG]:
            raise ValueError('PORT_EXISTING_RULE')
        if (action=='open')==bool(owned):
            continue
        commands.append(['allow','from',source,'to','any','port',port,'proto',scheme,'comment',TAG])
    applied=[]
    def apply(verb, spec):
        call('ufw','--force',*(['delete'] if verb=='close' else []),*spec)
    try:
        for spec in commands:
            apply(action,spec)
            applied.append(spec)
        current=configured(call)
        for spec in applied:
            rule,_=allow_spec(spec.copy())
            expected=[TAG] if action=='open' else []
            if current.get(rule,[])!=expected:
                raise ValueError('PORT_RULE_CHANGE_UNCONFIRMED')
    except (ValueError,OSError,subprocess.SubprocessError):
        current=configured(call)
        for spec in reversed(applied):
            rule,_=allow_spec(spec.copy())
            expected=[TAG] if action=='open' else []
            if current.get(rule,[])==expected:
                apply('close' if action=='open' else 'open',spec)
        raise


def main():
    parser=argparse.ArgumentParser(prog='rfs ports')
    parser.add_argument('action',choices=('listen','status','open','close'))
    parser.add_argument('port',nargs='?')
    parser.add_argument('--proto',choices=('tcp','udp','both'),default='tcp')
    parser.add_argument('--from',dest='source',default='any')
    args=parser.parse_args()
    try:
        if args.action=='listen':
            for family in ('-4','-6'):
                print('IPv'+family[1:],flush=True)
                print(command('ss',family,'-ltnup'),end='')
        elif args.action=='status':
            print(command('ufw','status','verbose'),end='')
            print(command('ufw','show','added'),end='')
        else:
            if not args.port or os.geteuid()!=0:
                raise ValueError('PORT_OR_ROOT_REQUIRED')
            fd=os.open('/run/lock/routerforge-ports.lock',os.O_CREAT|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_RDWR,0o600)
            with os.fdopen(fd,'rb') as lock:
                fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
                change(args.action,args.port,args.proto,args.source)
            print(command('ufw','status','verbose'),end='')
    except (ValueError,OSError,subprocess.SubprocessError) as exc:
        parser.exit(1,str(exc)+'\n')


if __name__=='__main__':
    main()
