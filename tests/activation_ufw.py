"""Run only on the dedicated disposable Actions VM."""
import os
from pathlib import Path
import subprocess
import contextlib
import sys
import tempfile
import uuid

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import migration as m

if __name__=='__main__':
    assert os.environ.get('RFS_TEST_UFW')=='disposable'
    def errors(kind,error,tb):
        if isinstance(error,subprocess.CalledProcessError):print(error.stdout,error.stderr,flush=True)
        sys.__excepthook__(kind,error,tb)
    sys.excepthook=errors
    call=m.call
    with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as cleanup:
        job=Path(tmp)/uuid.uuid4().hex
        etc=job/'stage/etc'
        etc.mkdir(parents=True)
        for path in m.FIREWALL_FILES:
            m.copy_tree(Path(path),job/'stage'/path[1:])
        sets={'4':('inet','198.51.100.91','before.rules','ufw-before-input'),
              '6':('inet6','2001:db8::91','before6.rules','ufw6-before-input')}
        with (etc/'ipset.conf').open('w') as stream:
            for family,(kind,addr,file,chain) in sets.items():
                name='SCANNERS-BLOCK-V'+family
                print('create',name,'hash:ip family',kind,file=stream)
                print('add',name,addr,file=stream)
                rules=etc/'ufw'/file
                line=f'-A {chain} -m set --match-set {name} src -j DROP\n'
                rules.write_text(rules.read_text().replace('\nCOMMIT','\n'+line+'COMMIT',1))
        m.copy_tree(etc/'ipset.conf',Path('/etc/ipset.conf'))
        call('ip','netns','add','client')
        call('ip','link','add','dest','type','veth','peer','name','client0','netns','client')
        call('ip','addr','add','192.0.2.1/30','dev','dest')
        call('ip','link','set','dest','up')
        call('ip','-n','client','addr','add','192.0.2.2/30','dev','client0')
        call('ip','-n','client','link','set','client0','up')
        call('useradd','-m','rfstest')
        key=str(job/'key')
        call('ssh-keygen','-q','-t','ed25519','-N','','-f',key)
        auth=Path('/home/rfstest/.ssh/authorized_keys')
        auth.parent.mkdir()
        m.copy_tree(Path(key+'.pub'),auth)
        call('chown','-R','rfstest:rfstest',str(auth.parent))
        call('systemctl','start','ssh.service')
        def check():
            for family,(_,addr,_,_) in sets.items():
                name='SCANNERS-BLOCK-V'+family
                call('ipset','test',name,addr)
                assert name in call('iptables-save' if family=='4' else 'ip6tables-save')
            assert 'Status: active' in call('ufw','status')
            assert call('ip','netns','exec','client','ssh','-i',key,'-p','22','-o','BatchMode=yes',
                        '-o','ConnectTimeout=5','-o','StrictHostKeyChecking=accept-new','rfstest@192.0.2.1','id','-un').strip()=='rfstest'
        src=dict(runtime=dict(firewall=dict(active=True)))
        assert 'SCANNERS-BLOCK' not in call('ipset','list','-name')
        print('Activating UFW',flush=True)
        cleanup.callback(m.firewall_restore,job)
        m.activate_firewall(job,src,{},[])
        check()
        # Emulate volatile kernel state loss on boot, then use systemd only.
        print('Testing systemd restart',flush=True)
        call('systemctl','stop','ufw.service')
        for family in sets:call('ipset','destroy','SCANNERS-BLOCK-V'+family)
        call('systemctl','start','ufw.service')
        check()
        unit='rfs-test-app.service'
        (Path('/run/systemd/system')/unit).write_text('[Service]\nExecStartPre=/usr/sbin/ipset test SCANNERS-BLOCK-V4 198.51.100.91\nExecStartPre=/usr/sbin/ipset test SCANNERS-BLOCK-V6 2001:db8::91\nExecStart=/bin/sleep infinity\n')
        m.start_applications(job,src,[unit])
        m.unit_status(call,unit)
        print('ANTISCAN PASS / populated v4 + v6 / UFW systemd restart / SSH 22 veth / app active')
