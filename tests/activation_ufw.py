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
        import backup,https_api as h,monitor,threading,secrets
        backend=monitor.Server(('127.0.0.1',18765),secrets.token_hex(32))
        threading.Thread(target=backend.serve_forever,daemon=True).start()
        cleanup.callback(backend.shutdown)
        host='control.example.test'
        settings=dict(host=host,port=2233,cert=str(job/'cert.pem'),key=str(job/'key.pem'),enabled=True,automatic=False)
        call('openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN='+host,
             '-addext','subjectAltName=DNS:'+host,'-keyout',settings['key'],'-out',settings['cert'])
        os.environ['SSL_CERT_FILE']=settings['cert']
        h.STATE.mkdir(mode=0o700,parents=True,exist_ok=True)
        backup.atomic_json(h.STATE/'settings.json',settings)
        h.write_config(h.render(settings).encode())
        call('systemctl','restart','nginx')
        call('ufw','allow','from','192.0.2.2','to','192.0.2.99','port','8642','proto','tcp')
        call('ufw','deny','8899/tcp')
        call('ufw','allow','5354/udp')
        for path in m.FIREWALL_FILES:
            m.copy_tree(Path(path),job/'stage'/path[1:])
        call('ufw','--force','reset')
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
            status=call('ufw','status')
            assert all(x in status for x in ('Status: active','192.0.2.1','8642','8899','5354','(v6)')),status
            assert '192.0.2.99' not in status
            assert 'rfs-monitor' in call('ip','netns','exec','client','curl','-fsS','--noproxy','*',
                '--connect-timeout','5','--cacert',settings['cert'],'--resolve',host+':2233:192.0.2.1',
                'https://'+host+':2233/api/v1/health')
            assert call('ip','netns','exec','client','ssh','-i',key,'-p','22','-o','BatchMode=yes',
                        '-o','ConnectTimeout=5','-o','StrictHostKeyChecking=accept-new','rfstest@192.0.2.1','id','-un').strip()=='rfstest'
        src=dict(public_ipv4=['192.0.2.99'],runtime=dict(firewall=dict(active=True)))
        assert 'SCANNERS-BLOCK' not in call('ipset','list','-name')
        print('Activating UFW',flush=True)
        cleanup.callback(m.firewall_restore,job)
        m.activate_firewall(job,src,dict(public_ipv4=['192.0.2.1']),[])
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
        print('ANTISCAN PASS / populated v4 + v6 / UFW systemd restart / SSH 22 veth / HTTPS 2233 / user rules / app active')
