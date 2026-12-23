"""Real OpenSSH + rsync across a veth, with UFW and two independent input hooks."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
import uuid

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import migration as m


class RestrictedTransport(unittest.TestCase):
    def setUp(self):
        suffix=uuid.uuid4().hex[:8]
        self.ns='rfs-source-'+suffix
        self.host='192.0.2.1'
        self.peer='192.0.2.2'
        self.other='192.0.2.3'
        self.veth='rfs'+suffix
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        m.call('ip','netns','add',self.ns)
        self.addCleanup(m.call,'ip','netns','delete',self.ns)
        m.call('ip','link','add',self.veth,'type','veth','peer','name','inside','netns',self.ns)
        self.addCleanup(m.call,'ip','link','delete',self.veth)
        for ip in (self.peer,self.other):m.call('ip','addr','add',ip+'/29','dev',self.veth)
        m.call('ip','link','set',self.veth,'up')
        self.inside('ip','addr','add',self.host+'/29','dev','inside')
        for dev in ('inside','lo'):self.inside('ip','link','set',dev,'up')
        # UFW writes its configuration in a private mount namespace only.
        self.inside('unshare','--mount','--propagation','private','bash','-ec',"""
            cp -a /etc/ufw "$1/ufw"
            mount --bind "$1/ufw" /etc/ufw
            ufw default deny incoming
            ufw --force enable
            LC_ALL=C ufw status verbose | grep 'Status: active'
        """,'ufw-test',str(self.root))
        self.inside('iptables','-N','RFS-AntiScan')
        self.inside('iptables','-A','RFS-AntiScan','-p','tcp','--syn','-j','DROP')
        self.inside('iptables','-I','ufw-before-input','1','-j','RFS-AntiScan')
        self.assertIn('-P INPUT DROP',self.inside('iptables','-S','INPUT'))
        self.inside('nft','add','table','inet','fixture')
        self.inside('nft','add','chain','inet','fixture','incoming','{ type filter hook input priority 5; policy drop; }')
        self.baseline=self.inside('iptables','-S')
        self.original=self.inside('nft','list','table','inet','fixture')
        print('UFW active / INPUT DROP / ufw-before-input -> RFS-AntiScan / nft inet DROP',flush=True)

    def inside(self,*args):
        return m.call('ip','netns','exec',self.ns,*args)

    def grant(self,ttl=120):
        issue=m.api_issue()
        folder=m.API_RUN/issue['ticket']
        self.addCleanup(m.api_expire,issue['ticket'])
        grant=m.api_grant(issue['public'],self.peer,ttl=ttl,namespace='/run/netns/'+self.ns)
        self.addCleanup(m.api_revoke,grant['lease'])
        (folder/'key').rename(folder/'identity')
        (folder/'known').write_text('rfs-peer '+grant['hostKey']+'\n')
        spec=dict(grant,run=issue['ticket'],host=self.host,user='root')
        ssh,peer=m.api_transport(spec)
        ssh[ssh.index('ConnectTimeout=15')]='ConnectTimeout=3'
        return grant,ssh,peer,folder

    def clean(self,grant):
        folder=m.lease_folder(grant['lease'])
        for _ in range(80):
            if not folder.exists():break
            time.sleep(.2)
        self.assertFalse(folder.exists())
        self.assertNotIn(':'+str(grant['port'])+' ',self.inside('ss','-lnt'))
        self.assertEqual(self.baseline,self.inside('iptables','-S'))
        self.assertEqual(self.original,self.inside('nft','list','table','inet','fixture'))
        self.assertTrue(m.api_revoke(grant['lease'])['revoked'])

    def test_scoped_transfer_retry_and_cancel(self):
        grant,ssh,peer,folder=self.grant()
        m.transport_probe(ssh,peer)
        other=ssh+['-b',self.other]
        with self.assertRaisesRegex(ValueError,'MIGRATION_SSH_TIMEOUT'):m.transport_probe(other,peer)
        owner=m.hold_lease(ssh,peer,grant['lease'])
        sample=self.root/'file'
        sample.write_bytes(os.urandom(65536))
        target=self.root/'restored'
        m.call('rsync','-a','-e',m.shlex.join(ssh),peer+':'+str(sample),str(target))
        self.assertEqual(sample.read_bytes(),target.read_bytes())
        self.assertTrue(m.release_lease(owner))
        self.clean(grant)
        m.api_expire(folder.name)
        self.assertFalse((folder/'identity').exists())
        grant,ssh,peer,_=self.grant()
        m.transport_probe(ssh,peer)
        m.api_revoke(grant['lease'])
        self.clean(grant)

    def test_denied_wrong_host_and_timeout(self):
        grant,ssh,peer,folder=self.grant()
        other=m.api_issue()
        self.addCleanup(m.api_expire,other['ticket'])
        key=folder/'identity'
        bad=list(ssh);bad[bad.index(str(key))]=str(m.API_RUN/other['ticket']/'key')
        with self.assertRaisesRegex(ValueError,'MIGRATION_SSH_AUTH_FAILED'):m.transport_probe(bad,peer)
        (folder/'known').write_text('rfs-peer '+other['public']+'\n')
        with self.assertRaisesRegex(ValueError,'MIGRATION_SSH_HOST_KEY_MISMATCH'):m.transport_probe(ssh,peer)
        m.api_revoke(grant['lease'])
        self.clean(grant)

    def test_stream_pause_resume(self):
        import backup
        from concurrent.futures import ThreadPoolExecutor
        from unittest.mock import patch
        import hashlib
        ident='a'*32
        job=self.root/ident
        stage=job/'stage'
        stage.mkdir(parents=True)
        data=self.root/'payload'
        # Distinct blocks prevent an all-zero sparse fixture from matching
        # almost the whole file against a tiny retained prefix on resume.
        with data.open('wb') as f:
            for _ in range(512):f.write(os.urandom(4*1024**2))
        dest=stage/str(data)[1:]
        size=data.stat().st_size
        self.assertEqual(size,2**31)
        print(m.call('rsync','--version').splitlines()[0],flush=True)
        parse=m.api_progress
        samples_seen=[]
        def record(line):
            if '%' in line and len(samples_seen)<4:
                samples_seen.append(line[:160])
                print('RSYNC SAMPLE',repr(line[:160]),flush=True)
            return parse(line)
        original=m.api_transfer
        results=[]
        def limited(argv,*args,**kwargs):
            result=original([argv[0],'--bwlimit=32768',*argv[1:]],*args,**kwargs)
            if not kwargs.get('scan'):results.append(result.stdout)
            return result
        with patch.object(m,'api_progress',record),patch.object(m,'ROOT',self.root),patch.object(m,'API_RUN',backup.private_dir(self.root/'run')),patch.object(m,'api_transfer',limited),ThreadPoolExecutor(1) as pool:
            for attempt in range(2):
                grant,ssh,peer,folder=self.grant(ttl=300)
                owner=m.hold_lease(ssh,peer,grant['lease'])
                run=folder.name
                task=dict(run=run,op='resume',started=time.time(),streaming=True,running=True)
                backup.atomic_json(self.root/'api.json',task)
                backup.atomic_json(self.root/'current.json',dict(apiRun=run,phase='initial',id=ident))
                work=None
                try:
                    with m.migration_lock(self.root):
                        work=pool.submit(m.sync,ssh,peer,stage,[str(data)],False)
                        samples=set()
                        for _ in range(160):
                            if work.done():work.result();self.fail('No progress before exit')
                            status=m.api_rpc(dict(action='migration-status'))
                            row=status['transfer']
                            if row.get('bytes') and row.get('eta') and row.get('speed'):
                                samples.add(row['bytes'])
                                if len(samples)>=2 and row['bytes']>64*1024**2:break
                            time.sleep(.2)
                        self.assertGreaterEqual(len(samples),2,row)
                        self.assertEqual(row['total'],size)
                        self.assertGreater(row['average'],0)
                        self.assertGreater(row['percent'],0)
                        self.assertTrue(status['events'])
                        print('LIVE',attempt,row,flush=True)
                        if not attempt:
                            before=time.monotonic()
                            with self.assertRaisesRegex(ValueError,'STALE'):
                                m.request_sync(job,'b'*32,'pause')
                            m.api_rpc(dict(action='migration-pause',id=ident,run=run))
                            with self.assertRaises(m.TransferStopped):work.result(timeout=10)
                            print('PAUSE seconds',time.monotonic()-before,flush=True)
                            self.assertLess(time.monotonic()-before,10)
                            partial=dest.stat().st_size
                            self.assertTrue(0<partial<size)
                        else:work.result(timeout=200)
                finally:
                    if work is not None and not work.done():
                        try:m.request_sync(job,run,'pause')
                        except ValueError:pass
                        work.exception(timeout=12)
                    released=m.release_lease(owner)
                    if sys.exc_info()[0] is None:self.assertTrue(released)
                    self.clean(grant)
                    m.api_expire(run)
                    self.assertFalse((folder/'identity').exists())
                if not attempt:
                    backup.atomic_json(self.root/'api.json',dict(task,running=False,paused=True))
                    self.assertEqual(m.api_status()['outcome'],'paused')
            print('VERIFY partial',partial,'stats',results,flush=True)
            self.assertGreater(results[0]['Matched data'],partial//2)
            self.assertLess(results[0]['Literal data'],size-partial//2)
            for path in (data,dest):
                with path.open('rb') as f:
                    digest=hashlib.file_digest(f,'sha256').digest()
                    if path==data:expected=digest
                    else:self.assertEqual(digest,expected)
            dest.unlink()
            grant,ssh,peer,folder=self.grant()
            owner=m.hold_lease(ssh,peer,grant['lease'])
            run=folder.name
            backup.atomic_json(self.root/'api.json',dict(task,run=run,started=time.time()))
            backup.atomic_json(self.root/'current.json',dict(apiRun=run,phase='initial',id=ident))
            try:
                with m.migration_lock(self.root):
                    work=pool.submit(m.sync,ssh,peer,stage,[str(data)],False)
                    for _ in range(100):
                        current=m.api_status()['transfer']
                        if current.get('bytes'):break
                        time.sleep(.2)
                    self.assertTrue(current.get('bytes'))
                    m.api_rpc(dict(action='migration-stop',id=ident,run=run))
                    with self.assertRaisesRegex(m.TransferStopped,'stop'):work.result(timeout=10)
                    m.clear_initial(job)
                    self.assertFalse(stage.exists())
                    self.assertEqual(data.stat().st_size,size)
            finally:
                self.assertTrue(m.release_lease(owner))
                self.clean(grant)
                m.api_expire(run)

    def test_worker_disconnect(self):
        grant,ssh,peer,_=self.grant()
        owner=m.hold_lease(ssh,peer,grant['lease'])
        owner.kill()
        owner.wait()
        self.clean(grant)

    def test_refused(self):
        import socket
        with socket.socket() as sock:
            sock.bind((self.peer,0))
            port=str(sock.getsockname()[1])
            with self.assertRaisesRegex(ValueError,'MIGRATION_SSH_REFUSED'):
                m.transport_probe(['ssh','-p',port,'-o','BatchMode=yes'],'root@'+self.peer)

    def test_nft_only_no_base_chain(self):
        # A fresh network namespace, no iptables shim or default INPUT hook.
        m.call('unshare','--net',sys.executable,'-B','-c', '''
import migration as m,shutil
from unittest.mock import patch
nft=shutil.which("nft")
with patch.object(shutil,"which",lambda name:nft if name=="nft" else None):
    args=("a"*32,"192.0.2.2",45000)
    m.lease_rules(*args,True)
    assert "ip saddr != 192.0.2.2 tcp dport 45000 drop" in m.call(nft,"list","ruleset")
    m.lease_rules(*args,False)
    m.lease_rules(*args,False)
    assert "rfs_lease" not in m.call(nft,"list","ruleset")
''')

    def test_expiry(self):
        grant,ssh,peer,_=self.grant(ttl=5)
        m.transport_probe(ssh,peer)
        self.clean(grant)


if __name__=='__main__':unittest.main()
