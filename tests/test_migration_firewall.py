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
