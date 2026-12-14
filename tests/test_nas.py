import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import backup as b

class ManagedNAS(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.base=Path(tmp.name).resolve();self.e=b.Engine(self.base/'engine',restic='/usr/bin/restic')
        self.mounts=self.base/'mounts';p=patch.object(b,'NAS_MOUNTS',self.mounts);p.start();self.addCleanup(p.stop)
        self.source='//nas.example/backups'
        self.spec={'id':'nas-test','repository':self.source,'mount':'rfs/server','backend':'smb','password':'restic-secret','initialize':True,'credentials':{'username':'backup','password':'smb-secret','domain':''}}
    def test_validate_sources(self):
        self.assertEqual(b.nas_validate(self.spec),{'backend':'smb','source':self.source,'folder':'rfs/server'})
        n=dict(self.spec,backend='nfs',repository='nas.example:/volume/backups',credentials=None)
        self.assertEqual(b.nas_validate(n)['backend'],'nfs')
        for spec in [dict(self.spec,repository='//host/share,vers=1.0'),dict(self.spec,repository='//host/share/../x'),dict(self.spec,mount='../x'),dict(self.spec,mount='/root'),dict(self.spec,mount='x//y'),dict(self.spec,credentials={'username':'x\npassword=y','password':'x','domain':''}),dict(n,repository='host:/a/../b'),dict(n,credentials={})]:
            with self.assertRaises(b.Failure):b.nas_validate(spec)
    def test_mount_command_and_no_secret(self):
        st=b.private_dir(b.nas_state(self.e,'nas-test'));pw=st/'smb.credentials';pw.write_text('username=backup\npassword=smb-secret\n');pw.chmod(0o600)
        with patch.object(b,'nas_mount_info',side_effect=[None,('cifs',self.source)]),patch.object(b.Path,'is_file',return_value=True),patch.object(b.subprocess,'run',return_value=subprocess.CompletedProcess([],0)) as run:
            self.assertEqual(b.nas_mount(self.e,'nas-test',b.nas_validate(self.spec)),self.mounts/'nas-test')
            args=run.call_args.args[0];self.assertEqual(args[-2:], [self.source,str(self.mounts/'nas-test')]);self.assertNotIn('smb-secret',' '.join(args));self.assertIn('credentials='+str(pw),args[4]);self.assertIn('vers=3.0',args[4]);self.assertIn('nosuid,nodev,noexec',args[4]);self.assertEqual(run.call_args.kwargs['timeout'],40)
    def test_nfs_command(self):
        n=dict(self.spec,backend='nfs',repository='nas.example:/volume/backups',credentials=None)
        with patch.object(b,'nas_mount_info',side_effect=[None,('nfs4',n['repository'])]),patch.object(b.Path,'is_file',return_value=True),patch.object(b.subprocess,'run',return_value=subprocess.CompletedProcess([],0)) as run:
            b.nas_mount(self.e,'nas-test',b.nas_validate(n));args=run.call_args.args[0]
            self.assertEqual(args[2],'nfs');self.assertIn('vers=4,proto=tcp',args[4]);self.assertNotIn('credentials=',args[4])
    def test_missing_nas_dependency(self):
        with patch.object(b,'nas_mount_info',return_value=None),patch.object(b.Path,'is_file',return_value=False),patch.object(b.subprocess,'run') as command:
            with self.assertRaisesRegex(b.Failure,'NAS_DEPENDENCY_MISSING'):b.nas_mount(self.e,'nas-test',b.nas_validate(self.spec))
            command.assert_not_called()
    def test_wrong_mount_refuses_before_write(self):
        with patch.object(b,'nas_mount_info',return_value=('ext4','/dev/sda')),patch.object(b.subprocess,'run') as command:
            with self.assertRaisesRegex(b.Failure,'NAS_MOUNT_IDENTITY_CHANGED'):b.nas_mount(self.e,'nas-test',b.nas_validate(self.spec))
            command.assert_not_called()
    def test_add_and_remount_contract(self):
        target=self.mounts/'nas-test';target.mkdir(parents=True)
        with patch.object(b,'nas_mount_info',return_value=None),patch.object(b,'nas_mount',return_value=target),patch.object(b.os.path,'ismount',return_value=True),patch.object(self.e,'run',return_value=subprocess.CompletedProcess([],0,'')):
            result=b.rpc(self.e,{'action':'profile-add','spec':self.spec})
        self.assertEqual(result['nas']['source'],self.source);self.assertEqual(result['repository'],str(target/'rfs/server'));self.assertNotIn('secret',json.dumps(result));self.assertEqual((b.nas_state(self.e,'nas-test')/'smb.credentials').stat().st_mode&0o777,0o600)
        self.assertNotIn('secret',json.dumps(self.e.list_profiles()))
        with patch.object(b,'nas_mount',return_value=target) as mount,patch.object(b.os.path,'ismount',return_value=True):
            self.assertEqual(self.e.destination(self.e.profile('nas-test')),target/'rfs/server');mount.assert_called_once()
        with patch.object(b,'nas_mount',side_effect=b.Failure('NAS_MOUNT_FAILED')):
            with self.assertRaisesRegex(b.Failure,'NAS_MOUNT_FAILED'):self.e.destination(self.e.profile('nas-test'))
    def test_attach_failure_never_deletes_remote(self):
        target=self.mounts/'nas-test';repo=target/'rfs/server';repo.mkdir(parents=True);file=repo/'existing';file.write_text('keep')
        with patch.object(b,'nas_mount_info',return_value=None),patch.object(b,'nas_mount',return_value=target),patch.object(b.os.path,'ismount',return_value=True),patch.object(self.e,'run',side_effect=b.Failure('RESTIC_EXIT_1')):
            with self.assertRaises(b.Failure):b.rpc(self.e,{'action':'profile-add','spec':dict(self.spec,initialize=False)})
        self.assertEqual(file.read_text(),'keep');self.assertFalse(self.e.profile_path('nas-test').exists());self.assertFalse(b.nas_state(self.e,'nas-test').exists())
    def test_repository_path_mismatch(self):
        st=b.private_dir(b.nas_state(self.e,'nas-test'));b.atomic_json(st/'mount.json',b.nas_validate(self.spec))
        with patch.object(b,'nas_mount') as mount:
            with self.assertRaisesRegex(b.Failure,'NAS_PROFILE_MISMATCH'):b.nas_ensure(self.e,{'id':'nas-test','repository':'/tmp/unrelated','mount':str(self.mounts/'nas-test')})
            mount.assert_not_called()

if __name__=='__main__':unittest.main()
