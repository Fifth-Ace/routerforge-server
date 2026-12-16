"""Common SFTP credential export and persistent dependency worker contracts."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
from types import SimpleNamespace
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import backup as b
import management as m

class SharedStorage(unittest.TestCase):
    def test_export_and_authorization(self):
        with tempfile.TemporaryDirectory() as d:
            e=b.Engine(Path(d)/'engine');p=b.private_dir(e.profile_path('DSNAS'))
            spec={'id':'DSNAS','format':'rff','backend':'sftp','repository':'sftp:rfs-fixture:/Backups/DS1','sftp':{'host':'nas.example','port':22022,'username':'fixture-user','auth':'password','fingerprint':'SHA256:'+'A'*43}}
            b.atomic_json(p/'profile.json',spec);b.sftp_private(p/'sftp-password','fixture-password\n')
            exported=b.shared_storage_export(e,'DSNAS')
            self.assertEqual(exported,{'profile':spec,'secret':'fixture-password'})
            self.assertNotIn('fixture-password',json.dumps(b.rpc(e,{'action':'profiles'})))
            with self.assertRaises(b.Failure):b.rpc(e,{'action':'shared-storage-export','profile':'DSNAS'})
            req={'action':'shared-storage-export','profile':'DSNAS'}
            with patch.object(m,'native_full_enabled',return_value=False),patch.object(m.subprocess,'run') as call:
                self.assertEqual(m.backup_rpc(req),{'ok':False,'error':'RFS_FULL_ACCESS_DISABLED'});call.assert_not_called()
            with patch.object(m,'native_full_enabled',return_value=True),patch.object(m.subprocess,'run',return_value=SimpleNamespace(returncode=0,stdout=json.dumps({'ok':True,'result':exported}).encode())) as call:
                self.assertEqual(m.backup_rpc(req)['result'],exported)
                self.assertEqual(call.call_args.args[0][-2:],['shared-storage-export','DSNAS']);self.assertEqual(call.call_args.kwargs['input'],b'')
            (p/'sftp-password').chmod(0o644)
            with self.assertRaises(b.Failure):b.shared_storage_export(e,'DSNAS')
    def test_dependency_worker(self):
        with tempfile.TemporaryDirectory() as d:
            e=b.Engine(Path(d)/'engine')
            with self.assertRaises(b.Failure):b.rpc(e,{'action':'dependency-install','name':'bash;id'})
            with patch.object(b.subprocess,'run') as launch:
                row=b.rpc(e,{'action':'dependency-install','name':'restic'})
                self.assertEqual(row['state'],'queued');self.assertEqual(row['operation'],'dependency-install');self.assertEqual(row['profile'],'restic');self.assertIn('execute',launch.call_args.args[0]);self.assertEqual(row['id'],launch.call_args.args[0][-1])
            with self.assertRaisesRegex(b.Failure,'DEPENDENCY_INSTALL_NOT_CANCELLABLE'):b.cancel(e,row['id'])
            with patch.object(b,'install_dependency') as install:
                b.execute(e,row['id']);install.assert_called_once_with('restic')
            self.assertEqual(b.run_get(e,row['id'])['state'],'success')
    def test_fixed_apt_and_verify(self):
        with patch.object(b,'dependency_status',side_effect=[{'restic':False},{'restic':True}]),patch.object(b.shutil,'which',return_value='/usr/bin/restic'),patch.object(b.subprocess,'run') as call:
            b.install_dependency('restic')
            self.assertEqual(call.call_args_list[0].args[0],['/usr/bin/apt-get','update'])
            args=call.call_args_list[1].args[0];self.assertIn('--no-remove',args);self.assertEqual(args[-2:],['install','restic']);self.assertNotIn('upgrade',args)
            self.assertEqual(call.call_args_list[2].args[0],['/usr/bin/restic','version'])
        with patch.object(b,'dependency_status',return_value={'rff':False}),patch.object(b.subprocess,'run'):
            with self.assertRaisesRegex(b.Failure,'DEPENDENCY_VERIFY_FAILED'):b.install_dependency('rff')

if __name__=='__main__':unittest.main()
