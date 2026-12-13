import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import shutil
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import backup

class EngineTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.e = backup.Engine(self.base / 'engine')
        self.repo = self.base / 'repository'; self.repo.mkdir()
        self.src = self.base / 'data'; self.src.mkdir()
    def test_exact_snapshot(self):
        with self.assertRaisesRegex(backup.Failure, 'EXACT_FULL_SNAPSHOT'): self.e.restore({}, 'latest')
    def test_mount_unavailable(self):
        with self.assertRaisesRegex(backup.Failure, 'REQUIRED_MOUNT'): self.e.add('nas',str(self.repo),str(self.base),'test',True)
    def test_profile_name(self):
        with self.assertRaisesRegex(backup.Failure, 'INVALID_PROFILE_ID'): self.e.profile_path('../escape')
    def test_nonempty_init(self):
        (self.repo/'file').touch()
        with self.assertRaisesRegex(backup.Failure, 'INIT_REQUIRES_EMPTY'): self.e.add('local',str(self.repo),None,'test',True)
    def test_excludes(self):
        with patch.object(self.e,'list_profiles',return_value=[{'repository':str(self.repo)}]):
            plan = self.e.plan('system',[])
            self.assertIn(str(self.repo),plan['excludes']); self.assertIn(str(self.e.root),plan['excludes'])
            self.assertTrue(plan['one_file_system']); self.assertEqual(plan['consistency'],'live-filesystem')
            with self.assertRaisesRegex(backup.Failure,'EXCLUDED_SOURCE'): self.e.plan('files',[str(self.repo)])
    def test_lock(self):
        with self.e.lock():
            with self.assertRaisesRegex(backup.Failure,'BACKUP_ENGINE_BUSY'):
                with self.e.lock(): pass
    def test_failed_job(self):
        with self.assertRaisesRegex(backup.Failure,'RESTIC_EXIT_3'):
            with self.e.job('backup','local'): raise backup.Failure('RESTIC_EXIT_3')
        self.assertEqual(self.e.history()[0]['state'],'failed')
    @unittest.skipUnless(shutil.which('restic'), 'Restic required for real integration')
    def test_real_restic(self):
        # Temporary test data may live in /tmp; production exclusions stay unchanged.
        with patch.object(backup,'EXCLUDED',()):
            spec=self.e.add('local',str(self.repo),None,'fixture-password-only',True)
            self.assertEqual((self.e.profile_path('local')/'password').stat().st_mode & 0o777,0o600)
            (self.src/'data.bin').write_bytes(b'RF first snapshot\x00'*1000)
            self.e.backup(spec,'files',[str(self.src)])
            first=self.e.history()[0]['snapshot']
            (self.src/'data.bin').write_bytes(b'RF second snapshot\x00'*1000)
            self.e.backup(spec,'files',[str(self.src)])
            second=self.e.history()[0]['snapshot']; self.assertNotEqual(first,second)
            self.e.check(spec)
            self.e.restore(spec,first)
            target=Path(self.e.history()[0]['target'])
            self.assertEqual((target/self.src.relative_to('/')/'data.bin').read_bytes(),b'RF first snapshot\x00'*1000)
            self.assertEqual((self.src/'data.bin').read_bytes(),b'RF second snapshot\x00'*1000)
            e2=backup.Engine(self.base/'other-engine')
            e2.add('reattach',str(self.repo),None,'fixture-password-only',False)
            self.assertEqual(len(__import__('json').loads(e2.run(e2.profile('reattach'),'snapshots','--json',capture=True).stdout)),2)

if __name__=='__main__': unittest.main()
