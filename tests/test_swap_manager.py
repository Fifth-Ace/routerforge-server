import os
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch
import sys

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import backup
import swap_manager as swap


class SwapPolicy(unittest.TestCase):
    def setUp(self):
        self.base=tempfile.TemporaryDirectory()
        self.addCleanup(self.base.cleanup)
        root=Path(self.base.name)
        self.proc=root/'proc'
        (self.proc/'sys/vm').mkdir(parents=True)
        (self.proc/'sys/vm/swappiness').write_text('60\n')
        (self.proc/'meminfo').write_text('MemTotal: 12582912 kB\nMemAvailable: 8192 kB\n')
        (self.proc/'swaps').write_text('Filename Type Size Used Priority\n/dev/sda2 partition 2048 2048 -2\n')
        self.manager=swap.SwapManager(root,self.proc)
        self.manager.fstab.parent.mkdir()
        self.manager.fstab.write_text('/dev/sda2 none swap sw 0 0\n')

    def test_inventory_and_conflict(self):
        status=self.manager.status()
        self.assertEqual(status['recommended_gib'],16)
        self.assertEqual(status['swappiness'],60)
        self.assertTrue(status['devices'][0]['active'])
        self.assertTrue(status['devices'][0]['boot'])
        self.assertFalse(status['devices'][0]['managed'])
        with self.assertRaisesRegex(backup.Failure,'SWAP_TARGET_LOST'):
            self.manager.recover({'/dev/missing':'partition'})
        self.manager.fstab.write_text(backup.MANAGED_SWAP+' none\n')
        with self.assertRaisesRegex(backup.Failure,'SWAP_FSTAB_CONFLICT'):
            self.manager.change('size',1)

    def test_sparse_file_and_impossible_swapoff(self):
        path=self.manager.path
        path.parent.mkdir(parents=True)
        with path.open('wb') as stream:
            stream.truncate(1024**2)
        with self.assertRaisesRegex(backup.Failure,'SWAP_FILE_SPARSE'):
            self.manager.enable()
        (self.proc/'swaps').write_text(f'Filename Type Size Used Priority\n{path} file 102400 98304 -1\n')
        with patch.object(self.manager,'command') as command:
            with self.assertRaisesRegex(backup.Failure,'SWAPOFF_INSUFFICIENT_MEMORY'):
                self.manager.disable()
            command.assert_not_called()

    def test_resize_restores_original_inode_and_boot_on_activation_error(self):
        with patch.object(swap,'GIB',1024**2):
            folder=backup.private_dir(self.manager.folder)
            (folder/'owner').touch()
            path=self.manager.path
            path.write_bytes(b'original')
            path.chmod(0o600)
            original=path.stat().st_ino
            self.manager.fstab.write_text(swap.ENTRY+'\n')
            self.manager.active=lambda: {str(path):{'type':'file'}}
            def command(*args,**kwargs):
                if Path(args[0]).name=='dd':
                    target=next(arg[3:] for arg in args if arg.startswith('of='))
                    Path(target).write_bytes(b'replacement')
            with patch.object(self.manager,'command',side_effect=command),patch.object(self.manager,'disable'), \
                    patch.object(self.manager,'enable',side_effect=[backup.Failure('SWAP_SWAPON_FAILED'),None]):
                with self.assertRaisesRegex(backup.Failure,'SWAP_SWAPON_FAILED'):
                    self.manager.change('size',2)
            self.assertEqual(path.stat().st_ino,original)
            self.assertEqual(path.read_bytes(),b'original')
            self.assertEqual(self.manager.fstab.read_text(),swap.ENTRY+'\n')

    @unittest.skipUnless(shutil.which('rsync'),'rsync needed')
    def test_legacy_rff_stage_excludes_configured_swap(self):
        root=self.manager.fstab.parent.parent
        app=root/'srv/app'
        app.mkdir(parents=True)
        (app/'live').write_text('application')
        (app/'old swap').write_text('source swap')
        self.manager.fstab.write_text(r'/srv/app/old\040swap none swap sw 0 0'+'\n')
        with tempfile.TemporaryDirectory() as target:
            path=Path(target).resolve()
            (path/'srv').mkdir()
            backup.deploy_copy_item(root,{'name':'/srv/app'},path)
            self.assertEqual((path/'srv/app/live').read_text(),'application')
            self.assertFalse((path/'srv/app/old swap').exists())
            (app/'added').write_text('application update')
            backup.env_merge_restore(root,{'name':'/srv/app','policy':'missing-only'},path,{})
            self.assertEqual((path/'srv/app/added').read_text(),'application update')
            self.assertFalse((path/'srv/app/old swap').exists())


@unittest.skipUnless(os.environ.get('RFS_TEST_SWAP')=='1','disposable Linux kernel fixture')
class RealSwap(unittest.TestCase):
    def test_create_resize_enable_disable_and_remove(self):
        self.assertEqual(os.geteuid(),0)
        with tempfile.TemporaryDirectory(prefix='rfs-swap-test-',dir='/var/tmp') as root:
            target=Path(root)
            (target/'etc').mkdir()
            fstab=target/'etc/fstab'
            fstab.write_text('# fixture only\n')
            manager=swap.SwapManager(target)
            before={p:r['type'] for p,r in manager.active().items()}
            path=str(manager.path)
            try:
                manager.change('enable',1)
                self.assertIn(path,manager.active())
                self.assertIn(swap.ENTRY,fstab.read_text())
                manager.change('size',2)
                self.assertEqual(manager.path.stat().st_size,2*swap.GIB)
                self.assertIn(path,manager.active())
                manager.recover({**before,path:'file'})
                manager.change('disable')
                self.assertNotIn(path,manager.active())
                self.assertEqual(fstab.read_text(),'# fixture only\n')
                manager.change('enable',1)
                self.assertEqual(manager.path.stat().st_size,swap.GIB)
                self.assertIn(path,manager.active())
                self.assertIn(swap.ENTRY,fstab.read_text())
                manager.change('remove')
                self.assertFalse(manager.path.exists())
                self.assertEqual({p:r['type'] for p,r in manager.active().items()},before)
            finally:
                if path in manager.active():
                    manager.disable()


if __name__=='__main__':
    unittest.main()
