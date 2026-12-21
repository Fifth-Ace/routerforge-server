from pathlib import Path
import tempfile
import unittest
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from migration import move, validate


class Migration(unittest.TestCase):
    def test_interrupted_publish(self):
        with tempfile.TemporaryDirectory() as work:
            stage = Path(work).resolve() / 'stage'
            target = stage.parent / 'target'
            names = ['opt/app','root/cert']
            for name in names:
                (stage/name).mkdir(parents=True)
                (stage/name/'data').write_bytes(b'\x00old-ip')
                (target/name).parent.mkdir(parents=True)
            move(stage,target,names[:1])
            move(stage,target,names)
            for name in names:
                self.assertEqual((target/name/'data').read_bytes(),b'\x00old-ip')
            move(stage,target,names,True)
            move(stage,target,names,True)
            for name in names:
                self.assertTrue((stage/name/'data').exists())
                self.assertFalse((target/name).exists())

    def test_protected(self):
        for name in ['etc/netplan','root/.ssh','opt/../etc','opt/routerforge-server']:
            with self.assertRaises(ValueError):
                validate([name],['app.service'])
        with self.assertRaises(ValueError):
            validate(['opt/app'],['ssh.service'])

    def test_collision(self):
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            for side in ['a','b']:
                (folder/side/'app').mkdir(parents=True)
            with self.assertRaises(ValueError):
                move(folder/'a',folder/'b',['app'])


if __name__=='__main__':
    unittest.main()
