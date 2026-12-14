import contextlib
import io
import json
import os
from pathlib import Path
import shutil
import tempfile
from types import SimpleNamespace
import unittest
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import backup as rff

class FixtureEngine:
    def __init__(self, root, source=None):
        self.root=root; self.root.mkdir(); self.source=source
    def lock(self): return contextlib.nullcontext()
    def profile(self, name): return {'id':name}
    def run(self,spec,*args,capture=False):
        if args[0]=='snapshots': return SimpleNamespace(stdout=json.dumps([{'id':args[1],'time':'2026-12-14T00:00:00Z','paths':['/srv/data']}]))
        if args[0]=='restore':
            shutil.copytree(self.source,Path(args[3]),dirs_exist_ok=True,symlinks=True)
            return SimpleNamespace(stdout='')
        raise AssertionError(args)

class BackendTest(unittest.TestCase):
    def test_roundtrip(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d); src=p/'source';src.mkdir()
            (src/'data').write_bytes(b'data\0'*10000)
            (src/'link').symlink_to('data')
            a=FixtureEngine(p/'a',src); b=FixtureEngine(p/'b')
            for encrypted in (True,False):
                key='a1'*32 if encrypted else None
                created=rff.rff_export(a,'local','1'*64,'balanced',key,encrypted)
                stream=io.BytesIO();rff.rff_download(a,created['id'],stream)
                wire=stream.getvalue()
                with self.assertRaises((ValueError,OSError)):
                    rff.rff_import(b,io.BytesIO(wire[:-1]),key)
                if encrypted:
                    with self.assertRaises((ValueError,OSError)):
                        rff.rff_import(b,io.BytesIO(wire),'b2'*32)
                count=len(rff.rff_list(b))
                imported=rff.rff_import(b,io.BytesIO(wire),key)
                self.assertEqual(len(rff.rff_list(b)),count+1)
                self.assertEqual(imported['snapshot'],created['snapshot'])
                copy=io.BytesIO();rff.rff_download(b,imported['id'],copy);self.assertEqual(copy.getvalue(),wire)
                self.assertFalse(any(x.name.startswith('.') for x in (b.root/'portable').iterdir()))
                # Check that the actual tar contains the original data.
                import subprocess,tarfile
                compressed=io.BytesIO();rff.decode(io.BytesIO(wire),compressed,key)
                raw=subprocess.run(['zstd','-q','-d','-c'],input=compressed.getvalue(),capture_output=True,check=True).stdout
                with tarfile.open(fileobj=io.BytesIO(raw)) as t:
                    self.assertEqual(t.extractfile('payload/data').read(),(src/'data').read_bytes())
                    self.assertEqual(t.getmember('payload/link').linkname,'data')

    def test_stream_fixture_large(self):
        import hashlib
        with tempfile.TemporaryDirectory() as d:
            p=Path(d); src=p/'source';src.mkdir()
            with (src/'data').open('wb') as f:
                for _ in range(40): f.write(os.urandom(1024*1024))
            a=FixtureEngine(p/'a',src); b=FixtureEngine(p/'b')
            def header(req): return json.dumps(req).encode()+b'\n'
            out=io.BytesIO(); rff.rff_stream(a,io.BytesIO(header({'action':'portable-export','profile':'local','snapshot':'1'*64,'compression':'fast','key':None})),out)
            created=json.loads(out.getvalue())
            archive=a.root/'portable'/created['id']/'archive.rff'
            with tempfile.TemporaryFile() as download:
                rff.rff_stream(a,io.BytesIO(header({'action':'portable-download','id':created['id']})),download)
                download.seek(0); size=json.loads(download.readline())['size'];self.assertGreater(size,32*1024*1024)
                digest=hashlib.sha256(); remaining=size
                while remaining:
                    block=download.read(min(1048576,remaining));self.assertTrue(block);remaining-=len(block);digest.update(block)
                self.assertEqual(digest.hexdigest(),rff.rff_list(a)[0]['sha256'])
            req=header({'action':'portable-import','size':size,'key':None})
            with tempfile.TemporaryFile() as upload:
                upload.write(req)
                with archive.open('rb') as f: shutil.copyfileobj(f,upload,1048576)
                upload.seek(0);out=io.BytesIO();rff.rff_stream(b,upload,out)
                self.assertEqual(rff.rff_list(b)[0]['sha256'],digest.hexdigest())
                upload.truncate(len(req)+size-1);upload.seek(0)
                with self.assertRaises((ValueError,OSError)): rff.rff_stream(b,upload,io.BytesIO())
                self.assertEqual(len(rff.rff_list(b)),1)
            self.assertFalse(any(x.name.startswith('.') for x in (b.root/'portable').iterdir()))

    def test_nas_destination_and_reattach(self):
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as d:
            p=Path(d); src=p/'source';src.mkdir(); (src/'data').write_bytes(b'NAS RFF'*4096)
            mount=p/'share';mount.mkdir(); repo=mount/'restic';repo.mkdir()
            a=FixtureEngine(p/'a',src); b=FixtureEngine(p/'b',src)
            spec={'id':'nas','repository':str(repo),'mount':str(mount),'backend':'local'}
            storage='nas:nas'; key='f0'*32
            def profile(name):
                if name=='nas':return spec
                return {'id':name}
            for engine in (a,b):
                engine.profile=profile;engine.destination=lambda _:repo
            created=rff.rff_export(a,'local','1'*64,'maximum',key,True,storage)
            catalog=mount/'restic.routerforge-rff'; path=catalog/created['id']/'archive.rff'
            self.assertTrue(path.is_file());self.assertEqual(list(repo.iterdir()),[])
            self.assertEqual(rff.rff_list(a),[])
            self.assertEqual(rff.rff_list(b,storage)[0]['id'],created['id'])
            wire=path.read_bytes();self.assertEqual(created['sha256'],__import__('hashlib').sha256(wire).hexdigest())
            out=io.BytesIO(); rff.rff_download(b,created['id'],out,storage);self.assertEqual(out.getvalue(),wire)
            with self.assertRaises((ValueError,OSError)):rff.rff_import(b,io.BytesIO(wire[:-1]),key,storage)
            self.assertEqual(len(rff.rff_list(b,storage)),1)
            imported=rff.rff_import(b,io.BytesIO(wire),key,storage)
            self.assertEqual(imported['sha256'],created['sha256']); self.assertEqual(len(rff.rff_list(b,storage)),2)
            self.assertFalse(any(x.name.startswith('.') for x in catalog.iterdir()))
            with patch.object(b,'destination',side_effect=rff.Failure('REQUIRED_MOUNT_UNAVAILABLE')):
                with self.assertRaisesRegex(rff.Failure,'REQUIRED_MOUNT'):rff.rff_list(b,storage)
            self.assertEqual(rff.rff_list(b),[])

    def test_stream_real_restic(self):
        self.assertIsNotNone(shutil.which('restic'), 'Restic required in CI')
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as d:
            p=Path(d); src=p/'source';src.mkdir(); repo=p/'repo';repo.mkdir()
            # Over the old 32 MiB browser limit, not compressible.
            (src/'data').write_bytes(os.urandom(40*1024*1024))
            a=rff.Engine(p/'a'); b=rff.Engine(p/'b')
            with patch.object(rff,'EXCLUDED',()):
                spec=a.add('local',str(repo),None,'fixture-password',True)
                snap=a.backup(spec,'files',[str(src)])
            def request(engine,req,data=b''):
                out=io.BytesIO(); rff.rff_stream(engine,io.BytesIO(json.dumps(req).encode()+b'\n'+data),out); return out.getvalue()
            key='ab'*32
            created=json.loads(request(a,{'action':'portable-export','profile':'local','snapshot':snap,'compression':'fast','key':key}))
            downloaded=request(a,{'action':'portable-download','id':created['id']})
            header,wire=downloaded.split(b'\n',1)
            self.assertEqual(json.loads(header)['size'],len(wire));self.assertGreater(len(wire),32*1024*1024)
            req={'action':'portable-import','size':len(wire),'key':key}
            with self.assertRaises(ValueError): request(b,req,wire[:-1])
            self.assertEqual(rff.rff_list(b),[])
            result=json.loads(request(b,req,wire)); self.assertEqual(len(rff.rff_list(b)),1)
            self.assertEqual(request(b,{'action':'portable-download','id':result['id']}).split(b'\n',1)[1],wire)

if __name__=='__main__':unittest.main()
