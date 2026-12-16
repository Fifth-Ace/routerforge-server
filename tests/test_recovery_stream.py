"""Real Zstd streaming, RFF envelope and primary recovery errors."""
import io
import json
import tarfile
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import backup as b


class RecoveryStream(unittest.TestCase):
    def archive(self, root, compressed, key=None):
        path=root/'source.rff'
        with path.open('wb') as out:
            b.encode(io.BytesIO(compressed),out,'balanced',key,encrypted=key is not None)
        return path

    def compressed(self, data):
        return subprocess.run(['zstd','-q','-6','--zstd=wlog=20','-T1','-c'],input=data,stdout=subprocess.PIPE,check=True).stdout

    def test_roundtrip_drains_after_consumer_returns(self):
        with tempfile.TemporaryDirectory() as d:
            payload=os.urandom(2*1024*1024)
            compressed=self.compressed(payload)
            path=self.archive(Path(d),compressed)
            result,fmt=b.recovery_stream(path,None,lambda stream:stream.read(71),'recovery-inspect')
            self.assertEqual(result,payload[:71]);self.assertEqual(fmt['compressed_bytes'],len(compressed))

    def test_primary_consumer_failure_beats_broken_pipe(self):
        with tempfile.TemporaryDirectory() as d:
            path=self.archive(Path(d),self.compressed(os.urandom(2*1024*1024)))
            def reject(stream):
                self.assertEqual(len(stream.read(64)),64)
                raise b.RFFError('RECOVERY_FIXTURE_MEMBER_REJECTED')
            for _ in range(5):
                with self.assertRaisesRegex(b.RFFError,'^RECOVERY_FIXTURE_MEMBER_REJECTED$'):
                    b.recovery_stream(path,None,reject,'recovery-inspect')

    def test_unexpected_consumer_error_retains_type_and_message(self):
        with tempfile.TemporaryDirectory() as d:
            path=self.archive(Path(d),self.compressed(os.urandom(1024*1024)))
            def reject(stream):
                stream.read(1);raise ValueError('fixture parser error')
            with self.assertRaisesRegex(b.RFFError,'RECOVERY_CONSUMER_FAILED / ValueError / .*fixture parser error'):
                b.recovery_stream(path,None,reject,'recovery-inspect')

    def test_producer_integrity_error_stays_primary(self):
        with tempfile.TemporaryDirectory() as d:
            path=self.archive(Path(d),self.compressed(os.urandom(128*1024)))
            data=bytearray(path.read_bytes());data[-1]^=1;path.write_bytes(data)
            with self.assertRaisesRegex(b.RFFError,'^RFF_INTEGRITY_FAILED$'):
                b.recovery_stream(path,None,lambda stream:stream.read(16),'recovery-inspect')

    def test_invalid_zstd_has_explicit_error(self):
        with tempfile.TemporaryDirectory() as d:
            path=self.archive(Path(d),b'not a zstd frame')
            with self.assertRaisesRegex(b.RFFError,'^RECOVERY_ZSTD_FAILED / rc='):
                b.recovery_stream(path,None,lambda stream:stream.read(16),'recovery-inspect')

    def test_tar_rejection_reports_member_name(self):
        with tempfile.TemporaryDirectory() as d:
            tar_data=io.BytesIO()
            with tarfile.open(fileobj=tar_data,mode='w') as archive:
                def add(name,data=None):
                    row=tarfile.TarInfo(name)
                    if data is None:row.type=tarfile.DIRTYPE;archive.addfile(row)
                    else:row.size=len(data);archive.addfile(row,io.BytesIO(data))
                add(b.MARKER,json.dumps({'type':'server-direct-backup-v1','snapshot':'a'*64,'time':'2026-01-01T00:00:00Z','paths':['/']}).encode())
                add('payload');add('payload/etc');add('payload/etc/duplicate',b'one');add('payload/etc/duplicate',b'two')
            path=self.archive(Path(d),self.compressed(tar_data.getvalue()))
            with self.assertRaisesRegex(b.RFFError,"RECOVERY_DUPLICATE_PATH / member='payload/etc/duplicate'"):
                b.recovery_stream(path,None,b.recovery_scan,'recovery-inspect')

    def test_epipe_on_stdin_close_keeps_consumer_error(self):
        # Deterministic buffered-close path independent of kernel pipe timing.
        class Sink(io.BytesIO):
            def close(self):
                if not self.closed:
                    super().close();raise BrokenPipeError(32,'Broken pipe')
        class Child:
            def __init__(self):self.stdin=Sink();self.stdout=io.BytesIO(b'fixture');self.returncode=1
            def wait(self):return self.returncode
            def poll(self):return self.returncode
        with tempfile.TemporaryDirectory() as d:
            path=self.archive(Path(d),b'compressed fixture')
            def reject(stream):raise b.RFFError('RECOVERY_FIXTURE_CLOSE_PRIMARY')
            with patch.object(b.subprocess,'Popen',return_value=Child()):
                with self.assertRaisesRegex(b.RFFError,'^RECOVERY_FIXTURE_CLOSE_PRIMARY$'):
                    b.recovery_stream(path,None,reject,'recovery-inspect')

    def device_fixture(self, root, extra=None):
        """Real TAR headers, including an OverlayFS work directory whiteout."""
        data=io.BytesIO()
        capture='payload/var/lib/routerforge-server/backup-engine-capture/'+('a'*32)
        whiteout='payload/var/lib/docker/overlay2/'+('0'*64)+'-init/work/work/#27'
        meta={'type':'server-direct-backup-v1','snapshot':'b'*64,'time':'now','paths':['/','/'+capture[8:]]}
        with tarfile.open(fileobj=data,mode='w',format=tarfile.PAX_FORMAT) as tar:
            def entry(name,kind=tarfile.REGTYPE,body=b'',major=0,minor=0,link=''):
                m=tarfile.TarInfo(name);m.type=kind;m.size=len(body);m.mode=0o600 if kind!=tarfile.DIRTYPE else 0o700
                m.devmajor=major;m.devminor=minor;m.linkname=link;m.uid=os.geteuid();m.gid=os.getegid()
                tar.addfile(m,io.BytesIO(body) if body else None)
            entry(b.MARKER,body=json.dumps(meta).encode())
            for name in ('payload','payload/etc','payload/usr','payload/var',capture):entry(name,tarfile.DIRTYPE)
            entry(capture+'/manifest.json',body=json.dumps({'scope':{'mode':'full','sources':['/']},'databases':[]}).encode())
            entry(capture+'/system-inventory.json',body=json.dumps({'host':'fixture','os_release':'ID=ubuntu\nVERSION_ID=24.04\n'}).encode())
            entry(whiteout,tarfile.CHRTYPE,major=0,minor=0)
            entry('payload/etc/char-test',tarfile.CHRTYPE,major=1,minor=3)
            entry('payload/etc/block-test',tarfile.BLKTYPE,major=240,minor=123)
            entry('payload/etc/char-link',tarfile.LNKTYPE,link='payload/etc/char-test')
            entry('payload/etc/fifo',tarfile.FIFOTYPE)
            entry('payload/etc/fifo-link',tarfile.LNKTYPE,link='payload/etc/fifo')
            entry('payload/etc/regular',body=b'ordinary content\n')
            if extra:entry(*extra)
        path=self.archive(root,self.compressed(data.getvalue()))
        return path,meta,whiteout[8:]

    def test_device_nodes_inspect_real_rff(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);path,meta,_=self.device_fixture(root)
            plan,fmt=b.recovery_stream(path,None,b.recovery_scan,'recovery-inspect')
            self.assertEqual(plan['snapshot'],meta)
            self.assertEqual(plan['device_nodes'],{'character':2,'block':1,'whiteout_0_0':1,'hardlinks':1})
            self.assertEqual(fmt['version'],2)

    def test_device_nodes_do_not_allow_children(self):
        with tempfile.TemporaryDirectory() as d:
            path,_,_=self.device_fixture(Path(d),('payload/etc/char-test/escape',tarfile.REGTYPE,b'bad'))
            with self.assertRaisesRegex(b.RFFError,'RECOVERY_NON_DIRECTORY_PARENT'):
                b.recovery_stream(path,None,b.recovery_scan,'recovery-inspect')

    def test_invalid_device_numbers_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            path,_,_=self.device_fixture(Path(d),('payload/etc/invalid-device',tarfile.CHRTYPE,b'',4096,0))
            with self.assertRaisesRegex(b.RFFError,'RECOVERY_DEVICE_METADATA_INVALID'):
                b.recovery_stream(path,None,b.recovery_scan,'recovery-inspect')

    def test_unknown_type_still_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            path,_,_=self.device_fixture(Path(d),('payload/etc/unknown',b'Z'))
            with self.assertRaisesRegex(b.RFFError,'RECOVERY_UNSUPPORTED_SPECIAL_FILE / type='):
                b.recovery_stream(path,None,b.recovery_scan,'recovery-inspect')

    def test_device_nodes_real_private_stage(self):
        import stat
        required=os.environ.get('RFS_REQUIRE_DEVICE_NODES')=='1'
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);probe=root/'probe'
            # Never open a device node. Test creation only, in a private directory.
            try:
                os.mknod(probe,stat.S_IFCHR|0o600,os.makedev(0,0));probe.unlink()
                os.mknod(probe,stat.S_IFBLK|0o600,os.makedev(240,123));probe.unlink()
            except OSError as exc:
                if required:self.fail('CI must support mknod: '+str(exc))
                self.skipTest('CAP_MKNOD/filesystem unavailable: '+str(exc))
            path,meta,whiteout=self.device_fixture(root)
            engine=b.Engine(root/'engine');catalog=b.rff_catalog(engine)
            ident='c'*32;entry=catalog/ident;entry.mkdir()
            path.rename(entry/'archive.rff');archive=entry/'archive.rff'
            size,digest=b.file_digest(archive)
            (entry/'metadata.json').write_text(json.dumps({'id':ident,'bytes':size,'sha256':digest,'snapshot':meta,'format':{'version':2,'encrypted':False,'profile':'balanced'}}))
            result=b.recovery_prepare(engine,ident,'server',None,True)
            dest=Path(result['stage'])
            self.assertFalse(result['live_apply'])
            self.assertEqual(dest.parent.stat().st_mode&0o777,0o700)
            for name,kind,major,minor in ((whiteout,stat.S_IFCHR,0,0),('etc/char-test',stat.S_IFCHR,1,3),('etc/block-test',stat.S_IFBLK,240,123)):
                st=(dest/name).lstat()
                self.assertEqual((stat.S_IFMT(st.st_mode),os.major(st.st_rdev),os.minor(st.st_rdev)),(kind,major,minor))
            self.assertEqual((dest/'etc/char-test').lstat().st_ino,(dest/'etc/char-link').lstat().st_ino)
            self.assertTrue(stat.S_ISFIFO((dest/'etc/fifo').lstat().st_mode))
            self.assertEqual((dest/'etc/fifo').lstat().st_ino,(dest/'etc/fifo-link').lstat().st_ino)
            self.assertEqual((dest/'etc/regular').read_bytes(),b'ordinary content\n')
            self.assertEqual(b.file_digest(archive),(size,digest))
            self.assertEqual(json.loads((dest.parent/'recovery.json').read_text())['device_nodes'],result['device_nodes'])


if __name__=='__main__':unittest.main()
