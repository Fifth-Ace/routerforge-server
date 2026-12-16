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


if __name__=='__main__':unittest.main()
