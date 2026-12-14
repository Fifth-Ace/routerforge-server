import hashlib
import io
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import backup as rff

KEY = 'ab' * 32

class ShortRead(io.BytesIO):
    def read(self, n=-1):
        return super().read(min(n, 733) if n >= 0 else 733)

class ShortWrite(io.BytesIO):
    def write(self, data):
        return super().write(data[:947])

class CodecTest(unittest.TestCase):
    def pack(self, raw, encrypted=True, profile='balanced'):
        out = ShortWrite()
        rff.encode(ShortRead(raw), out, profile, KEY if encrypted else None, encrypted=encrypted)
        return out.getvalue()

    def test_roundtrip(self):
        for profile in rff.PROFILES:
            for encrypted in (False, True):
                for n in (0, 1, 65535, 65536, 65537, 196609):
                    with self.subTest(profile=profile, encrypted=encrypted, n=n):
                        raw = os.urandom(n)
                        wire = self.pack(raw, encrypted, profile)
                        out = ShortWrite()
                        meta = rff.decode(ShortRead(wire), out, KEY if encrypted else None)
                        self.assertEqual(raw, out.getvalue())
                        self.assertEqual(meta, {'version':2, 'profile':profile, 'encrypted':encrypted, 'compressed_bytes':n})

    def test_reject(self):
        for encrypted in (False, True):
            key = KEY if encrypted else None
            wire = self.pack(b'a' * 70000, encrypted)
            for broken in (wire[:-1], wire+b'x', wire[:49], wire[:100]+bytes([wire[100]^1])+wire[101:], wire[:8]+bytes([17])+wire[9:]):
                with self.assertRaises(rff.RFFError):
                    rff.decode(io.BytesIO(broken), io.BytesIO(), key)
        with self.assertRaises(rff.RFFError):
            rff.decode(io.BytesIO(self.pack(b'data')), io.BytesIO(), 'cd'*32)
        with self.assertRaises(rff.RFFError):
            rff.encode(io.BytesIO(b'data'), io.BytesIO(), encrypted=True)

    def test_large_zstd(self):
        # Bounded-memory real file, not a byte-array of the archive size.
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            raw, compressed, wire, decoded, restored = (p/n for n in ('raw','zstd','archive.rff','decoded','restored'))
            digest = hashlib.sha256()
            with raw.open('wb') as f:
                for i in range(40):
                    block = os.urandom(1024*1024)
                    digest.update(block); f.write(block)
            with raw.open('rb') as src, compressed.open('wb') as dst:
                subprocess.run(['zstd','-q','-6','--zstd=wlog=20','-T1','-c'],stdin=src,stdout=dst,check=True)
            with compressed.open('rb') as src,wire.open('wb') as dst:
                rff.encode(src,dst,key=KEY)
            with wire.open('rb') as src,decoded.open('wb') as dst:
                rff.decode(src,dst,KEY)
            with decoded.open('rb') as src,restored.open('wb') as dst:
                subprocess.run(['zstd','-q','-d','--memory=16MB','-c'],stdin=src,stdout=dst,check=True)
            with restored.open('rb') as f:
                h=hashlib.sha256()
                for block in iter(lambda:f.read(1024*1024),b''): h.update(block)
            self.assertEqual(h.digest(),digest.digest())
            self.assertGreater(wire.stat().st_size,32*1024*1024)

if __name__ == '__main__': unittest.main()
