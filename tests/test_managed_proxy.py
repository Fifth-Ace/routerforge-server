import contextlib
import http.server
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import managed_proxy as mp
import proxy


def record(**kw):
    fields=dict(name='demo',domain='demo.invalid',upstream_host='127.0.0.1',upstream_port=18765,scheme='http',path='/',bind='127.0.0.1',listen=18081,tls_cert=None,tls_key=None,upstream_ca=None,auth_file=None,websocket=True,health_path='/',expected_status=200)
    fields.update(kw);return mp.model(SimpleNamespace(**fields))

class Model(unittest.TestCase):
    def test_constraints(self):
        for kw in [dict(bind='0.0.0.0'),dict(listen=80),dict(upstream_host='example.com'),dict(upstream_port=18081),dict(tls_cert='/etc/cert',tls_key='/etc/key'),dict(health_path='/bad',path='/api/'),dict(expected_status=503)]:
            with self.subTest(kw=kw),self.assertRaises(proxy.Invalid):record(**kw)
    def test_deterministic_revision(self):
        r=record();c=mp.render(r);self.assertEqual(c,mp.render(record()));self.assertIn(mp.revision(r).encode(),c);self.assertIn(b'proxy_hide_header X-RouterForge-Revision;',c);self.assertIsNone(mp.render({**r,'enabled':False}));self.assertNotEqual(c,mp.render(record(expected_status=204)))
    def test_listener(self):
        for v,p in [('8080',8080),('127.0.0.1:8080',8080),('[::]:8080',8080),('*:8080',8080),('127.0.0.1',80),('unix:/tmp/sock',None)]:self.assertEqual(mp.listen_port(v),p)
        with self.assertRaises(proxy.Invalid):mp.listen_port('unknown')
    def test_real_render(self):
        if os.name!='posix' or not shutil.which('nginx'):self.skipTest('nginx unavailable')
        self.assertEqual(proxy.validate_candidate(mp.render(record()).decode())['state'],'pass')

class FakeNginx:
    def __init__(self,dir):self.confdir=dir;self.active=None;self.fail=False;self.drift=False;self.conflict=False;self.foreign=False;self.reloads=0
    def snapshot(self,target):return {'identity':[123,'start'],'otherFiles':{'root':'changed' if self.drift else 'fixed'},'ports':[18081] if self.conflict else [],'targetLoaded':target.exists(),'dumpDigest':mp.sha(target.read_bytes() if target.exists() else b'none')}
    def listeners(self,port):return ['0.0.0.0:'+str(port)] if self.foreign else ['127.0.0.1:'+str(port)] if self.active else []
    def reload(self,identity):
        self.reloads+=1;files=list(self.confdir.glob('*.conf'));self.active=files[0].read_bytes() if files else None
    def verify(self,r,port,strict=True):
        if self.fail and strict and r and r['enabled']:raise proxy.Invalid('FAKE_HEALTH_FAIL')
        if mp.render(r)!=self.active:raise proxy.Invalid('FAKE_REVISION_MISMATCH')

class Transaction(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();d=Path(self.tmp.name);self.confdir=d/'conf';self.confdir.mkdir();self.state=d/'state';self.state.mkdir();self.ng=FakeNginx(self.confdir);self.m=mp.Manager(self.ng,self.state)
        # Portable filesystem fixture: transaction logic is real; root-only checks and flock are exercised in Linux integration below.
        def read(p,limit=mp.MAX_CONFIG,private=False):
            if p.is_symlink():raise proxy.Invalid('UNSAFE_FILE')
            return p.read_bytes() if p.exists() else None
        def replace(p,data,mode,expected,private=False):
            if read(p)!=expected:raise proxy.Invalid('EXTERNAL_FILE_DRIFT')
            if data is None:
                if p.exists():p.unlink()
            else:p.write_bytes(data)
        self.stack=contextlib.ExitStack();self.stack.enter_context(patch.object(mp,'read_file',read));self.stack.enter_context(patch.object(mp,'replace_file',replace));self.stack.enter_context(patch.object(self.m,'lock',lambda:contextlib.nullcontext()));self.stack.enter_context(patch.object(proxy,'validate_candidate',lambda c:{'state':'pass'}))
    def tearDown(self):self.stack.close();self.tmp.cleanup()
    def apply(self,action='upsert',new=None):
        j=self.m.plan(action,'demo',new);self.m.apply(action,'demo',new,j['token']);return j
    def test_create_edit_disable_enable_remove(self):
        self.apply(new=record());self.assertEqual(self.m.owned('demo'),record())
        self.apply(new=record(upstream_port=18766));self.assertEqual(self.m.owned('demo')['spec']['upstream_port'],18766)
        self.apply('disable');self.assertFalse(self.m.owned('demo')['enabled']);self.assertIsNone(self.ng.active)
        self.apply(new=record());self.apply('remove');self.assertIsNone(self.m.owned('demo'));self.assertFalse(self.m.journal.exists());self.assertEqual(self.ng.reloads,5)
    def test_failed_health_rolls_back(self):
        self.apply(new=record());self.ng.fail=True
        with self.assertRaisesRegex(proxy.Invalid,'ROLLBACK_CONFIRMED'):self.apply(new=record(upstream_port=18766))
        self.assertEqual(self.m.owned('demo'),record());self.assertEqual(self.ng.active,mp.render(record()));self.assertFalse(self.m.journal.exists())
    def test_stale_plan_and_conflict(self):
        j=self.m.plan('upsert','demo',record());self.ng.drift=True
        with self.assertRaisesRegex(proxy.Invalid,'STALE_PLAN'):self.m.apply('upsert','demo',record(),j['token'])
        self.ng.conflict=True
        with self.assertRaisesRegex(proxy.Invalid,'CONFIGURED_PORT_CONFLICT'):self.m.plan('upsert','demo',record())
        self.ng.conflict=False;self.ng.foreign=True
        with self.assertRaisesRegex(proxy.Invalid,'LIVE_PORT_CONFLICT'):self.m.plan('upsert','demo',record())
        self.assertEqual(self.ng.reloads,0)
    def test_unowned_and_manual_drift(self):
        conf,_=self.m.paths('demo');conf.write_text('foreign');before=conf.read_bytes()
        with self.assertRaisesRegex(proxy.Invalid,'UNOWNED_FILE'):self.m.plan('upsert','demo',record())
        self.assertEqual(conf.read_bytes(),before);conf.unlink();self.apply(new=record());conf.write_text('manual edit')
        with self.assertRaisesRegex(proxy.Invalid,'UNOWNED_FILE'):self.m.plan('disable','demo')
    def test_interrupted_journal(self):
        self.apply(new=record());j=self.m.plan('upsert','demo',record(upstream_port=18766));j['reloadAttempted']=True;j.pop('diff');self.m.journal.write_bytes(mp.encoded(j));conf,_=self.m.paths('demo');conf.write_bytes(mp.render(j['new']));self.ng.reload(j['baseline']['identity'])
        with self.assertRaisesRegex(proxy.Invalid,'RECOVERY_REQUIRED'):self.m.plan('remove','demo')
        self.m.recover();self.assertEqual(self.m.owned('demo'),record());self.assertFalse(self.m.journal.exists())
    def test_failed_rollback_keeps_journal(self):
        self.apply(new=record());j=self.m.plan('upsert','demo',record(upstream_port=18766));j['reloadAttempted']=True;j.pop('diff');self.m.journal.write_bytes(mp.encoded(j));conf,_=self.m.paths('demo');conf.write_bytes(mp.render(j['new']));self.ng.reload(j['baseline']['identity']);self.ng.drift=True
        with self.assertRaisesRegex(proxy.Invalid,'UNRELATED_CONFIG'):self.m.recover()
        self.assertTrue(self.m.journal.exists());self.assertEqual(conf.read_bytes(),mp.render(record()))
        self.ng.drift=False;self.m.recover();self.assertFalse(self.m.journal.exists())

@unittest.skipUnless(os.name=='posix' and getattr(os,'geteuid',lambda:1)()==0 and shutil.which('nginx') and shutil.which('ss'),'isolated root Linux nginx/ss required')
class RealLifecycle(unittest.TestCase):
    def test_isolated_nginx_reload_and_rollback(self):
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):self.send_response(200);self.send_header('X-RouterForge-Revision','upstream-spoof');self.end_headers();self.wfile.write(b'ok')
            def log_message(self,*a):pass
        backend=http.server.ThreadingHTTPServer(('127.0.0.1',0),Handler);th=threading.Thread(target=backend.serve_forever,daemon=True);th.start()
        with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
        with tempfile.TemporaryDirectory(prefix='rfs-managed-test-') as td:
            base=Path(td);confdir=base/'conf.d';confdir.mkdir();state=base/'state';state.mkdir(mode=0o700)
            for k in ('body','proxy','fastcgi','uwsgi','scgi'): (base/k).mkdir()
            cfg=base/'nginx.conf';cfg.write_text('pid '+td+'/nginx.pid;\nerror_log '+td+'/error.log;\nworker_processes 1;\nevents {}\nhttp {\naccess_log off;\n'+''.join(k+'_temp_path '+td+'/'+v+';\n' for k,v in [('client_body','body'),('proxy','proxy'),('fastcgi','fastcgi'),('uwsgi','uwsgi'),('scgi','scgi')])+'include '+str(confdir/'*.conf')+';\n}\n')
            proc=subprocess.Popen([shutil.which('nginx'),'-p',td+'/', '-c',str(cfg),'-g','daemon off;'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            try:
                for _ in range(50):
                    if (base/'nginx.pid').exists():break
                    time.sleep(.1)
                self.assertIsNone(proc.poll())
                class Isolated(mp.Nginx):
                    def __init__(self):self.base=base;self.confdir=confdir;self.binary=shutil.which('nginx')
                    def identity(self):
                        if proc.poll() is not None:raise proxy.Invalid('FIXTURE_MASTER_DEAD')
                        return [proc.pid,'fixture']
                ng=Isolated();m=mp.Manager(ng,state);r=record(listen=port,upstream_port=backend.server_port)
                # /tmp parent is writable; bypass only directory trust checks in this isolated fixture.
                with patch.object(mp,'trusted_directory',lambda *a,**k:None):
                    j=m.plan('upsert','demo',r);m.apply('upsert','demo',r,j['token']);self.assertEqual(m.owned('demo'),r)
                    wrong={**r,'expectedStatus':204};j=m.plan('upsert','demo',wrong)
                    with self.assertRaisesRegex(proxy.Invalid,'ROLLBACK_CONFIRMED'):m.apply('upsert','demo',wrong,j['token'])
                    ng.verify(r,port);j=m.plan('disable','demo');m.apply('disable','demo',None,j['token']);self.assertFalse(ng.listeners(port))
                    j=m.plan('remove','demo');m.apply('remove','demo',None,j['token']);self.assertIsNone(m.owned('demo'))
                self.assertNotIn('rf-managed-',cfg.read_text())
            finally:
                proc.terminate();proc.wait(timeout=10);backend.shutdown();backend.server_close()

if __name__=='__main__':unittest.main(verbosity=2)
