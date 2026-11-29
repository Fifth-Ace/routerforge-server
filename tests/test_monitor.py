import hashlib
import http.client
import json
import os
import socket
from unittest.mock import patch
from pathlib import Path
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import monitor

TOKEN = 'A'*43
DIGEST = hashlib.sha256(TOKEN.encode()).hexdigest()


class Metrics(unittest.TestCase):
    def test_pinned_contract(self):
        raw = (Path(__file__).parent/'routerforge-contract-v1.json').read_bytes()
        blob = hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()
        self.assertEqual(blob,'0386920b92f64803f708007d2053444fd1000f9f')
        defs = json.loads(raw)['$defs']
        self.assertEqual(set(defs['metrics']['required']),set(monitor.FIELDS))
        self.assertIn('metrics.system',defs['capability']['enum'])
        # A standards-compliant validator is optional in local test environments;
        # the actual schema and its identity are always checked.
        try: import jsonschema
        except ImportError: return
        validator = jsonschema.Draft202012Validator({'$defs':defs,'$ref':'#/$defs/metrics'})
        validator.validate(monitor.collect(sample=.05)['metrics'])
        validator.validate(monitor.collect(Path('/nonexistent'),0)['metrics'])

    def test_notify(self):
        with tempfile.TemporaryDirectory() as d:
            path = str(Path(d)/'notify')
            with socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM) as listener:
                listener.bind(path);listener.settimeout(1)
                with patch.dict(os.environ,{'NOTIFY_SOCKET':path}): monitor.notify_ready()
                self.assertEqual(listener.recv(128),b'READY=1')

    def test_real(self):
        d = monitor.collect(sample=.05)
        self.assertEqual(d['schemaVersion'],1)
        self.assertEqual(set(d['metrics']),set(monitor.FIELDS))
        self.assertTrue(d['observedAt'].endswith('Z'))
        m=d['metrics']
        self.assertTrue(0 <= m['cpuPercent'] <= 100 if m['cpuPercent'] is not None else d['partial'])
        for p in (m['memory'],m['swap'],*m['filesystems']):
            self.assertTrue(0 <= p['usedBytes'] <= p['totalBytes'])
        self.assertEqual(m['filesystems'][0]['mount'],'/')
        self.assertIsNone(m['services'])
        self.assertIsNone(m['tls'])
        self.assertEqual(d['capabilities'],['metrics.system'])

    def test_partial(self):
        with tempfile.TemporaryDirectory() as d:
            v=monitor.collect(Path(d),0)
        self.assertTrue(v['partial'])
        for k in ('cpuPercent','load','memory','swap','network','uptimeSec'):
            self.assertIsNone(v['metrics'][k])

    def test_counter_math(self):
        self.assertEqual(monitor.cpu_delta((100,20),(200,50)),70)
        self.assertIsNone(monitor.cpu_delta((200,50),(100,20)))
        v=monitor.network({'eth0':(10,20)},{'eth0':(30,10),'wg0':(100,100)},2)
        self.assertEqual(v[0]['rxBps'],10)
        self.assertIsNone(v[0]['txBps'])
        self.assertIsNone(v[1]['rxBps'])

    def test_units(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)
            (p/'meminfo').write_text('MemTotal: 100 kB\nMemAvailable: 25 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB\n')
            self.assertEqual(monitor.memory(p),({'totalBytes':102400,'usedBytes':76800},{'totalBytes':0,'usedBytes':0}))


class API(unittest.TestCase):
    def setUp(self):
        self.calls=0
        def collect():
            self.calls+=1
            return {'schemaVersion':1,'metrics':dict.fromkeys(monitor.FIELDS),'partial':True,'capabilities':['metrics.system'],'observedAt':'2026-01-01T00:00:00Z'}
        self.server=monitor.Server(('127.0.0.1',0),DIGEST,monitor.Cache(collect,60),limit=12)
        self.thread=threading.Thread(target=self.server.serve_forever,kwargs={'poll_interval':.02});self.thread.start()

    def tearDown(self):
        self.server.shutdown();self.thread.join();self.server.server_close()

    def req(self,path,token=None,method='GET',headers=None,body=None):
        h=dict(headers or {})
        if token is not None:h['Authorization']='Bearer '+token
        c=http.client.HTTPConnection('127.0.0.1',self.server.server_port,timeout=3)
        try:
            c.request(method,path,body=body,headers=h);r=c.getresponse();raw=r.read()
            self.assertEqual(r.getheader('Cache-Control'),'no-store')
            self.assertEqual(r.getheader('Content-Type'),'application/json')
            self.assertNotIn(TOKEN.encode(),raw)
            return r.status,json.loads(raw) if raw else None
        finally:c.close()

    def test_auth_cache_and_scope(self):
        self.assertEqual(self.req('/api/v1/health'),(200,{'schemaVersion':1,'service':'rfs-monitor','status':'ok'}))
        for p in ('/api/v1/status','/api/v1/capabilities'):
            for token in (None,'B'*43,'wrong'):
                self.assertEqual(self.req(p,token)[0],401)
        self.assertEqual(self.calls,0)
        self.assertEqual(self.req('/api/v1/capabilities',TOKEN)[1]['readOnly'],True)
        self.assertEqual(self.req('/api/v1/status',TOKEN)[0],200)
        self.assertEqual(self.req('/api/v1/status',TOKEN)[0],200)
        self.assertEqual(self.calls,1)
        self.assertEqual(self.req('/api/v1/status?command=id',TOKEN)[0],404)
        self.assertEqual(self.req('/api/v1/status',TOKEN,method='POST',body='{}')[0],405)

    def test_rate_limit(self):
        for _ in range(12):self.assertEqual(self.req('/api/v1/health')[0],200)
        self.assertEqual(self.req('/api/v1/health')[0],429)

    def test_binding(self):
        with self.assertRaises(ValueError):monitor.Server(('0.0.0.0',0),DIGEST)
        with self.assertRaises(ValueError):monitor.Server(('127.0.0.1',0),'bad')

    def test_request_body_and_token_rotation(self):
        self.assertEqual(self.req('/api/v1/status',TOKEN,headers={'Content-Length':'1'},body='a')[0],400)
        self.server.digest=hashlib.sha256(('B'*43).encode()).hexdigest()
        self.assertEqual(self.req('/api/v1/status',TOKEN)[0],401)
        self.assertEqual(self.req('/api/v1/status','B'*43)[0],200)


if __name__=='__main__':unittest.main(verbosity=2)
