import contextlib
import copy
import http.server
import http.client
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import proxy,managed_proxy as mp,public_proxy as pub,proxy_rpc as rpc

def route(path='/',port=18765,**kw):
    d={'path':path,'upstreamHost':'127.0.0.1','upstreamPort':port,'scheme':'http','upstreamCA':None,'upstreamName':None,'websocket':True,'connectTimeout':3,'readTimeout':10,'healthPath':path,'expectedStatus':200};d.update(kw);return d

def spec(**kw):
    d={'name':'demo','bind':'127.0.0.1','listen':18081,'redirectPort':None,'hosts':[{'domain':'a.example','certificate':None,'key':None,'routes':[route(),route('/api/',18766)]},{'domain':'b.example','certificate':None,'key':None,'routes':[route()]}]};d.update(kw);return d

class Models(unittest.TestCase):
    def test_multi_vhost_routes_deterministic(self):
        s=spec();r=pub.model(s);s['hosts'].reverse();s['hosts'][1]['routes'].reverse();self.assertEqual(mp.render(r),mp.render(pub.model(s)));self.assertIn(b'location ^~ /api/',mp.render(r));self.assertIn(b'listen 127.0.0.1:18081 default_server;',mp.render(r));self.assertEqual(pub.ports(r),[18081])
    def test_reject_injection_and_wildcards(self):
        for field,value in [('bind','0.0.0.0'),('bind','::'),('name','x; include /etc/passwd;'),('listen',True),('redirectPort',80)]:
            with self.subTest(field=field),self.assertRaises(proxy.Invalid):pub.model(spec(**{field:value}))
        for field,value in [('path','/;include /tmp/x'),('upstreamHost','8.8.8.8'),('upstreamPort',18081),('healthPath','/api/'),('readTimeout',999),('expectedStatus',500),('websocket',1)]:
            s=spec();s['hosts'][0]['routes'][0][field]=value
            with self.subTest(field=field),self.assertRaises(proxy.Invalid):pub.model(s)
        s=spec();s['hosts'][1]['domain']='a.example'
        with self.assertRaises(proxy.Invalid):pub.model(s)
    def test_tls_and_redirect_model(self):
        s=spec(redirectPort=18080)
        for h in s['hosts']:h.update(certificate='/root/cert/test/fullchain.pem',key='/root/cert/test/privkey.pem')
        r=pub.model(s);c=mp.render(r);self.assertEqual(pub.ports(r),[18080,18081]);self.assertIn(b'ssl_reject_handshake on;',c);self.assertIn(b'return 308 https://a.example:18081$request_uri;',c);self.assertIn(b'if ($ssl_server_name != b.example)',c)
        s['hosts'][0]['key']=None
        with self.assertRaises(proxy.Invalid):pub.model(s)
    def test_https_upstream(self):
        s=spec();s['hosts'][0]['routes'][0].update(scheme='https',upstreamCA='/etc/ssl/certs/ca-certificates.crt',upstreamName='backend.example');c=mp.render(pub.model(s));self.assertIn(b'proxy_ssl_verify on;',c);self.assertIn(b'proxy_ssl_name backend.example;',c)
    def test_rpc_input_and_rejection(self):
        for raw in [b'{"op":"list","op":"inventory"}',b'{"n":NaN}',b'x',b' '*32769]:
            with self.assertRaises(proxy.Invalid):rpc.decode_request(raw)
        for req in [{'op':'shell','command':'id'},{'op':'inventory','path':'/etc/shadow'},{'op':'apply','action':'upsert','name':'demo','profile':spec(),'token':'x','confirm':False,'ackFullReload':False,'ackPublicListener':False}]:
            result=json.loads(rpc.response(req));self.assertFalse(result['ok'])
    def test_real_http_syntax(self):
        if os.name!='posix' or not shutil.which('nginx'):self.skipTest('nginx unavailable')
        self.assertEqual(proxy.validate_candidate(mp.render(pub.model(spec())).decode())['state'],'pass')

@unittest.skipUnless(os.name=='posix' and getattr(os,'geteuid',lambda:1)()==0 and all(shutil.which(x) for x in ('nginx','ss','openssl')),'isolated root Linux nginx/ss/openssl required')
class RealTLSLifecycle(unittest.TestCase):
    def test_tls_sni_routes_redirect_rollback(self):
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200);self.send_header('X-RouterForge-Revision','upstream-spoof');self.end_headers();self.wfile.write(str(self.server.server_port).encode())
            def log_message(self,*a):pass
        with contextlib.ExitStack() as stack:
            backends=[]
            for i in range(2):
                b=http.server.ThreadingHTTPServer(('127.0.0.1',0),Handler);threading.Thread(target=b.serve_forever,daemon=True).start();stack.callback(b.server_close);stack.callback(b.shutdown);backends.append(b.server_port)
            with socket.socket() as a,socket.socket() as b:
                a.bind(('127.0.0.1',0));b.bind(('127.0.0.1',0));port=a.getsockname()[1];redirect=b.getsockname()[1]
            base=Path(stack.enter_context(tempfile.TemporaryDirectory(prefix='rfs-public-tls-test-')));confdir=base/'conf.d';confdir.mkdir();state=base/'state';state.mkdir(mode=0o700)
            for k in ('body','proxy','fastcgi','uwsgi','scgi'):(base/k).mkdir()
            cfg=base/'nginx.conf';cfg.write_text('pid '+str(base/'nginx.pid')+';\nerror_log '+str(base/'error.log')+';\nworker_processes 1;\nevents {}\nhttp {\naccess_log off;\n'+''.join(k+'_temp_path '+str(base/v)+';\n' for k,v in [('client_body','body'),('proxy','proxy'),('fastcgi','fastcgi'),('uwsgi','uwsgi'),('scgi','scgi')])+'include '+str(confdir/'*.conf')+';\n}\n')
            def openssl(*args):subprocess.run(['openssl',*args],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10)
            ca=base/'ca.pem';ca_key=base/'ca.key';openssl('req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=RFS Fixture CA','-addext','basicConstraints=critical,CA:TRUE','-addext','keyUsage=critical,keyCertSign,cRLSign','-keyout',str(ca_key),'-out',str(ca))
            s=spec(listen=port,redirectPort=redirect)
            for h in s['hosts']:
                d=h['domain'];key=base/(d+'.key');cert=base/(d+'.pem');csr=base/(d+'.csr');ext=base/(d+'.ext');ext.write_text('subjectAltName=DNS:'+d+'\nextendedKeyUsage=serverAuth\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n')
                openssl('req','-new','-newkey','rsa:2048','-nodes','-subj','/CN='+d,'-keyout',str(key),'-out',str(csr));openssl('x509','-req','-in',str(csr),'-CA',str(ca),'-CAkey',str(ca_key),'-CAcreateserial','-days','1','-extfile',str(ext),'-out',str(cert));h.update(certificate=str(cert),key=str(key))
                for i,r in enumerate(h['routes']):r['upstreamPort']=backends[i%2]
            proc=subprocess.Popen([shutil.which('nginx'),'-p',str(base)+'/', '-c',str(cfg),'-g','daemon off;'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            def stop():
                if proc.poll() is None:proc.terminate();proc.wait(timeout=10)
            stack.callback(stop)
            for _ in range(50):
                if (base/'nginx.pid').exists():break
                time.sleep(.1)
            self.assertIsNone(proc.poll())
            class Isolated(mp.Nginx):
                def __init__(self):self.base=base;self.confdir=confdir;self.binary=shutil.which('nginx')
                def identity(self):
                    if proc.poll() is not None:raise proxy.Invalid('FIXTURE_MASTER_DEAD')
                    return [proc.pid,'fixture']
            ng=Isolated();m=mp.Manager(ng,state)
            for obj,key,value in [(pub,'ROOTS',(base,)),(proxy,'CERT_ROOTS',(base,)),(pub,'CA_FILE',str(ca)),(pub,'trust_directories',lambda p:None),(mp,'trusted_directory',lambda *a,**k:None)]:stack.enter_context(patch.object(obj,key,value))
            r=pub.model(s);ng.test_tls_context=ssl.create_default_context(cafile=str(ca))
            # RPC strict plan/apply and stale/confirmation guards use real engine.
            req={'op':'plan','action':'upsert','name':'demo','profile':s};j=rpc.handle(req,m);self.assertFalse(j['applied']);self.assertFalse(ng.listeners(port))
            ap={**req,'op':'apply','token':j['token'],'confirm':True,'ackFullReload':False,'ackPublicListener':False}
            with self.assertRaisesRegex(proxy.Invalid,'EXPLICIT_CONFIRMATION'):rpc.handle(ap,m)
            ap['ackFullReload']=True;self.assertEqual(rpc.handle(ap,m)['state'],'applied');self.assertEqual(m.owned('demo'),r);ng.verify(r,port)
            c=http.client.HTTPConnection('127.0.0.1',port,timeout=2);c.sock=ng.test_tls_context.wrap_socket(socket.create_connection(('127.0.0.1',port),timeout=2),server_hostname='a.example');c.request('GET','/api/',headers={'Host':'a.example'});res=c.getresponse();self.assertEqual(res.read(),str(backends[1]).encode());c.close()
            wrong=copy.deepcopy(s);wrong['hosts'][0]['routes'][0]['expectedStatus']=204;j=m.plan('upsert','demo',pub.model(wrong))
            with self.assertRaisesRegex(proxy.Invalid,'ROLLBACK_CONFIRMED'):m.apply('upsert','demo',pub.model(wrong),j['token'])
            self.assertEqual(m.owned('demo'),r);ng.verify(r,port);j=m.plan('disable','demo');m.apply('disable','demo',None,j['token']);self.assertFalse(ng.listeners(port));self.assertFalse(ng.listeners(redirect));j=m.plan('remove','demo');m.apply('remove','demo',None,j['token']);self.assertIsNone(m.owned('demo'))

if __name__=='__main__':unittest.main(verbosity=2)
