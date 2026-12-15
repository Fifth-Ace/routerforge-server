"""Isolated owned Nginx config, rollback, and real HTTPS route tests."""
import contextlib
import http.client
import http.server
import os
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import https_api as h

class Config(unittest.TestCase):
    def settings(self):
        return h.certificate_settings('api.example.net',2233,False,'/etc/test/fullchain.pem','/etc/test/privkey.pem')
    def test_validation(self):
        for host in ('bad;host.example','127.0.0.1','10.0.0.1','example.com\nserver','*.example.com'):
            with self.assertRaises(ValueError):h.host_value(host)
        for port in (0,22,80,18765,65536):
            with self.assertRaises(ValueError):h.certificate_settings('api.example.net',port,False,'/a','/b')
        self.assertEqual(h.host_value('8.8.8.8'),'8.8.8.8')
        with self.assertRaises(ValueError):h.certificate_settings('api.example.net',2233,False,'/a;\nserver','/b')
    def test_routes_and_disable(self):
        s=self.settings();text=h.render(s)
        for path in ('health','status','capabilities','manage/backup','manage/backup/download','manage/backup/import'):
            self.assertIn('location = /api/v1/'+path+' {',text)
        self.assertIn('location ^~ /api/v1/manage/native/',text)
        self.assertIn('proxy_set_header Upgrade $http_upgrade',text)
        self.assertEqual(text.count('client_max_body_size 0;'),1)
        self.assertEqual(h.render(dict(s,enabled=False)),'')
        auto=h.certificate_settings('api.example.net',2233,True)
        disabled=h.render(dict(auto,enabled=False));self.assertIn('acme-challenge',disabled);self.assertNotIn('/api/v1',disabled)
    def test_foreign_config_untouched(self):
        with tempfile.TemporaryDirectory() as d:
            config=Path(d)/'routerforge-api.conf';config.write_text('server { listen 9000; }\n')
            with patch.object(h,'CONFIG',config):
                with self.assertRaises(ValueError):h.config_snapshot()
            self.assertEqual(config.read_text(),'server { listen 9000; }\n')
    def test_rollback(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);conf=root/'routerforge-api.conf';state=root/'state';state.mkdir(mode=0o700)
            cert=root/'cert';key=root/'key';cert.touch();key.touch()
            old=h.MARKER.encode()+b'# prior\n';conf.write_bytes(old)
            s=h.certificate_settings('api.example.net',2233,False,str(cert),str(key))
            with patch.object(h,'CONFIG',conf),patch.object(h,'STATE',state),patch.object(h,'ensure_dependencies'),patch.object(h,'run'),patch.object(h,'nginx_reload'),patch.object(h,'local_health',side_effect=ValueError('bad TLS')):
                with self.assertRaises(ValueError):h.configure(s)
            self.assertEqual(conf.read_bytes(),old);self.assertFalse((state/'settings.json').exists())
    def test_ip_issuance_flags(self):
        s=h.certificate_settings('8.8.8.8',2233,True)
        with patch.object(h,'run') as run:
            run.return_value.stdout='--ip-address --preferred-profile certbot.timer'
            h.issue(s)
            args=run.call_args_list[1].args
            self.assertIn('--ip-address',args);self.assertIn('shortlived',args)
        with patch.object(h,'run') as run:
            run.return_value.stdout='old certbot'
            with self.assertRaisesRegex(ValueError,'CERTBOT_IP_UNSUPPORTED'):h.issue(s)

class RealTLS(unittest.TestCase):
    def test_nginx_roundtrip(self):
        if not shutil.which('nginx') or not shutil.which('openssl'):
            if os.environ.get('RFS_REQUIRE_HTTPS')=='1':self.fail('nginx and openssl required')
            self.skipTest('nginx/openssl unavailable')
        with tempfile.TemporaryDirectory(prefix='rfs-https-') as d:
            root=Path(d);root.chmod(0o755)
            cert=root/'cert.pem';key=root/'key.pem'
            subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=api.example.net','-addext','subjectAltName=DNS:api.example.net','-keyout',str(key),'-out',str(cert)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True)
            requests=[]
            class Backend(http.server.BaseHTTPRequestHandler):
                def log_message(self,*a):pass
                def do_GET(self):
                    requests.append((self.path,self.headers.get('Authorization'),self.headers.get('Upgrade')))
                    body=b'{"schemaVersion":1,"service":"rfs-monitor","status":"ok"}'
                    self.send_response(200);self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body)
                def do_POST(self):
                    body=self.rfile.read(int(self.headers['Content-Length']));requests.append((self.path,self.headers.get('Authorization'),len(body)))
                    self.send_response(200);self.send_header('Content-Length','2');self.end_headers();self.wfile.write(b'ok')
            back=http.server.ThreadingHTTPServer(('127.0.0.1',0),Backend)
            thread=threading.Thread(target=back.serve_forever,daemon=True);thread.start()
            with socket.socket() as reserve:reserve.bind(('127.0.0.1',0));port=reserve.getsockname()[1]
            s=h.certificate_settings('api.example.net',port,False,str(cert),str(key))
            fragment=h.render(s).replace('listen '+str(port)+' ssl;', 'listen 127.0.0.1:'+str(port)+' ssl;').replace('127.0.0.1:18765','127.0.0.1:'+str(back.server_port))
            config=root/'nginx.conf'
            config.write_text('pid '+str(root/'nginx.pid')+';\nerror_log '+str(root/'error.log')+';\nevents {}\nhttp {\n client_body_temp_path '+str(root/'body')+';\n proxy_temp_path '+str(root/'proxy')+';\n fastcgi_temp_path '+str(root/'fastcgi')+';\n uwsgi_temp_path '+str(root/'uwsgi')+';\n scgi_temp_path '+str(root/'scgi')+';\n'+fragment+'\n}\n')
            cmd=['nginx','-p',d+'/', '-c',str(config)]
            subprocess.run(cmd+['-t'],check=True,capture_output=True)
            proc=subprocess.Popen(cmd+['-g','daemon off;'],stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
            try:
                for _ in range(50):
                    try:
                        with socket.create_connection(('127.0.0.1',port),timeout=.2):break
                    except OSError:time.sleep(.1)
                else:self.fail('nginx did not start')
                context=ssl.create_default_context(cafile=str(cert))
                def call(path,method='GET',body=None,headers=None):
                    with socket.create_connection(('127.0.0.1',port),timeout=4) as raw:
                        with context.wrap_socket(raw,server_hostname='api.example.net') as tls:
                            c=http.client.HTTPConnection('api.example.net',port,timeout=4);c.sock=tls
                            c.request(method,path,body=body,headers=headers or {})
                            res=c.getresponse();return res.status,res.read()
                for path in ('/api/v1/health','/api/v1/status','/api/v1/capabilities','/api/v1/manage/backup/download'):
                    self.assertEqual(call(path,headers={'Authorization':'Bearer fixture'})[0],200)
                self.assertEqual(call('/api/v1/manage/backup','POST',b'{}',{'Authorization':'Bearer fixture'})[0],200)
                self.assertEqual(call('/api/v1/manage/backup/import','POST',b'x'*131072,{'Authorization':'Bearer fixture'})[0],200)
                self.assertEqual(call('/api/v1/manage/native/terminal?cols=80&rows=25',headers={'Upgrade':'websocket','Authorization':'Bearer fixture'})[0],200)
                self.assertEqual(call('/unrelated')[0],404)
                self.assertEqual(len(requests),7)
                self.assertTrue(all(x[1]=='Bearer fixture' for x in requests))
                self.assertEqual(requests[-2][2],131072)
                self.assertEqual(requests[-1][2],'websocket')
            finally:
                proc.terminate();proc.communicate(timeout=10);back.shutdown();back.server_close();thread.join(5)

if __name__=='__main__':unittest.main()
