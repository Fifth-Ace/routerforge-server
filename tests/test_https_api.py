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
    def test_foreign_listener_before_setup(self):
        with patch.object(h,'run') as command,patch.object(h,'ensure_dependencies') as install:
            command.return_value.stdout='LISTEN 0 128 *:80 *:* users:(("caddy",pid=20,fd=3))'
            with self.assertRaisesRegex(ValueError,'80 occupied: caddy'):
                h.configure(dict(enabled=True,automatic=True,port=2233),obtain=True)
            install.assert_not_called()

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
        with tempfile.TemporaryDirectory() as d,patch.object(h,'STATE',Path(d)):
            s=h.certificate_settings('8.8.8.8',2233,True)
            def acme(*args,**kwargs):
                if args[0]=='--install-cert':
                    Path(s['cert']).write_text('fixture cert');Path(s['key']).write_text('fixture key')
            with patch.object(h,'acme_command',side_effect=acme) as cli,patch.object(h,'install_renewal') as timer:
                h.issue(s)
                args=cli.call_args_list[0].args
                self.assertIn('--webroot',args);self.assertIn('shortlived',args);self.assertIn('3',args)
                self.assertNotIn('--force',args);self.assertEqual(cli.call_args_list[0].kwargs,{'allow_skip':True})
                self.assertEqual(cli.call_args_list[1].args[0],'--install-cert')
                self.assertIn('--reloadcmd',cli.call_args_list[1].args);timer.assert_called_once()
            self.assertTrue(h.managed_acme(s))
            with patch.object(h,'acme_command') as cli,patch.object(h,'local_health'),patch.object(h,'verify_http01'):
                h.renew(s);cli.assert_called_once_with('--renew','-d','8.8.8.8','--ecc',allow_skip=True)
                cli.reset_mock();h.renew(dict(s,cert='/etc/letsencrypt/live/old/fullchain.pem',key='/etc/letsencrypt/live/old/privkey.pem'));cli.assert_not_called()
    def test_domain_and_old_certificate_paths(self):
        s=h.certificate_settings('api.example.net',2233,True)
        self.assertTrue(h.managed_acme(s));self.assertNotIn('/etc/letsencrypt',s['cert'])
        manual=self.settings();self.assertFalse(h.managed_acme(manual))
        with patch.object(h,'acme_command',side_effect=RuntimeError('test stop')) as cli:
            with self.assertRaises(RuntimeError):h.issue(s)
            self.assertNotIn('shortlived',cli.call_args.args)
    def test_client_integrity_failure(self):
        with tempfile.TemporaryDirectory() as d,patch.object(h,'STATE',Path(d)),patch.object(h,'run'):
            with self.assertRaisesRegex(ValueError,'ACME_DOWNLOAD_INTEGRITY_FAILED'):h.ensure_acme()
            self.assertFalse((h.acme_home()/'acme.sh').exists())
    def test_acme_skip_and_failure(self):
        with tempfile.TemporaryDirectory() as d,patch.object(h,'STATE',Path(d)):
            h.acme_home().mkdir(mode=0o700)
            script=h.acme_home()/'acme.sh';script.write_bytes(b'fixture')
            with patch.object(h,'ACME_BLOB',h.blob_id(b'fixture')),patch.object(h.subprocess,'run') as cli:
                cli.return_value.returncode=2;h.acme_command('--renew','-d','8.8.8.8','--ecc',allow_skip=True)
                with self.assertRaises(subprocess.CalledProcessError):h.acme_command('--install-cert','-d','8.8.8.8')
                cli.return_value.returncode=1
                with self.assertRaises(subprocess.CalledProcessError):h.acme_command('--renew','-d','8.8.8.8',allow_skip=True)
    def test_timer_contract(self):
        with tempfile.TemporaryDirectory() as d,patch.object(h,'UNIT_DIR',Path(d)),patch.object(h,'run') as cli:
            h.install_renewal()
            timer=(Path(d)/(h.RENEW_UNIT+'.timer')).read_text();service=(Path(d)/(h.RENEW_UNIT+'.service')).read_text()
            self.assertIn('00,06,12,18',timer);self.assertIn('Persistent=true',timer);self.assertIn('https renew',service)
            self.assertIn(('systemctl','enable','--now',h.RENEW_UNIT+'.timer'),[x.args for x in cli.call_args_list])
            path=Path(d)/(h.RENEW_UNIT+'.timer');path.write_text('foreign unit')
            with self.assertRaisesRegex(ValueError,'ACME_RENEWAL_UNIT_CONFLICT'):h.install_renewal()
            self.assertEqual(path.read_text(),'foreign unit')

    def test_public_webroot_modes_and_private_parent(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); private=root/'private';private.mkdir(mode=0o700)
            public=root/'www';public.mkdir(mode=0o755)
            old_mask=os.umask(0o077)
            try:
                with patch.object(h,'WEBROOT',public/'routerforge-acme'):
                    path=h.prepare_webroot()
                    for p in (h.WEBROOT,path.parent,path):self.assertEqual(p.stat().st_mode&0o777,0o755)
                    self.assertEqual(private.stat().st_mode&0o777,0o700)
                    h.prepare_webroot() # idempotent
            finally:os.umask(old_mask)
            with patch.object(h,'WEBROOT',public/'linked'):
                h.WEBROOT.symlink_to(private,target_is_directory=True)
                with self.assertRaisesRegex(ValueError,'ACME_WEBROOT_SYMLINK'):h.prepare_webroot()
            self.assertEqual(private.stat().st_mode&0o777,0o700)

    def test_preflight_failure_stops_ca_and_rolls_back(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);conf=root/'routerforge-api.conf';state=root/'state';state.mkdir(mode=0o700)
            old=h.MARKER.encode()+b'# prior\n';conf.write_bytes(old)
            with patch.object(h,'CONFIG',conf),patch.object(h,'STATE',state),patch.object(h,'WEBROOT',root/'public'),patch.object(h,'ensure_dependencies'),patch.object(h,'run'),patch.object(h,'nginx_reload'),patch.object(h,'verify_http01',side_effect=ValueError('ACME_HTTP01_LOCAL_FAILED')),patch.object(h,'issue') as issue:
                s=h.certificate_settings('8.8.8.8',2233,True)
                with self.assertRaisesRegex(ValueError,'ACME_HTTP01_LOCAL_FAILED'):h.configure(s,obtain=True)
                issue.assert_not_called();self.assertEqual(conf.read_bytes(),old);self.assertFalse((state/'settings.json').exists())

    def test_migrate_saved_webroot_without_reissue(self):
        with tempfile.TemporaryDirectory() as d,patch.object(h,'STATE',Path(d)):
            s=h.certificate_settings('8.8.8.8',2233,True)
            directory=h.acme_home()/'8.8.8.8_ecc';directory.mkdir(parents=True,mode=0o700)
            conf=directory/'8.8.8.8.conf'
            original=b"Le_Domain='8.8.8.8'\nLe_Webroot='/var/lib/routerforge-server/acme'\nLe_NextRenewTime='123'\n"
            conf.write_bytes(original);conf.chmod(0o600)
            h.migrate_acme_webroot(s)
            expected=original.replace(b'/var/lib/routerforge-server/acme',b'/var/www/routerforge-acme')
            self.assertEqual(conf.read_bytes(),expected);h.migrate_acme_webroot(s);self.assertEqual(conf.read_bytes(),expected)
            with patch.object(h,'verify_http01') as probe,patch.object(h,'acme_command') as cli,patch.object(h,'local_health'):
                h.renew(s);probe.assert_called_once_with(s);cli.assert_called_once_with('--renew','-d','8.8.8.8','--ecc',allow_skip=True)
            legacy=dict(s,cert='/etc/letsencrypt/live/old/fullchain.pem',key='/etc/letsencrypt/live/old/privkey.pem')
            self.assertIn('root /var/lib/routerforge-server/acme;',h.render(legacy,challenge_only=True))
            self.assertIn('root /var/www/routerforge-acme;',h.render(s,challenge_only=True))

class RealTLS(unittest.TestCase):
    def test_http01_webroot(self):
        if not shutil.which('nginx') or os.geteuid()!=0:
            if os.environ.get('RFS_REQUIRE_HTTPS')=='1':self.fail('root and nginx required')
            self.skipTest('root/nginx unavailable')
        with tempfile.TemporaryDirectory(prefix='rfs-acme-http01-') as d:
            root=Path(d);root.chmod(0o755)
            private=root/'routerforge-server';private.mkdir(mode=0o700)
            oldweb=private/'acme';public=root/'www';public.mkdir(mode=0o755);web=public/'routerforge-acme'
            # Reproduce the actual deployment: unprivileged www-data workers,
            # a root-only RFS parent, and a restrictive renewal umask.
            mask=os.umask(0o077)
            try:
                for w in (oldweb,web):
                    with patch.object(h,'WEBROOT',w):h.prepare_webroot()
            finally:os.umask(mask)
            with socket.socket() as reserve:reserve.bind(('127.0.0.1',0));port=reserve.getsockname()[1]
            s=h.certificate_settings('8.8.8.8',2233,True)
            bad=h.certificate_settings('9.9.9.9',2233,True)
            fragments=[]
            for w,settings in ((oldweb,bad),(web,s)):
                with patch.object(h,'WEBROOT',w):fragments.append(h.render(settings,challenge_only=True).replace('listen 80;',f'listen 127.0.0.1:{port};'))
            config=root/'nginx.conf'
            config.write_text('user www-data;\npid '+str(root/'nginx.pid')+';\nerror_log '+str(root/'error.log')+';\nevents {}\nhttp {\n client_body_temp_path '+str(root/'body')+';\n proxy_temp_path '+str(root/'proxy')+';\n fastcgi_temp_path '+str(root/'fastcgi')+';\n uwsgi_temp_path '+str(root/'uwsgi')+';\n scgi_temp_path '+str(root/'scgi')+';\n'+'\n'.join(fragments)+'\n}\n')
            cmd=['nginx','-p',d+'/', '-c',str(config)]
            subprocess.run(cmd+['-t'],check=True,capture_output=True)
            proc=subprocess.Popen(cmd+['-g','daemon off;'],stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
            try:
                for _ in range(50):
                    try:
                        with socket.create_connection(('127.0.0.1',port),timeout=.2):break
                    except OSError:time.sleep(.1)
                else:self.fail('nginx did not start')
                with patch.object(h,'WEBROOT',oldweb):
                    with self.assertRaisesRegex(ValueError,'HTTP 404'):h.verify_http01(bad,port,attempts=1)
                    self.assertEqual(list((oldweb/'.well-known'/'acme-challenge').iterdir()),[])
                self.assertIn('Permission denied',(root/'error.log').read_text())
                with patch.object(h,'WEBROOT',web):
                    mask=os.umask(0o077)
                    try:h.verify_http01(s,port,attempts=3)
                    finally:os.umask(mask)
                    self.assertEqual(list((web/'.well-known'/'acme-challenge').iterdir()),[])
                self.assertEqual(private.stat().st_mode&0o777,0o700)
                c=http.client.HTTPConnection('127.0.0.1',port,timeout=4)
                try:
                    c.request('GET','/api/v1/status',headers={'Host':'8.8.8.8'});res=c.getresponse();self.assertEqual(res.status,404);res.read()
                finally:c.close()
            finally:proc.terminate();proc.communicate(timeout=10)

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
