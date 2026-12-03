import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import proxy


def args(**values):
    defaults=dict(name='demo',domain='demo.example',upstream_host='127.0.0.1',upstream_port=3000,scheme='http',path='/',bind='127.0.0.1',listen=8080,tls_cert=None,tls_key=None,upstream_ca=None,auth_file=None,websocket=False,json=True)
    defaults.update(values)
    return argparse.Namespace(**defaults)


class Preview(unittest.TestCase):
    def test_fixed_target(self):
        c=proxy.preview(args(path='/api/',websocket=True))
        self.assertIn('proxy_pass http://127.0.0.1:3000;',c)
        self.assertIn('location ^~ /api/ {',c)
        self.assertIn('location / { return 404; }',c)
        self.assertIn('if ($host != demo.example) { return 421; }',c)
        self.assertIn('map $http_upgrade $rfs_demo_upgrade {',c)
        self.assertNotIn('$http_host',c)
        self.assertEqual(c,proxy.preview(args(path='/api/',websocket=True)))

    def test_https_verify(self):
        with self.assertRaises(proxy.Invalid): proxy.preview(args(scheme='https'))
        c=proxy.preview(args(scheme='https',upstream_host='backend.example',upstream_ca='/etc/ssl/certs/ca-certificates.crt'))
        self.assertIn('proxy_ssl_verify on;',c)
        self.assertIn('proxy_ssl_name backend.example;',c)
        self.assertNotIn('proxy_ssl_verify off',c)

    def test_tls_and_auth(self):
        with self.assertRaises(proxy.Invalid): proxy.preview(args(tls_cert='/etc/cert.pem'))
        with self.assertRaises(proxy.Invalid): proxy.preview(args(auth_file='/etc/auth'))
        c=proxy.preview(args(listen=443,tls_cert='/etc/cert.pem',tls_key='/etc/key.pem',auth_file='/etc/auth'))
        self.assertIn('listen 127.0.0.1:443 ssl;',c)
        self.assertIn('auth_basic_user_file /etc/auth;',c)

    def test_ipv6_and_local_host(self):
        self.assertIn('proxy_pass http://[::1]:3000;',proxy.preview(args(upstream_host='::1',bind='::1')))
        self.assertIn('proxy_pass http://localhost:3000;',proxy.preview(args(upstream_host='localhost')))

    def test_injection_and_invalid_inputs(self):
        for v in [dict(domain='demo.example; include /tmp/x'),dict(domain='*.example'),dict(upstream_host='$host'),dict(upstream_host='fe80::1%abc;{'),dict(bind='fe80::1%x'),dict(path='/a/../'),dict(path='/a;'),dict(path='/a'),dict(name='../a'),dict(listen=0),dict(upstream_port=65536),dict(tls_cert='/etc/a;bad',tls_key='/etc/key'),dict(tls_cert='/etc/../key',tls_key='/etc/key')]:
            with self.subTest(v=v), self.assertRaises(proxy.Invalid): proxy.preview(args(**v))

    def test_real_nginx_candidate(self):
        if os.name!='posix' or not shutil.which('nginx'): self.skipTest('nginx binary unavailable; CI/local platform dependent')
        for a in (args(),args(path='/api/',websocket=True),args(upstream_host='::1',bind='::1')):
            self.assertEqual(proxy.validate_candidate(proxy.preview(a))['state'],'pass')
        self.assertEqual(proxy.validate_candidate('not_a_directive;\n')['state'],'fail')

    def test_real_tls_candidate(self):
        if os.name!='posix' or not shutil.which('nginx') or not shutil.which('openssl'): self.skipTest('nginx/openssl unavailable')
        with tempfile.TemporaryDirectory(prefix='rfs-proxy-test-') as td:
            cert=str(Path(td)/'cert.pem');key=str(Path(td)/'key.pem')
            subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=demo.example','-keyout',key,'-out',cert],check=True,capture_output=True,timeout=20)
            c=proxy.preview(args(listen=8443,tls_cert=cert,tls_key=key,scheme='https',upstream_ca=cert,websocket=True))
            self.assertEqual(proxy.validate_candidate(c)['state'],'pass')


class Inventory(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.base=Path(self.temp.name)/'nginx';self.base.mkdir()
        (self.base/'sites').mkdir()

    def tearDown(self): self.temp.cleanup()

    def write(self,path,content): (self.base/path).write_text(content,encoding='utf-8')

    def test_includes_vhosts_and_redaction(self):
        self.write('nginx.conf','events {}\nhttp { include sites/*.conf; }\nstream { server { listen 444; proxy_pass backend:123; } }\n')
        self.write('sites/site.conf','''# fake server_name bad.example;
server { listen 443 ssl; server_name demo.example *.example.net;
ssl_certificate /etc/ssl/public.pem;
ssl_certificate_key /etc/ssl/SECRET_KEY.pem;
location /api/ { proxy_pass https://backend.example:8443/path; proxy_set_header Authorization "SUPER_SECRET"; }
location /secret/ { proxy_pass https://user:SECRET@backend.example/?token=SECRET; }
location ~ "^/a{2}$" { proxy_pass http://$backend; }
}''')
        d=proxy.Inventory(self.base).scan();t=json.dumps(d)
        self.assertEqual(d['state'],'parsed');self.assertEqual(d['files'],2);self.assertEqual(len(d['servers']),2)
        self.assertIn('https://backend.example:8443',t);self.assertIn('backend:123',t)
        self.assertNotIn('SECRET',t);self.assertNotIn('bad.example',t)
        self.assertFalse(d['effectiveConfigConfirmed'])
        self.assertEqual(len(proxy.assess_candidate(args(),d)['observedNameOverlaps']),1)

    def test_public_cert_only(self):
        if os.name!='posix' or not shutil.which('openssl'):self.skipTest('Linux openssl unavailable')
        from unittest.mock import patch
        cert=self.base/'fullchain.pem';key=self.base/'privkey.pem'
        subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=demo.example','-keyout',str(key),'-out',str(cert)],check=True,capture_output=True,timeout=20)
        with patch.object(proxy,'CERT_ROOTS',(self.base,)):
            entry={'path':str(cert)};proxy.cert_status(entry);self.assertEqual(entry['status'],'not_expired');self.assertIn('notAfter',entry['details'])
            entry={'path':str(key)};proxy.cert_status(entry);self.assertEqual(entry['status'],'PUBLIC_CERTIFICATE_PEM_REQUIRED')
            cert.write_bytes(cert.read_bytes()+key.read_bytes());entry={'path':str(cert)};proxy.cert_status(entry);self.assertEqual(entry['status'],'PUBLIC_CERTIFICATE_PEM_REQUIRED')
        self.assertIn(Path('/root/cert'),proxy.CERT_ROOTS)
    def test_safe_regex_route(self):
        self.write('nginx.conf','http { server { location ~ ^/api/(foo|bar)$ { proxy_pass http://127.0.0.1:1234; } location @fallback { proxy_pass http://127.0.0.1:1234; } location ~ "^/secret/[0-9]+$" { proxy_pass http://127.0.0.1:1234; } } }')
        routes=proxy.Inventory(self.base).scan()['servers'][0]['routes'];self.assertEqual(routes[0]['path'],'^/api/(foo|bar)$');self.assertEqual(routes[1]['path'],'@fallback');self.assertEqual(routes[2]['path'],'[dynamic or unsupported]')

    def test_partial_external_cycle_missing(self):
        self.write('nginx.conf','http { include ../outside.conf; include sites/a.conf; include missing.conf; }')
        self.write('sites/a.conf','include sites/a.conf;')
        d=proxy.Inventory(self.base).scan()
        self.assertEqual(d['state'],'partial')
        codes={w['code'] for w in d['warnings']}
        self.assertTrue({'OUTSIDE_CONFIG_ROOT','INCLUDE_CYCLE_OR_DEPTH','INCLUDE_NOT_FOUND'}<=codes)

    def test_partial_invalid_syntax(self):
        self.write('nginx.conf','http { server { server_name "bad; } }')
        self.assertEqual(proxy.Inventory(self.base).scan()['state'],'partial')

    def test_symlink_outside(self):
        outside=Path(self.temp.name)/'outside.conf';outside.write_text('server { server_name secret.example; }')
        try: (self.base/'sites/link.conf').symlink_to(outside)
        except (OSError,NotImplementedError): self.skipTest('symlinks unavailable')
        self.write('nginx.conf','http { include sites/*.conf; }')
        d=proxy.Inventory(self.base).scan()
        self.assertEqual(d['state'],'partial');self.assertNotIn('secret.example',json.dumps(d))

    def test_read_only(self):
        self.write('nginx.conf','http { server { listen 80; server_name test.example; } }')
        p=self.base/'nginx.conf';before=hashlib.sha256(p.read_bytes()).hexdigest()
        proxy.Inventory(self.base).scan()
        self.assertEqual(hashlib.sha256(p.read_bytes()).hexdigest(),before)
        self.assertEqual(len(list(self.base.iterdir())),2)


if __name__=='__main__': unittest.main(verbosity=2)
