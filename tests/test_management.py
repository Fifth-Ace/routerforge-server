"""Native HTTP -> local Unix broker -> existing backup engine acceptance.
Systemd worker is required in CI; local runs still exercise the real RFF codec.
No live RFS files, ports, service units or credentials are changed.
"""
import contextlib
import hashlib
import http.client
import importlib.util
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

SRC=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(SRC))
import management as m
import monitor

MONITOR='M'*43
MANAGE='A'*43


class Protocol(unittest.TestCase):
    def test_scopes_and_invalid_request(self):
        calls=[]
        def execute(request):
            calls.append(request);return {'ok':True,'result':request['action']}
        digest=m.digest_token(MANAGE)
        for token in (None,MONITOR,'bad'):
            self.assertEqual(m.dispatch({'token':token,'request':{'action':'capabilities'}},digest,execute)[0],401)
        self.assertEqual(m.dispatch({'token':MANAGE,'request':{'action':'capabilities'},'exec':'id'},digest,execute)[0],400)
        self.assertEqual(m.dispatch({'token':MANAGE,'request':[]},digest,execute)[0],400)
        self.assertEqual(calls,[])
        self.assertEqual(m.dispatch({'token':MANAGE,'request':{'action':'capabilities'}},digest,execute),(200,{'ok':True,'result':'capabilities'}))
        self.assertEqual(len(calls),1)
        with self.assertRaises(ValueError):m.decode(b'{"action":"start","action":"cancel"}')

    def test_transport_failure_is_not_replayed(self):
        with tempfile.TemporaryDirectory() as d:
            path=str(Path(d)/'missing.sock')
            self.assertEqual(m.forward(MANAGE,{'action':'start','task':'x'},path),(503,m.error('MANAGEMENT_UNAVAILABLE')))
            with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as listener:
                listener.bind(path);listener.listen(1)
                frames=[]
                def cut():
                    conn,_=listener.accept()
                    with conn:frames.append(conn.recv(4096))
                thread=threading.Thread(target=cut);thread.start()
                try:self.assertEqual(m.forward(MANAGE,{'action':'start','task':'x'},path),(504,m.error('MANAGEMENT_OUTCOME_UNKNOWN')))
                finally:thread.join(5)
                self.assertEqual(len(frames),1)


class RealAPI(unittest.TestCase):
    def test_http_rff_roundtrip(self):
        if os.geteuid()!=0 or not shutil.which('zstd'):
            if os.environ.get('RFS_REQUIRE_SYSTEMD')=='1':self.fail('root and zstd required in CI')
            self.skipTest('root/zstd fixture required')
        has_systemd=Path('/run/systemd/system').is_dir()
        if os.environ.get('RFS_REQUIRE_SYSTEMD')=='1':self.assertTrue(has_systemd,'systemd required in CI')
        with tempfile.TemporaryDirectory(prefix='rfs-mgmt-',dir='/var/lib') as tmp:
            root=Path(tmp);app=root/'app';app.mkdir();conf=root/'config';conf.mkdir(mode=0o700)
            tokenfile=conf/'token.sha256';tokenfile.write_text(m.digest_token(MANAGE)+'\n');tokenfile.chmod(0o600)
            source=root/'data';source.mkdir();(source/'payload').write_bytes(b'native-api-RFF\0'*4096)
            original=(SRC/'backup.py').read_text();old="ROOT = Path('/var/lib/routerforge-server/backup-engine')";old_app="APP = '/opt/routerforge-server/backup.py'"
            self.assertEqual(original.count(old),1);self.assertEqual(original.count(old_app),1)
            module=app/'backup.py';module.write_text(original.replace(old,'ROOT = Path('+repr(str(root/'engine'))+')').replace(old_app,'APP = '+repr(str(module))))
            original=(SRC/'management.py').read_text();old="CONF = Path('/etc/routerforge-server/management')"
            self.assertEqual(original.count(old),1)
            broker=app/'management.py';broker.write_text(original.replace(old,'CONF = Path('+repr(str(conf))+')'))
            spec=importlib.util.spec_from_file_location('fixture_backup',module);b=importlib.util.module_from_spec(spec);spec.loader.exec_module(b)
            path=str(root/'broker.sock');done=threading.Event();created=[];errors=[]
            listener=None;thread=None;fixture_units=[];fixture_socket=None
            if has_systemd:
                # Actual socket activation using the shipped unit definitions,
                # with only isolated test paths/name and socket group substituted.
                name='rfs-management-fixture-'+root.name.rsplit('-',1)[-1]
                fixture_socket=name+'.socket'
                units=Path('/run/systemd/system')
                definitions={fixture_socket:(SRC/m.SOCKET_UNIT).read_text().replace(m.SOCKET,path).replace('SocketGroup='+m.GROUP,'SocketGroup=root'),
                    name+'@.service':(SRC/m.SERVICE_UNIT).read_text().replace('/opt/routerforge-server/management.py',str(broker))}
                try:
                    for unit,data in definitions.items():
                        target=units/unit
                        with target.open('x') as out:out.write(data)
                        fixture_units.append(target)
                    subprocess.run(['/usr/bin/systemctl','daemon-reload'],check=True)
                    subprocess.run(['/usr/bin/systemctl','start',fixture_socket],check=True)
                except BaseException:
                    for unit in fixture_units:unit.unlink(missing_ok=True)
                    subprocess.run(['/usr/bin/systemctl','daemon-reload'],check=False)
                    raise
            else:
                listener=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);listener.bind(path);listener.listen(8);listener.settimeout(.1)
                def serve():
                    while not done.is_set():
                        try:conn,_=listener.accept()
                        except socket.timeout:continue
                        except OSError:break
                        with conn:
                            p=subprocess.run([sys.executable,'-B',str(broker),'broker'],stdin=conn,stdout=conn,stderr=subprocess.PIPE,timeout=95)
                            if p.returncode:errors.append(p.stderr.decode('utf-8','replace'))
                thread=threading.Thread(target=serve);thread.start()
            http=monitor.Server(('127.0.0.1',0),m.digest_token(MONITOR),limit=300,universal_digest=m.digest_token(MANAGE))
            front=threading.Thread(target=http.serve_forever,kwargs={'poll_interval':.02});front.start()
            real_forward=m.forward
            def request(payload,token=MANAGE,url=m.PATH,method='POST',content_type='application/json'):
                conn=http_client(http.server_port)
                try:
                    headers={'Content-Type':content_type}
                    if token is not None:headers['Authorization']='Bearer '+token
                    raw=json.dumps(payload).encode() if method=='POST' else None
                    conn.request(method,url,body=raw,headers=headers)
                    res=conn.getresponse();data=res.read();self.assertNotIn(MANAGE.encode(),data);self.assertNotIn(MONITOR.encode(),data)
                    return res.status,json.loads(data)
                finally:conn.close()
            def api(payload):
                code,result=request(payload);self.assertEqual(code,200,result);self.assertTrue(result['ok'],result);return result['result']
            try:
                with patch.object(m,'forward',side_effect=lambda token,req:real_forward(token,req,path)):
                    self.assertEqual(request({'action':'profiles'},token=MONITOR)[0],401)
                    self.assertEqual(request({'action':'profiles'},token=None)[0],401)
                    self.assertEqual(request({'action':'profiles'},content_type='text/plain')[0],415)
                    self.assertEqual(request(None,token=MONITOR,url='/api/v1/capabilities',method='GET')[1]['readOnly'],True)
                    self.assertEqual(request(None,url='/api/v1/capabilities',method='GET')[1]['tokenScope'],'universal')
                    self.assertEqual(request(None,token=MONITOR,url='/api/v1/capabilities',method='GET')[1]['tokenScope'],'monitor')
                    self.assertEqual(request(None,token='z'*43,url='/api/v1/capabilities',method='GET')[0],401)
                    self.assertEqual(api({'action':'capabilities'})['direct_rff'],1)
                    self.assertEqual(api({'action':'profiles'}),[])
                    bad= request({'action':'shell','command':'id'})
                    self.assertEqual(bad,(200,{'ok':False,'error':'INVALID_RPC_ACTION_OR_FIELDS'}))
                    profile=api({'action':'profile-add','spec':{'id':'local','repository':str(root/'archives'),'mount':None,'backend':'local','password':'','initialize':True,'credentials':None,'format':'rff'}})
                    self.assertEqual(profile['format'],'rff')
                    task=api({'action':'task-save','spec':{'id':'files','profile':'local','mode':'files','paths':[str(source)],'format':'rff','encrypted':False,'retention':{'last':2}}})
                    self.assertEqual(task['format'],'rff')
                    self.assertEqual(api({'action':'tasks'})[0]['id'],'files')
                    e=b.Engine()
                    if has_systemd:
                        queued=api({'action':'start','task':'files'});created.append(queued['id']);deadline=time.monotonic()+120
                        while True:
                            result=api({'action':'run','id':queued['id']})
                            if result['state'] in b.TERMINAL:break
                            if time.monotonic()>deadline:self.fail('native RFF worker timeout')
                            time.sleep(.25)
                        self.assertEqual(result['state'],'success',result);ident=result['result_archive']
                    else:
                        # Only worker launch is unavailable in this container; the
                        # production direct capture/codec writes actual archive bytes.
                        ident=b.task_backup(e,b.task_get(e,'files'))
                        print('SYSTEMD WORKER: NOT RUN LOCALLY',flush=True)
                    rows=api({'action':'portable-list','storage':'nas:local'});self.assertEqual([x['id'] for x in rows],[ident]);self.assertGreater(rows[0]['bytes'],0)
                    api({'action':'rff-pin','storage':'nas:local','id':ident})
                    self.assertTrue(api({'action':'portable-list','storage':'nas:local'})[0]['pinned'])
                    api({'action':'rff-unpin','storage':'nas:local','id':ident})
                    self.assertFalse(api({'action':'portable-list','storage':'nas:local'})[0]['pinned'])
                    self.assertEqual(b.file_digest(root/'archives'/ident/'archive.rff')[1],rows[0]['sha256'])
                    # Rotation changes only the management token, not monitoring.
                    new='B'*43;tokenfile.write_text(m.digest_token(new)+'\n')
                    self.assertEqual(request({'action':'profiles'})[0],401)
                    self.assertEqual(request({'action':'profiles'},token=new)[0],200)
                    self.assertEqual(request(None,token=MONITOR,url='/api/v1/capabilities',method='GET')[0],200)
                self.assertEqual(errors,[])
            finally:
                for ident in created:subprocess.run(['/usr/bin/systemctl','stop',b.unit_name(ident)],capture_output=True,timeout=45)
                http.shutdown();front.join(5);http.server_close();done.set()
                if thread is not None:thread.join(5);listener.close()
                if fixture_socket is not None:
                    subprocess.run(['/usr/bin/systemctl','stop',fixture_socket],check=False)
                    for unit in fixture_units:unit.unlink(missing_ok=True)
                    subprocess.run(['/usr/bin/systemctl','daemon-reload'],check=True)


def http_client(port):return http.client.HTTPConnection('127.0.0.1',port,timeout=100)

if __name__=='__main__':unittest.main()
