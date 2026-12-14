"""Real HTTP archive transfer through the isolated Unix stream broker."""
import hashlib
import http.client
from http.client import IncompleteRead
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

SRC=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(SRC))
import backup as b
import management as m
import monitor

MANAGE='A'*43
MONITOR='M'*43

class Stream(unittest.TestCase):
    def test_real_archive_stream(self):
        if os.geteuid()!=0 or not b.rff_ready():
            if os.environ.get('RFS_REQUIRE_STREAM')=='1':self.fail('root and RFF dependencies required')
            self.skipTest('root/RFF dependencies unavailable')
        with tempfile.TemporaryDirectory(prefix='rfs-mgmt-stream-',dir='/var/lib') as tmp:
            root=Path(tmp);source=root/'source';source.mkdir();(source/'payload').write_bytes(os.urandom(3*1024*1024))
            engine=b.Engine(root/'engine');engine.restic=None
            b.profile_add_rpc(engine,{'id':'local','repository':str(root/'archives'),'mount':None,'backend':'local','password':'','initialize':True,'credentials':None,'format':'rff'})
            key='ab'*32
            task=b.task_save(engine,{'id':'files','profile':'local','mode':'files','paths':[str(source)],'format':'rff','encrypted':True,'key':key,'retention':{'last':2}})
            ident=b.task_backup(engine,task);archive=root/'archives'/ident/'archive.rff';wire=archive.read_bytes();self.assertGreater(len(wire),2*1024*1024)
            app=root/'app';app.mkdir();conf=root/'config';conf.mkdir(mode=0o700)
            tokenfile=conf/'token.sha256';tokenfile.write_text(m.digest_token(MANAGE)+'\n');tokenfile.chmod(0o600)
            (app/'backup.py').write_text((SRC/'backup.py').read_text().replace("ROOT = Path('/var/lib/routerforge-server/backup-engine')",'ROOT = Path('+repr(str(engine.root))+')'))
            broker=app/'management.py';broker.write_text((SRC/'management.py').read_text().replace("CONF = Path('/etc/routerforge-server/management')",'CONF = Path('+repr(str(conf))+')'))
            path=str(root/'stream.sock');errors=[];units=[];listener=None;thread=None;stop=threading.Event()
            systemd=Path('/run/systemd/system').is_dir()
            if os.environ.get('RFS_REQUIRE_STREAM')=='1':self.assertTrue(systemd,'systemd required in CI')
            if systemd:
                name='rfs-stream-fixture-'+root.name.rsplit('-',1)[-1];unit=name+'.socket'
                for filename,data in [(unit,(SRC/m.STREAM_UNIT).read_text().replace(m.STREAM_SOCKET,path).replace('SocketGroup='+m.GROUP,'SocketGroup=root')),(name+'@.service',(SRC/m.STREAM_SERVICE).read_text().replace('/opt/routerforge-server/management.py',str(broker)))]:
                    p=Path('/run/systemd/system')/filename;p.write_text(data);units.append(p)
                subprocess.run(['/usr/bin/systemctl','daemon-reload'],check=True);subprocess.run(['/usr/bin/systemctl','start',unit],check=True)
            else:
                listener=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);listener.bind(path);listener.listen(2);listener.settimeout(.1)
                def serve():
                    while not stop.is_set():
                        try:conn,_=listener.accept()
                        except socket.timeout:continue
                        except OSError:break
                        with conn:
                            proc=subprocess.run([sys.executable,'-B',str(broker),'broker-stream'],stdin=conn,stdout=conn,stderr=subprocess.PIPE,timeout=60)
                            if proc.returncode:errors.append(proc.stderr.decode('utf-8','replace'))
                thread=threading.Thread(target=serve);thread.start()
            http=monitor.Server(('127.0.0.1',0),m.digest_token(MONITOR),limit=300);front=threading.Thread(target=http.serve_forever,kwargs={'poll_interval':.02});front.start()
            def call(path,body,token=MANAGE,headers=None):
                conn=http_client(http.server_port)
                try:
                    conn.request('POST',path,body=body,headers={'Authorization':'Bearer '+token,**(headers or {})});res=conn.getresponse();return res.status,res.read(),res.getheader('Content-Disposition')
                finally:conn.close()
            download=json.dumps({'id':ident,'storage':'nas:local'}).encode();dh={'Content-Type':'application/json'};uh={'Content-Type':'application/octet-stream','X-RFS-RFF-Storage':'server','X-RFS-RFF-Key':key}
            try:
                with patch.object(m,'STREAM_SOCKET',path):
                    self.assertEqual(call(m.DOWNLOAD_PATH,download,MONITOR,dh)[0],401)
                    # Reject unauthorized uploads before reading the declared archive body.
                    # Sending the whole body first races the server's intentional close:
                    # http.client may raise BrokenPipeError before it can read the 401.
                    conn=http_client(http.server_port)
                    try:
                        conn.request('POST',m.IMPORT_PATH,headers={'Authorization':'Bearer '+MONITOR,'Content-Length':str(len(wire)),**uh})
                        res=conn.getresponse();self.assertEqual(res.status,401)
                        self.assertEqual(json.loads(res.read())['error'],'MANAGEMENT_UNAUTHORIZED')
                    finally:conn.close()
                    self.assertEqual(b.rff_list(engine),[])
                    status,data,disposition=call(m.DOWNLOAD_PATH,download,headers=dh);self.assertEqual(status,200);self.assertEqual(data,wire);self.assertEqual(disposition,'attachment; filename="server-'+ident+'.rff"')
                    status,data,_=call(m.IMPORT_PATH,wire,headers=uh);self.assertEqual(status,200,data);new=json.loads(data)['result']['id'];rows=b.rff_list(engine);self.assertEqual(len(rows),1);self.assertEqual(rows[0]['id'],new);self.assertEqual(rows[0]['sha256'],hashlib.sha256(wire).hexdigest())
                    damaged=bytearray(wire);damaged[-25]^=1
                    self.assertEqual(call(m.IMPORT_PATH,bytes(damaged),headers=uh)[0],400)
                    self.assertEqual(call(m.IMPORT_PATH,wire,headers=dict(uh,**{'X-RFS-RFF-Key':'cd'*32}))[0],400)
                    self.assertEqual([x['id'] for x in b.rff_list(engine)],[new])
                    archive.write_bytes(bytes(damaged))
                    with self.assertRaises((IncompleteRead,OSError)):call(m.DOWNLOAD_PATH,download,headers=dh)
                self.assertEqual(errors,[])
            finally:
                http.shutdown();front.join(5);http.server_close();stop.set()
                if thread:thread.join(5);listener.close()
                if units:
                    subprocess.run(['/usr/bin/systemctl','stop',unit],check=False)
                    for p in units:p.unlink(missing_ok=True)
                    subprocess.run(['/usr/bin/systemctl','daemon-reload'],check=True)

def http_client(port):return http.client.HTTPConnection('127.0.0.1',port,timeout=60)

if __name__=='__main__':unittest.main()
