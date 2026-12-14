"""Real HTTP WebSocket -> Unix broker -> PTY / local SFTP / existing RPC."""
import base64
import hashlib
import json
import os
from pathlib import Path
import socket
import struct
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

TOKEN='A'*43
MONITOR='M'*43


def exact(conn,n):
    out=bytearray()
    while len(out)<n:
        data=conn.recv(n-len(out))
        if not data:raise EOFError()
        out.extend(data)
    return bytes(out)


def frame(conn,op,data=b''):
    mask=os.urandom(4);n=len(data)
    head=bytes([128|op,128|n]) if n<126 else bytes([128|op,254])+struct.pack('!H',n)
    conn.sendall(head+mask+bytes(v^mask[i%4] for i,v in enumerate(data)))


def receive(conn):
    a,b=exact(conn,2);assert a&0xf0==128 and not b&128
    n=b&127
    if n==126:n=struct.unpack('!H',exact(conn,2))[0]
    elif n==127:n=struct.unpack('!Q',exact(conn,8))[0]
    assert n<=65536
    return a&15,exact(conn,n)


def event(conn):
    while True:
        op,data=receive(conn)
        if op==9:frame(conn,10,data);continue
        return op,data


def until(conn,needle):
    seen=bytearray();end=time.monotonic()+10
    while time.monotonic()<end:
        try:op,data=event(conn)
        except (TimeoutError,EOFError):break
        if op==2:
            seen.extend(data)
            if needle in seen:return bytes(seen)
        elif op==8:break
    raise AssertionError('missing terminal output: '+repr(bytes(seen[-1000:])))


def u32(n):return struct.pack('!I',n)
def string(data):return u32(len(data))+data


class WireSFTP:
    def __init__(self,conn):self.conn=conn;self.buf=bytearray();self.ident=0
    def send(self,data):frame(self.conn,2,u32(len(data))+data)
    def recv(self,n):
        while len(self.buf)<n:
            op,raw=event(self.conn)
            if op!=2:raise AssertionError((op,raw))
            self.buf.extend(raw)
        out=bytes(self.buf[:n]);del self.buf[:n];return out
    def packet(self):return self.recv(struct.unpack('!I',self.recv(4))[0])
    def rpc(self,op,data):
        self.ident+=1;self.send(bytes([op])+u32(self.ident)+data);reply=self.packet()
        assert reply[1:5]==u32(self.ident),reply
        return reply[0],reply[5:]
    def status(self,op,data):
        kind,body=self.rpc(op,data);assert kind==101 and body[:4]==u32(0),(kind,body)
    def open(self,path,flags):
        kind,body=self.rpc(3,string(path)+u32(flags)+u32(0));assert kind==102,(kind,body)
        return body[:4+struct.unpack('!I',body[:4])[0]]


class Native(unittest.TestCase):
    def test_native_round_trip(self):
        required=os.environ.get('RFS_REQUIRE_NATIVE')=='1';systemd=Path('/run/systemd/system').is_dir()
        if os.geteuid()!=0:
            if required:self.fail('root required')
            self.skipTest('root required')
        if required:self.assertTrue(systemd,'systemd required in CI')
        with tempfile.TemporaryDirectory(prefix='rfs-native-fixture-',dir='/var/lib') as tmp:
            root=Path(tmp);conf=root/'config';conf.mkdir(mode=0o700);tokenfile=conf/'token.sha256';tokenfile.write_text(m.digest_token(TOKEN)+'\n');tokenfile.chmod(0o600)
            marker=conf/m.FULL_ACCESS
            broker=root/'management.py';broker.write_text((SRC/'management.py').read_text().replace("CONF = Path('/etc/routerforge-server/management')",'CONF = Path('+repr(str(conf))+')').replace('APP = Path(__file__).resolve().parent','APP = Path('+repr(str(SRC))+')'))
            path=str(root/'native.sock');units=[];listener=None;thread=None;stop=threading.Event();procs=[];errors=[]
            if systemd:
                name='rfs-native-fixture-'+root.name.rsplit('-',1)[-1];unit=name+'.socket'
                for filename,data in [(unit,(SRC/m.NATIVE_UNIT).read_text().replace(m.NATIVE_SOCKET,path).replace('SocketGroup='+m.GROUP,'SocketGroup=root')),(name+'@.service',(SRC/m.NATIVE_SERVICE).read_text().replace('/opt/routerforge-server/management.py',str(broker)))]:
                    p=Path('/run/systemd/system')/filename;p.write_text(data);units.append(p)
                subprocess.run(['/usr/bin/systemctl','daemon-reload'],check=True);subprocess.run(['/usr/bin/systemctl','start',unit],check=True)
            else:
                listener=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);listener.bind(path);listener.listen(8);listener.settimeout(.1)
                def serve():
                    while not stop.is_set():
                        try:conn,_=listener.accept()
                        except socket.timeout:continue
                        except OSError:break
                        with conn:procs.append(subprocess.Popen([sys.executable,'-B',str(broker),'broker-native'],stdin=conn,stdout=conn,stderr=subprocess.PIPE))
                thread=threading.Thread(target=serve);thread.start()
            http=monitor.Server(('127.0.0.1',0),m.digest_token(MONITOR),limit=300);front=threading.Thread(target=http.serve_forever,kwargs={'poll_interval':.02});front.start()
            def connect(mode,token=TOKEN):
                c=socket.create_connection(('127.0.0.1',http.server_port),timeout=10);key=base64.b64encode(os.urandom(16)).decode()
                c.sendall((f'GET {m.NATIVE_PATH}{mode}?cols=80&rows=24 HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {key}\r\n\r\n').encode())
                raw=bytearray()
                while not raw.endswith(b'\r\n\r\n'):
                    raw.extend(exact(c,1));self.assertLess(len(raw),8192)
                status=int(raw.split(b' ')[1]);headers=raw.decode().lower()
                if status==101:self.assertIn('sec-websocket-accept: '+base64.b64encode(hashlib.sha1((key+'258EAFA5-E914-47DA-95CA-C5AB0DC85B11').encode()).digest()).decode().lower(),headers)
                return status,c
            try:
                with patch.object(m,'NATIVE_SOCKET',path):
                    for mode in ('terminal','files','proxy'):
                        status,c=connect(mode,MONITOR);c.close();self.assertEqual(status,401)
                    for mode in ('terminal','files'):
                        status,c=connect(mode);c.close();self.assertEqual(status,403)
                    # Structured management doesn't require full root shell access.
                    status,c=connect('proxy');self.assertEqual(status,101)
                    with c:
                        self.assertEqual(json.loads(event(c)[1])['state'],'connected')
                        frame(c,1,b'{"op":"invalid-native-fixture"}');out=bytearray()
                        while True:
                            op,data=event(c)
                            if op==2:out.extend(data)
                            elif op==1 and json.loads(data)['state']=='closed':break
                            else:self.fail((op,data))
                        result=json.loads(out);self.assertEqual(result['schemaVersion'],1);self.assertFalse(result['ok']);self.assertEqual(result['error'],'UNSUPPORTED_RPC_OPERATION')
                    marker.write_bytes(b'enabled\n');marker.chmod(0o600)
                    status,c=connect('terminal');self.assertEqual(status,101)
                    with c:
                        self.assertEqual(json.loads(event(c)[1])['state'],'connected')
                        frame(c,1,b'{"type":"resize","cols":122,"rows":43}')
                        frame(c,2,b"printf '\\nNATIVE_%s\\n' OK; stty size; id -u\r")
                        until(c,b'NATIVE_OK\r\n43 122\r\n0\r\n')
                        frame(c,2,b"printf '\nSLEEP_%s\n' START; sleep 30\r");until(c,b'SLEEP_START\r\n');time.sleep(.1);frame(c,2,b'\x03');frame(c,2,b"printf '\\nCTRL_%s\\n' OK\r");until(c,b'CTRL_OK\r\n')
                        # Revocation closes the active root session, not only new requests.
                        marker.unlink()
                        deadline=time.monotonic()+8;closed=False
                        while time.monotonic()<deadline:
                            try:op,data=event(c)
                            except EOFError:closed=True;break
                            if op==8 or op==1 and json.loads(data)['state']=='closed':closed=True;break
                        self.assertTrue(closed)
                    marker.write_bytes(b'enabled\n');marker.chmod(0o600)
                    if Path('/usr/lib/openssh/sftp-server').is_file():
                        status,c=connect('files');self.assertEqual(status,101)
                        with c:
                            wire=WireSFTP(c);wire.send(b'\x01'+u32(3));self.assertEqual(wire.packet()[:5],b'\x02'+u32(3))
                            target=os.fsencode(root/'native-data');payload=os.urandom(8192);handle=wire.open(target,2|8|16)
                            wire.status(6,handle+struct.pack('!Q',0)+string(payload));wire.status(4,handle)
                            handle=wire.open(target,1);kind,body=wire.rpc(5,handle+struct.pack('!QI',0,len(payload)));self.assertEqual(kind,103);self.assertEqual(body,string(payload));wire.status(4,handle);wire.status(13,string(target));self.assertFalse(Path(os.fsdecode(target)).exists());frame(c,8,b'\x03\xe8')
                    elif required:self.fail('openssh-sftp-server required in CI')
                    else:print('LOCAL SFTP SUBSYSTEM: NOT AVAILABLE / CI REQUIRED',flush=True)
                    # Monitoring token remains valid for monitoring, but never for native tools.
                    tokenfile.write_text(m.digest_token('B'*43)+'\n')
                    status,c=connect('terminal');c.close();self.assertEqual(status,401)
            finally:
                http.shutdown();front.join(5);http.server_close();stop.set()
                if thread:thread.join(5);listener.close()
                for p in procs:
                    try:_,stderr=p.communicate(timeout=10)
                    except subprocess.TimeoutExpired:p.kill();_,stderr=p.communicate();errors.append('broker timeout')
                    if p.returncode:errors.append(stderr.decode('utf-8','replace'))
                if units:
                    subprocess.run(['/usr/bin/systemctl','stop',unit],check=False)
                    for p in units:p.unlink(missing_ok=True)
                    subprocess.run(['/usr/bin/systemctl','daemon-reload'],check=True)
            self.assertEqual(errors,[])

if __name__=='__main__':unittest.main()
