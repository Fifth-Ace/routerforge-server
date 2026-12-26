#!/usr/bin/env python3
"""W4.12 native management gateway protocol and privileged backup RPC broker.
The HTTP frontend remains unprivileged. Only the Unix broker can run the existing
backup engine, and only after checking a distinct management credential.
"""
import argparse
import hashlib
import fcntl
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import socket
import stat
import subprocess
import sys
import tempfile

APP = Path(__file__).resolve().parent
SOCKET = '/run/routerforge-management.sock'
CONF = Path('/etc/routerforge-server/management')
HASH = CONF / 'token.sha256'
TOKEN = re.compile(r'[A-Za-z0-9_-]{43}\Z', re.ASCII)
REQUEST_MAX = 32768
FRAME_MAX = REQUEST_MAX + 512
RESPONSE_MAX = 256 * 1024
PATH = '/api/v1/manage/backup'
STREAM_SOCKET = '/run/routerforge-management-stream.sock'
STREAM_UNIT = 'routerforge-management-stream.socket'
STREAM_SERVICE = 'routerforge-management-stream@.service'
DOWNLOAD_PATH = PATH+'/download'
IMPORT_PATH = PATH+'/import'
SOCKET_UNIT = 'routerforge-management.socket'
SERVICE_UNIT = 'routerforge-management@.service'
MONITOR_UNIT = 'routerforge-monitor.service'
GROUP = 'routerforge-management'
SYSTEMD = Path('/etc/systemd/system')


def encoded(obj):
    return json.dumps(obj, ensure_ascii=False, allow_nan=False, separators=(',', ':')).encode('utf-8')


def unique_pairs(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError('duplicate key')
        out[key] = value
    return out


def decode(raw):
    return json.loads(raw, object_pairs_hook=unique_pairs, parse_constant=lambda _: (_ for _ in ()).throw(ValueError('invalid number')))


def error(code):
    return {'ok': False, 'error': code}


def digest_token(token):
    return hashlib.sha256(token.encode('ascii')).hexdigest()


def load_digest(path=HASH):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o077 or st.st_size != 65:
            raise ValueError('unsafe management credential')
        value = f.read(66).decode('ascii').strip()
    if not re.fullmatch('[a-f0-9]{64}', value):
        raise ValueError('invalid management credential')
    return value


def backup_rpc(request, app=APP):
    # Fixed executable and operation. Never interpolate shell, token or credentials
    # into argv or the environment. The existing engine owns validation and locks.
    raw = encoded(request)
    if len(raw) > REQUEST_MAX:
        return error('RPC_REQUEST_SIZE')
    if request=={'action':'management-status'}:
        return {'ok':True,'result':{'fullAccess':full_access_active()}}
    env = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'HOME': '/root', 'LC_ALL': 'C.UTF-8'}
    args=[sys.executable, '-B', str(app/'backup.py'), 'rpc']
    if str(request.get('action','')).startswith(('migration-', 'swap-')) and not native_full_enabled():
        return error('RFS_FULL_ACCESS_DISABLED')
    if request.get('action') in ('recovery-deploy-plan','recovery-deploy-start','recovery-cleanup-start') and not native_full_enabled():return error('RFS_FULL_ACCESS_DISABLED')
    if request.get('action')=='shared-storage-export':
        if set(request)!={'action','profile'} or not isinstance(request['profile'],str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,47}',request['profile']):
            return error('INVALID_MANAGEMENT_REQUEST')
        if not native_full_enabled():return error('RFS_FULL_ACCESS_DISABLED')
        args=[sys.executable, '-B', str(app/'backup.py'), 'shared-storage-export',request['profile']]
        raw=b''
    try:
        p = subprocess.run(args, input=raw,
                           stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env, timeout=85)
        if p.returncode or len(p.stdout) > RESPONSE_MAX:
            return error('MANAGEMENT_RPC_FAILED')
        result = decode(p.stdout)
        if not valid_response(result):
            return error('MANAGEMENT_RPC_FAILED')
        return result
    except subprocess.TimeoutExpired:
        return error('MANAGEMENT_OUTCOME_UNKNOWN')
    except (OSError, ValueError, TypeError, RecursionError):
        return error('MANAGEMENT_RPC_FAILED')


def valid_response(result):
    return isinstance(result, dict) and (set(result) == {'ok', 'result'} and result['ok'] is True or
        set(result) == {'ok', 'error'} and result['ok'] is False and isinstance(result['error'], str))


def dispatch(frame, digest, execute=backup_rpc):
    if not isinstance(frame, dict) or set(frame) != {'token', 'request'}:
        return 400, error('INVALID_MANAGEMENT_REQUEST')
    token = frame['token']
    if not isinstance(token, str) or not TOKEN.fullmatch(token) or not hmac.compare_digest(digest_token(token), digest):
        return 401, error('MANAGEMENT_UNAUTHORIZED')
    request = frame['request']
    if not isinstance(request, dict) or not isinstance(request.get('action'), str):
        return 400, error('INVALID_MANAGEMENT_REQUEST')
    result = execute(request)
    if not valid_response(result):
        return 502, error('MANAGEMENT_RPC_FAILED')
    if result == error('MANAGEMENT_OUTCOME_UNKNOWN'):
        return 504, result
    if result == error('MANAGEMENT_RPC_FAILED'):
        return 502, result
    return 200, result


def broker(source, destination, digest, execute=backup_rpc):
    try:
        raw = source.readline(FRAME_MAX + 1)
        if not raw.endswith(b'\n') or len(raw) > FRAME_MAX:
            raise ValueError('frame size')
        status, response = dispatch(decode(raw), digest, execute)
    except (ValueError, TypeError, OSError, RecursionError):
        status, response = 400, error('INVALID_MANAGEMENT_REQUEST')
    data = encoded({'status': status, 'response': response}) + b'\n'
    if len(data) > RESPONSE_MAX + 512:
        data = encoded({'status': 502, 'response': error('MANAGEMENT_RESPONSE_LIMIT')}) + b'\n'
    destination.write(data)
    destination.flush()


def forward(token, request, path=SOCKET):
    """Called by the unprivileged HTTP process; no privilege escalation there."""
    frame = encoded({'token': token, 'request': request}) + b'\n'
    if len(frame) > FRAME_MAX:
        return 400, error('RPC_REQUEST_SIZE')
    sent = False
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
            conn.settimeout(3)
            conn.connect(path)
            # After connect, even an interrupted send may have reached the broker.
            sent = True
            conn.sendall(frame)
            conn.settimeout(95)
            with conn.makefile('rb') as source:
                raw = source.readline(RESPONSE_MAX + 513)
        if len(raw) > RESPONSE_MAX + 512 or not raw.endswith(b'\n'):
            raise ValueError('invalid broker frame')
        result = decode(raw)
        if set(result) != {'status', 'response'} or result['status'] not in (200, 400, 401, 502, 504) or not valid_response(result['response']):
            raise ValueError('invalid broker response')
        return result['status'], result['response']
    except (OSError, ValueError, TypeError, RecursionError):
        return (504, error('MANAGEMENT_OUTCOME_UNKNOWN')) if sent else (503, error('MANAGEMENT_UNAVAILABLE'))



# Binary stream is a separate socket-activated process: JSON RPC keeps its
# short runtime limit; archives are never buffered in the gateway's memory.
STREAM_CHUNK = 256 * 1024


def stream_message(destination, status, response):
    destination.write(encoded({'status':status,'response':response})+b'\n')
    destination.flush()


def stream_reply(source):
    raw=source.readline(4097)
    if len(raw)>4096 or not raw.endswith(b'\n'): raise ValueError('invalid stream frame')
    item=decode(raw)
    if not isinstance(item,dict) or set(item)!={'status','response'} or type(item['status']) is not int or not isinstance(item['response'],dict):
        raise ValueError('invalid stream response')
    return item['status'],item['response']


def stream_copy(source,destination,size):
    remaining=size
    while remaining:
        data=source.read(min(remaining,STREAM_CHUNK))
        if not data:raise ValueError('RFF_TRANSFER_TRUNCATED')
        destination.write(data);remaining-=len(data)
    destination.flush()


def stream_spec(req):
    if not isinstance(req,dict):raise ValueError('RFF_STREAM_REQUEST_INVALID')
    storage=req.get('storage')
    if not isinstance(storage,str) or not re.fullmatch(r'server|nas:[A-Za-z0-9][A-Za-z0-9_-]{0,47}',storage):raise ValueError('RFF_STORAGE_INVALID')
    if req.get('action')=='portable-download':
        if set(req)!={'action','id','storage'} or not isinstance(req['id'],str) or not re.fullmatch(r'[a-f0-9]{32}',req['id']):raise ValueError('RFF_ID_INVALID')
    elif req.get('action')=='portable-import':
        if set(req)!={'action','size','key','storage'} or type(req['size']) is not int or not 0<req['size']<=2**53-1:raise ValueError('RFF_STREAM_SIZE_INVALID')
        if req['key'] is not None and (not isinstance(req['key'],str) or not re.fullmatch(r'[a-fA-F0-9]{64}',req['key'])):raise ValueError('RFF_KEY_INVALID')
    else:raise ValueError('RFF_STREAM_REQUEST_INVALID')
    return req


def stream_broker(source,destination,digest,engine=None):
    # Auth before any archive access. Only the two typed archive operations.
    binary=False;sized=None
    try:
        raw=source.readline(4097)
        if not raw.endswith(b'\n') or len(raw)>4096:raise ValueError('RFF_STREAM_REQUEST_INVALID')
        frame=decode(raw)
        if not isinstance(frame,dict) or set(frame)!={'token','request'}:raise ValueError('RFF_STREAM_REQUEST_INVALID')
        token=frame['token']
        if not isinstance(token,str) or not TOKEN.fullmatch(token) or not hmac.compare_digest(digest_token(token),digest):
            stream_message(destination,401,error('MANAGEMENT_UNAUTHORIZED'));return
        req=stream_spec(frame['request'])
        import backup as b
        e=engine or b.Engine()
        if req['action']=='portable-download':
            with b.rff_open(e,req['id'],req['storage']) as (path,meta), path.open('rb') as f:
                size=os.fstat(f.fileno()).st_size
                b.need(size>0 and size==meta['bytes'],'RFF_DOWNLOAD_CHANGED')
                stream_message(destination,200,{'size':size});binary=True
                digest=hashlib.sha256();remaining=size
                # Withhold the final chunk until digest and length are verified.
                while remaining:
                    data=f.read(min(remaining,STREAM_CHUNK))
                    b.need(bool(data),'RFF_DOWNLOAD_TRUNCATED');remaining-=len(data);digest.update(data)
                    if not remaining:b.need(not f.read(1) and hmac.compare_digest(digest.hexdigest(),meta['sha256']),'RFF_DOWNLOAD_CHANGED')
                    b.write_all(destination,data)
                destination.flush()
        else:
            stream_message(destination,100,{'ready':True})
            class Sized:
                remaining=req['size']
                def read(self,n):
                    if self.remaining==0:return b''
                    data=source.read(min(n,self.remaining))
                    b.need(bool(data),'RFF_TRUNCATED');self.remaining-=len(data);return data
            sized=Sized();result=b.rff_import(e,sized,req['key'],req['storage'])
            b.need(sized.remaining==0,'RFF_TRUNCATED')
            stream_message(destination,200,{'ok':True,'result':{'id':result['id'],'bytes':result['bytes']}})
    except (OSError,ValueError,TypeError,KeyError,RecursionError) as exc:
        if sized is not None:
            try:
                while sized.remaining:sized.read(STREAM_CHUNK)
            except Exception:pass
        if not binary:
            try:stream_message(destination,400,error(str(exc) if isinstance(exc,ValueError) and re.fullmatch(r'RFF_[A-Z0-9_]+',str(exc)) else 'RFF_STREAM_FAILED'))
            except OSError:pass
    except Exception as exc:
        # Engine Failure strings are short symbolic codes; never return secrets or paths.
        if sized is not None:
            try:
                while sized.remaining:sized.read(STREAM_CHUNK)
            except Exception:pass
        if not binary:
            try:stream_message(destination,400,error(str(exc) if re.fullmatch(r'[A-Z][A-Z0-9_]{2,100}',str(exc)) else 'RFF_STREAM_FAILED'))
            except OSError:pass


def stream_connect(token,req,path=None):
    conn=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
    try:
        conn.settimeout(3);conn.connect(path or STREAM_SOCKET)
        conn.settimeout(None);conn.sendall(encoded({'token':token,'request':stream_spec(req)})+b'\n')
        return conn
    except BaseException:conn.close();raise


# Native tool sessions are independent of archive transfers. The gateway only
# relays an authenticated WebSocket; the local broker owns PTY/process lifetime.
NATIVE_SOCKET = '/run/routerforge-management-native.sock'
NATIVE_UNIT = 'routerforge-management-native.socket'
NATIVE_SERVICE = 'routerforge-management-native@.service'
NATIVE_PATH = '/api/v1/manage/native/'
NATIVE_MODES = ('terminal','files','proxy')
FULL_ACCESS = 'full-access'


def native_spec(req):
    if not isinstance(req,dict) or set(req)!={'mode','cols','rows'} or req['mode'] not in NATIVE_MODES:
        raise ValueError('NATIVE_REQUEST_INVALID')
    if type(req['cols']) is not int or type(req['rows']) is not int or not 2<=req['cols']<=300 or not 2<=req['rows']<=150:
        raise ValueError('NATIVE_REQUEST_INVALID')
    return req


def native_full_enabled():
    try:
        fd=os.open(CONF/FULL_ACCESS,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,'rb') as f:
            st=os.fstat(f.fileno())
            return stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_mode&0o077==0 and f.read(16)==b'enabled\n'
    except OSError:return False


def full_access_active():
    return native_full_enabled() and all(
        systemctl('is-active','--quiet',unit,check=False).returncode==0
        for unit in (MONITOR_UNIT,SOCKET_UNIT,NATIVE_UNIT))


def native_authorized(token,mode):
    try:return bool(TOKEN.fullmatch(token)) and hmac.compare_digest(digest_token(token),load_digest(CONF/'token.sha256')) and (mode=='proxy' or native_full_enabled())
    except (OSError,ValueError,TypeError):return False


def native_read_exact(conn,n):
    data=bytearray()
    while len(data)<n:
        part=conn.recv(n-len(data))
        if not part:raise EOFError()
        data.extend(part)
    return bytes(data)


def native_read_frame(conn):
    first,second=native_read_exact(conn,2);op=first&15;n=second&127
    if first&0xf0!=0x80 or not second&128 or op not in (1,2,8,9,10):raise ValueError('NATIVE_FRAME_INVALID')
    if n==126:
        n=int.from_bytes(native_read_exact(conn,2),'big')
        if n<126:raise ValueError('NATIVE_FRAME_INVALID')
    elif n==127:
        n=int.from_bytes(native_read_exact(conn,8),'big')
        if n<65536:raise ValueError('NATIVE_FRAME_INVALID')
    if n>65536 or op>=8 and n>125 or op==8 and n==1:raise ValueError('NATIVE_FRAME_INVALID')
    mask=native_read_exact(conn,4);payload=native_read_exact(conn,n)
    return op,bytes(v^mask[i%4] for i,v in enumerate(payload))


def native_frame(conn,op,data=b''):
    n=len(data);header=bytes((128|op,n)) if n<126 else bytes((128|op,126))+n.to_bytes(2,'big') if n<65536 else bytes((128|op,127))+n.to_bytes(8,'big')
    conn.sendall(header+data)


def native_state(conn,state,code=''):
    native_frame(conn,1,encoded({'state':state,'error':code}))


def native_size(fd,cols,rows):
    import termios,struct
    fcntl.ioctl(fd,termios.TIOCSWINSZ,struct.pack('HHHH',rows,cols,0,0))


def native_child_stop(pid):
    import signal,time
    try:os.killpg(pid,signal.SIGHUP)
    except ProcessLookupError:pass
    deadline=time.monotonic()+1
    while time.monotonic()<deadline:
        try:
            if os.waitpid(pid,os.WNOHANG)[0]:return
        except ChildProcessError:return
        time.sleep(.025)
    try:os.killpg(pid,signal.SIGKILL)
    except ProcessLookupError:pass
    try:os.waitpid(pid,0)
    except ChildProcessError:pass


def native_io(conn,readfd,writefd,token,req):
    import select,time,errno
    mode=req['mode'];pending=bytearray();last_ping=time.monotonic();end=last_ping+1800
    os.set_blocking(readfd,False);os.set_blocking(writefd,False)
    if mode=='terminal':native_state(conn,'connected')
    while time.monotonic()<end and native_authorized(token,mode):
        readers=[readfd]
        if len(pending)<1024*1024:readers.append(conn)
        readable,writable,_=select.select(readers,[writefd] if pending else [],[],1)
        if conn in readable:
            op,data=native_read_frame(conn)
            if op==8:return
            if op==9:native_frame(conn,10,data)
            elif op==2:pending.extend(data)
            elif op==1 and mode=='terminal':
                value=decode(data)
                if not isinstance(value,dict) or set(value)!={'type','cols','rows'} or value['type']!='resize':raise ValueError('NATIVE_RESIZE_INVALID')
                size=native_spec({'mode':mode,'cols':value['cols'],'rows':value['rows']});native_size(readfd,size['cols'],size['rows'])
            elif op!=10:raise ValueError('NATIVE_FRAME_INVALID')
        if writefd in writable and pending:
            try:n=os.write(writefd,pending);del pending[:n]
            except BlockingIOError:pass
        if readfd in readable:
            try:data=os.read(readfd,32768)
            except BlockingIOError:continue
            except OSError as exc:
                if exc.errno==errno.EIO:break
                raise
            if not data:break
            native_frame(conn,2,data)
        if time.monotonic()-last_ping>=20:native_frame(conn,9);last_ping=time.monotonic()
    if mode=='terminal':native_state(conn,'closed')
    native_frame(conn,8,b'\x03\xe8')


def native_proxy(conn,token):
    native_state(conn,'connected')
    op,raw=native_read_frame(conn)
    if op!=1 or not 0<len(raw)<=REQUEST_MAX or not native_authorized(token,'proxy'):raise ValueError('NATIVE_REQUEST_INVALID')
    # The existing RPC is the only executor. It owns operation validation,
    # plans, confirmations, transaction locks and background workers.
    env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','HOME':'/root','LC_ALL':'C.UTF-8'}
    cmd=[sys.executable,'-B','-c','import proxy_rpc,sys;sys.exit(proxy_rpc.main([]))']
    result=subprocess.run(cmd,cwd=APP,input=raw,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,env=env,timeout=230)
    if result.returncode or len(result.stdout)>RESPONSE_MAX:raise ValueError('NATIVE_PROXY_OUTCOME_UNKNOWN')
    for i in range(0,len(result.stdout),32768):native_frame(conn,2,result.stdout[i:i+32768])
    native_state(conn,'closed');native_frame(conn,8,b'\x03\xe8')


def native_broker(conn):
    import pty
    ready=False;pid=None;master=None;proc=None
    try:
        conn.settimeout(10)
        # Do not buffer bytes past the initial JSON line before the WebSocket.
        with conn.makefile('rb',buffering=0) as source:
            raw=source.readline(4097)
        if len(raw)>4096 or not raw.endswith(b'\n'):raise ValueError('NATIVE_REQUEST_INVALID')
        frame=decode(raw)
        if not isinstance(frame,dict) or set(frame)!={'token','request'}:raise ValueError('NATIVE_REQUEST_INVALID')
        token=frame['token'];req=native_spec(frame['request']);mode=req['mode']
        if not isinstance(token,str) or not native_authorized(token,'proxy'):
            conn.sendall(encoded({'status':401,'response':error('MANAGEMENT_UNAUTHORIZED')})+b'\n');return
        if not native_authorized(token,mode):
            conn.sendall(encoded({'status':403,'response':error('RFS_FULL_ACCESS_DISABLED')})+b'\n');return
        env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','HOME':'/root','USER':'root','LOGNAME':'root','SHELL':'/bin/bash','TERM':'xterm-256color','LANG':'C.UTF-8'}
        if mode=='terminal':
            pid,master=pty.fork()
            if pid==0:
                try:
                    os.chdir('/root');os.execve('/bin/bash',['-bash'],env)
                finally:os._exit(127)
            native_size(master,req['cols'],req['rows'])
        elif mode=='files':
            executable='/usr/lib/openssh/sftp-server'
            if not os.path.isfile(executable):
                conn.sendall(encoded({'status':503,'response':error('RFS_NATIVE_SFTP_REQUIRED')})+b'\n');return
            proc=subprocess.Popen([executable,'-d','/root'],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,env=env,start_new_session=True)
        conn.sendall(encoded({'status':200,'response':{'ready':True}})+b'\n');ready=True
        if mode=='terminal':native_io(conn,master,master,token,req)
        elif mode=='files':native_io(conn,proc.stdout.fileno(),proc.stdin.fileno(),token,req)
        else:native_proxy(conn,token)
    except (OSError,ValueError,TypeError,KeyError,EOFError,subprocess.SubprocessError):
        try:
            if ready:native_state(conn,'error','RFS_NATIVE_SESSION_FAILED')
            else:conn.sendall(encoded({'status':400,'response':error('NATIVE_REQUEST_INVALID')})+b'\n')
        except OSError:pass
    finally:
        if master is not None:os.close(master)
        if pid: native_child_stop(pid)
        if proc is not None:
            proc.stdin.close();proc.stdout.close();native_child_stop(proc.pid);proc.poll()


def native_connect(token,req,path=None):
    conn=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
    try:
        conn.settimeout(10);conn.connect(path or NATIVE_SOCKET);conn.sendall(encoded({'token':token,'request':native_spec(req)})+b'\n');return conn
    except BaseException:conn.close();raise


def systemctl(*args, check=True):
    return subprocess.run(['/usr/bin/systemctl', *args], check=check)


def safe_dir(path, mode):
    path.mkdir(mode=mode, parents=True, exist_ok=True)
    for p in (path, *path.parents):
        st = p.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022:
            raise ValueError('unsafe directory: '+str(p))
    if mode == 0o700 and path.stat().st_mode & 0o077:
        raise ValueError('management state must be private')


def install_config(path, data):
    if path.exists() or path.is_symlink():
        st = path.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022 or path.read_bytes() != data:
            raise ValueError('existing configuration differs: '+str(path))
        return
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
    with os.fdopen(fd, 'wb') as f:
        f.write(data)


def rotate_token():
    token = secrets.token_urlsafe(32)
    fd, tmp = tempfile.mkstemp(prefix='.token-', dir=CONF)
    try:
        with os.fdopen(fd, 'w', encoding='ascii') as f:
            f.write(digest_token(token)+'\n');f.flush();os.fsync(f.fileno())
        os.replace(tmp, HASH)
    finally:
        if os.path.exists(tmp):os.unlink(tmp)
    return token


def universal_dropin():
    drop = SYSTEMD/(MONITOR_UNIT+'.d');safe_dir(drop,0o755)
    target=drop/'50-routerforge-universal.conf'
    install_config(target,('[Service]\nLoadCredential=universal.sha256:'+str(HASH)+'\n').encode())
    return target


def sync_monitor():
    # Existing credentials stay valid; only the monitor's loaded hash changes.
    if not HASH.is_file():return
    load_digest();universal_dropin()
    systemctl('daemon-reload')
    if systemctl('is-active','--quiet',MONITOR_UNIT,check=False).returncode==0:
        systemctl('restart',MONITOR_UNIT)
    print('UNIVERSAL TOKEN: READY')


def control(action):
    if os.geteuid() != 0:
        raise ValueError('ROOT_REQUIRED')
    if action == 'status':
        systemctl('is-active', SOCKET_UNIT, check=False)
        systemctl('is-active', STREAM_UNIT, check=False)
        systemctl('is-active', NATIVE_UNIT, check=False)
        print('FULL ACCESS: '+('enabled' if full_access_active() else 'disabled'))
        print('MANAGEMENT TOKEN: '+('configured' if HASH.is_file() else 'not configured'))
        return
    safe_dir(CONF, 0o700)
    fd=os.open(CONF/'.control.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        return configure(action)
    finally:os.close(fd)


def configure(action):
    if action=='sync-monitor':
        sync_monitor();return
    if action in ('full-enable','full-disable'):
        flag=CONF/FULL_ACCESS
        if action=='full-disable':
            flag.unlink(missing_ok=True);print('FULL ACCESS: DISABLED');return
        load_digest(CONF/'token.sha256')
        systemctl('is-active','--quiet',NATIVE_UNIT)
        if not native_full_enabled():
            fd=os.open(flag,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
            with os.fdopen(fd,'wb') as f:f.write(b'enabled\n');f.flush();os.fsync(f.fileno())
        print('FULL ACCESS: ENABLED / MANAGEMENT TOKEN NOW GRANTS ROOT TERMINAL AND FILES');return
    if action == 'disable':
        (CONF/FULL_ACCESS).unlink(missing_ok=True)
        for name in (SOCKET_UNIT,STREAM_UNIT,NATIVE_UNIT):
            if (SYSTEMD/name).is_file():systemctl('disable','--now',name)
        print('MANAGEMENT: DISABLED / MONITORING UNTOUCHED')
        return
    if HASH.exists() or HASH.is_symlink():load_digest()
    if action == 'rotate':
        if not HASH.is_file():raise ValueError('enable management first')
        old=HASH.read_bytes(); token=rotate_token()
        try: sync_monitor()
        except BaseException:
            fd,tmp=tempfile.mkstemp(prefix='.token-rollback-',dir=CONF)
            with os.fdopen(fd,'wb') as f:f.write(old);f.flush();os.fsync(f.fileno())
            os.replace(tmp,HASH)
            try:sync_monitor()
            except Exception:print('MONITOR RELOAD FAILED',file=sys.stderr)
            raise
        print('UNIVERSAL TOKEN (copy once): '+token)
        return
    systemctl('is-active', '--quiet', MONITOR_UNIT)
    safe_dir(APP,0o755)
    import grp
    try:grp.getgrnam(GROUP)
    except KeyError:subprocess.run(['/usr/sbin/groupadd','--system',GROUP],check=True)
    safe_dir(SYSTEMD,0o755)
    for name in (SOCKET_UNIT,SERVICE_UNIT,STREAM_UNIT,STREAM_SERVICE,NATIVE_UNIT,NATIVE_SERVICE):install_config(SYSTEMD/name,(APP/name).read_bytes())
    drop = SYSTEMD/(MONITOR_UNIT+'.d');safe_dir(drop,0o755)
    dropfile=drop/'40-routerforge-management.conf'
    new_drop=not dropfile.exists() and not dropfile.is_symlink()
    was_active=systemctl('is-active','--quiet',SOCKET_UNIT,check=False).returncode==0
    stream_active=systemctl('is-active','--quiet',STREAM_UNIT,check=False).returncode==0
    native_active=systemctl('is-active','--quiet',NATIVE_UNIT,check=False).returncode==0
    install_config(dropfile,('[Service]\nSupplementaryGroups='+GROUP+'\n').encode())
    token = rotate_token() if not HASH.exists() else None
    try:
        universal_dropin()
        systemctl('daemon-reload')
        systemctl('enable','--now',SOCKET_UNIT,STREAM_UNIT,NATIVE_UNIT)
        systemctl('restart',MONITOR_UNIT)
        systemctl('is-active','--quiet',SOCKET_UNIT)
        systemctl('is-active','--quiet',STREAM_UNIT)
        systemctl('is-active','--quiet',NATIVE_UNIT)
        # Verify both the real broker and the unprivileged HTTP frontend after activation.
        import urllib.request
        opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
        probe=urllib.request.Request('http://127.0.0.1:18765'+PATH,data=b'{"action":"capabilities"}',headers={'Content-Type':'application/json','Authorization':'Bearer '+(token or secrets.token_urlsafe(32))},method='POST')
        try:
            with opener.open(probe,timeout=10) as r:
                if token is None or r.status!=200 or not decode(r.read(RESPONSE_MAX))['ok']:raise ValueError('MANAGEMENT_HEALTH_FAILED')
        except urllib.error.HTTPError as exc:
            if token is not None or exc.code!=401:raise ValueError('MANAGEMENT_HEALTH_FAILED') from None
    except BaseException:
        if not was_active:
            systemctl('disable','--now',SOCKET_UNIT,check=False)
        if not stream_active:
            systemctl('disable','--now',STREAM_UNIT,check=False)
        if not native_active:
            systemctl('disable','--now',NATIVE_UNIT,check=False)
        if new_drop:
            dropfile.unlink(missing_ok=True)
            systemctl('daemon-reload',check=False)
            systemctl('restart',MONITOR_UNIT,check=False)
        raise
    print('MANAGEMENT: ENABLED / '+PATH)
    if token:print('UNIVERSAL TOKEN (copy once): '+token)
    else:print('Existing token preserved. Use rfs management rotate if lost.')


def main():
    parser=argparse.ArgumentParser(description='RFS management API')
    parser.add_argument('action',choices=('broker','broker-stream','broker-native','enable','disable','status','rotate','full-enable','full-disable','sync-monitor'))
    action=parser.parse_args().action
    if action=='broker':
        if os.geteuid()!=0:raise ValueError('ROOT_REQUIRED')
        # systemd socket activation gives us only one request per process.
        broker(sys.stdin.buffer,sys.stdout.buffer,load_digest())
    elif action=='broker-stream':
        if os.geteuid()!=0:raise ValueError('ROOT_REQUIRED')
        with socket.socket(fileno=os.dup(0)) as conn:
            conn.settimeout(300)
            with conn.makefile('rb') as src,conn.makefile('wb') as dst:stream_broker(src,dst,load_digest())
    elif action=='broker-native':
        if os.geteuid()!=0:raise ValueError('ROOT_REQUIRED')
        with socket.socket(fileno=os.dup(0)) as conn:native_broker(conn)
    else:control(action)


if __name__=='__main__':
    try:main()
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        # No request bodies, tokens, subprocess argv or credentials in logs.
        print('STATE: FAIL / '+(str(exc) if isinstance(exc,ValueError) else type(exc).__name__),file=sys.stderr)
        sys.exit(1)
