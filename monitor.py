#!/usr/bin/env python3
"""Local unprivileged metrics provider and optional native management gateway."""
import argparse
import datetime as dt
import hashlib
import hmac
import http.server
import json
import math
import os
from pathlib import Path
import platform
import re
import socket
import threading
import time
import management

MAX = 2**53 - 1
PORT = 18765
CAPABILITIES = ['metrics.system']
FIELDS = ('cpuPercent', 'load', 'memory', 'swap', 'filesystems', 'network', 'uptimeSec', 'system', 'tls', 'services')
COLLECTED = FIELDS[:-2]
TOKEN = re.compile(r'[A-Za-z0-9_-]{43}', re.ASCII)


def number(n):
    if not 0 <= n <= MAX or not math.isfinite(n):
        raise ValueError('counter range')
    return n


def attempt(f):
    try:
        return f()
    except (OSError, ValueError, KeyError, IndexError, OverflowError):
        return None


def cpu_sample(proc):
    row = (proc / 'stat').read_text().splitlines()[0].split()
    if row[0] != 'cpu' or len(row) < 9:
        raise ValueError('cpu sample')
    # guest and guest_nice are already included in user/nice.
    fields = [int(n) for n in row[1:9]]
    return sum(fields), fields[3] + fields[4]


def cpu_delta(first, second):
    if first is None or second is None:
        return None
    total, idle = second[0] - first[0], second[1] - first[1]
    return round(100 * (total - idle) / total, 2) if total > 0 and 0 <= idle <= total else None


def net_sample(proc):
    out = {}
    for line in (proc / 'net/dev').read_text().splitlines()[2:]:
        name, _, values = line.partition(':')
        name = name.strip()
        if name == 'lo':
            continue
        if not 1 <= len(name) <= 128 or name in out:
            raise ValueError('interface name')
        fields = values.split()
        out[name] = (number(int(fields[0])), number(int(fields[8])))
    return out


def network(first, second, elapsed):
    if second is None:
        return None
    rows = []
    for name, (rx, tx) in sorted(second.items())[:128]:
        prev = (first or {}).get(name)
        def rate(v, old):
            return attempt(lambda: number(round((v - old) / elapsed, 2))) if elapsed > 0 and v >= old else None
        rows.append(dict(interface=name, rxBytes=rx, txBytes=tx,
                         rxBps=rate(rx, prev[0]) if prev else None,
                         txBps=rate(tx, prev[1]) if prev else None))
    return rows


def memory(proc):
    values = {}
    for line in (proc / 'meminfo').read_text().splitlines():
        k, _, v = line.partition(':')
        if k in ('MemTotal', 'MemAvailable', 'SwapTotal', 'SwapFree'):
            fields = v.split()
            if len(fields) != 2 or fields[1] != 'kB':
                raise ValueError('memory units')
            values[k] = number(int(fields[0]) * 1024)
    def pair(total, free):
        t, f = values[total], values[free]
        return dict(totalBytes=t, usedBytes=number(t-f))
    return attempt(lambda: pair('MemTotal', 'MemAvailable')), attempt(lambda: pair('SwapTotal', 'SwapFree'))


def filesystem():
    # Root only: never traverse arbitrary or remote mounts from an HTTP request.
    s = os.statvfs('/')
    return [dict(mount='/', totalBytes=number(s.f_blocks*s.f_frsize),
                 usedBytes=number((s.f_blocks-s.f_bfree)*s.f_frsize),
                 availableBytes=number(s.f_bavail*s.f_frsize))]


def load(proc):
    a = [number(float(v)) for v in (proc / 'loadavg').read_text().split()[:3]]
    n = os.cpu_count()
    if not n or not 1 <= n <= 65536 or len(a) != 3:
        raise ValueError('load')
    return dict(load1=a[0], load5=a[1], load15=a[2], vcpu=n)


def system():
    # No shell, addresses, DNS, credentials, service configs or full environment.
    o = attempt(platform.freedesktop_os_release) or {}
    v = dict(os=o.get('PRETTY_NAME', 'Linux')[:128], kernel=platform.release()[:128],
             arch=platform.machine()[:128], hostname=platform.node()[:253])
    return {k: x for k, x in v.items() if x} or None


def collect(proc=Path('/proc'), sample=0.25):
    m = dict.fromkeys(FIELDS)
    t = time.monotonic()
    c, n = attempt(lambda: cpu_sample(proc)), attempt(lambda: net_sample(proc))
    time.sleep(sample)
    c2, n2 = attempt(lambda: cpu_sample(proc)), attempt(lambda: net_sample(proc))
    m['cpuPercent'] = cpu_delta(c, c2)
    m['network'] = network(n, n2, time.monotonic()-t)
    m['memory'], m['swap'] = attempt(lambda: memory(proc)) or (None, None)
    m['load'] = attempt(lambda: load(proc))
    m['filesystems'] = attempt(filesystem)
    m['uptimeSec'] = attempt(lambda: number(int(float((proc/'uptime').read_text().split()[0]))))
    m['system'] = attempt(system)
    return dict(schemaVersion=1, observedAt=dt.datetime.now(dt.timezone.utc).isoformat(timespec='seconds').replace('+00:00','Z'),
                metrics=m, capabilities=CAPABILITIES, partial=any(m[k] is None for k in COLLECTED))


class Cache:
    def __init__(self, collector=collect, ttl=5):
        self.collector, self.ttl = collector, ttl
        self.lock, self.value, self.expiry = threading.Lock(), None, 0

    def get(self):
        with self.lock:
            if self.value is None or time.monotonic() >= self.expiry:
                self.value = self.collector()
                self.expiry = time.monotonic() + self.ttl
            return self.value


class Server(http.server.ThreadingHTTPServer):
    # Bounded concurrent connections, global request budget (including failures),
    # no trust in forwarded client IPs. Loopback only; external TLS is a separate proxy.
    daemon_threads = True
    request_queue_size = 8
    allow_reuse_address = True

    def __init__(self, address, digest, cache=None, limit=60, universal_digest=None):
        if address[0] != '127.0.0.1' or not re.fullmatch(r'[0-9a-f]{64}', digest):
            raise ValueError('invalid monitoring configuration')
        self.digest, self.cache = digest, cache or Cache()
        if universal_digest is not None and not re.fullmatch(r'[0-9a-f]{64}', universal_digest):
            raise ValueError('invalid universal credential')
        self.universal_digest = universal_digest
        self.slots, self.rate_lock = threading.BoundedSemaphore(8), threading.Lock()
        self.stream_slots=threading.BoundedSemaphore(2)
        self.native_slots=threading.BoundedSemaphore(4)
        self.limit, self.remaining, self.window = limit, limit, time.monotonic()
        super().__init__(address, Handler)

    def process_request(self, request, client_address):
        request.settimeout(3)
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()

    def handle_error(self, request, client_address):
        # Never log request data, bearer headers or URLs.
        pass

    def admit(self):
        with self.rate_lock:
            now = time.monotonic()
            if now-self.window >= 60:
                self.remaining, self.window = self.limit, now
            if self.remaining == 0:
                return False
            self.remaining -= 1
            return True

    def token_scope(self, headers):
        values = headers.get_all('Authorization', [])
        if len(values) != 1 or not values[0].startswith('Bearer '):
            return False
        token = values[0][7:]
        if not TOKEN.fullmatch(token): return False
        digest = hashlib.sha256(token.encode('ascii')).hexdigest()
        if self.universal_digest is not None and hmac.compare_digest(digest, self.universal_digest): return 'universal'
        return 'monitor' if hmac.compare_digest(digest, self.digest) else None

    def authorized(self, headers):
        return bool(self.token_scope(headers))


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.0'
    server_version = 'RouterForgeMonitor/1'
    sys_version = ''

    def log_message(self, *args):
        pass

    def reply(self, code, obj, limit=128*1024):
        body = json.dumps(obj, ensure_ascii=True, allow_nan=False, separators=(',', ':')).encode('ascii')
        if len(body) > limit:
            code, body = 503, b'{"error":"RESPONSE_LIMIT"}'
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Connection', 'close')
        if code == 401:
            self.send_header('WWW-Authenticate', 'Bearer')
        if code == 429:
            self.send_header('Retry-After', '60')
        if code == 405:
            self.send_header('Allow', 'GET')
        self.end_headers()
        self.close_connection = True
        if self.command != 'HEAD':
            self.wfile.write(body)

    def send_error(self, code, message=None, explain=None):
        self.reply(405 if code == 501 else code, {'error':'METHOD_NOT_ALLOWED' if code == 501 else 'INVALID_REQUEST'})

    def do_GET(self):
        if self.path.startswith(management.NATIVE_PATH):return self.native_upgrade()
        if not self.server.admit():
            return self.reply(429, {'error':'RATE_LIMIT'})
        if self.headers.get('Transfer-Encoding') or self.headers.get_all('Content-Length', []) not in ([], ['0']):
            return self.reply(400, {'error':'BODY_NOT_ALLOWED'})
        if self.path == '/api/v1/health':
            return self.reply(200, {'schemaVersion':1, 'service':'rfs-monitor', 'status':'ok'})
        if self.path not in ('/api/v1/capabilities','/api/v1/status'):
            return self.reply(404, {'error':'NOT_FOUND'})
        if not self.server.authorized(self.headers):
            return self.reply(401, {'error':'UNAUTHORIZED'})
        if self.path.endswith('/capabilities'):
            return self.reply(200, {'schemaVersion':1,'capabilities':CAPABILITIES,'readOnly':True,'tokenScope':self.server.token_scope(self.headers)})
        try:
            data = self.server.cache.get()
        except Exception:
            return self.reply(503, {'error':'COLLECTOR_UNAVAILABLE'})
        return self.reply(200, data)

    def native_upgrade(self):
        import base64,select,time,urllib.parse
        if not self.server.admit():return self.reply(429,management.error('RATE_LIMIT'))
        u=urllib.parse.urlsplit(self.path);mode=u.path.removeprefix(management.NATIVE_PATH)
        auth=self.headers.get_all('Authorization',[]);keys=self.headers.get_all('Sec-WebSocket-Key',[])
        if len(auth)!=1 or not auth[0].startswith('Bearer ') or not management.TOKEN.fullmatch(auth[0][7:]):
            return self.reply(401,management.error('MANAGEMENT_UNAUTHORIZED'))
        try:
            if mode not in management.NATIVE_MODES or u.fragment or self.headers.get('Transfer-Encoding') or self.headers.get_all('Content-Length',[]) not in ([],['0']):raise ValueError()
            if len(keys)!=1 or len(base64.b64decode(keys[0],validate=True))!=16 or self.headers.get('Sec-WebSocket-Version')!='13' or self.headers.get('Upgrade','').lower()!='websocket' or 'upgrade' not in [v.strip().lower() for v in self.headers.get('Connection','').split(',')] or self.headers.get('Sec-WebSocket-Protocol') or self.headers.get('Sec-WebSocket-Extensions'):raise ValueError()
            q=urllib.parse.parse_qs(u.query,strict_parsing=True)
            if set(q)!={'cols','rows'} or any(len(v)!=1 or not re.fullmatch('[0-9]{1,3}',v[0]) for v in q.values()):raise ValueError()
            spec=management.native_spec({'mode':mode,'cols':int(q['cols'][0]),'rows':int(q['rows'][0])})
        except (ValueError,TypeError):return self.reply(400,management.error('NATIVE_REQUEST_INVALID'))
        if not self.server.native_slots.acquire(blocking=False):return self.reply(409,management.error('NATIVE_BUSY'))
        upgraded=False
        try:
            self.connection.settimeout(15)
            with management.native_connect(auth[0][7:],spec) as upstream:
                with upstream.makefile('rb',buffering=0) as source:status,result=management.stream_reply(source)
                if status!=200 or result!={'ready':True}:
                    if status not in (400,401,403,503):raise ValueError()
                    return self.reply(status,result)
                accept=base64.b64encode(hashlib.sha1((keys[0]+'258EAFA5-E914-47DA-95CA-C5AB0DC85B11').encode('ascii')).digest()).decode('ascii')
                self.protocol_version='HTTP/1.1';self.send_response(101);self.send_header('Connection','Upgrade');self.send_header('Upgrade','websocket');self.send_header('Sec-WebSocket-Accept',accept);self.end_headers();self.wfile.flush();upgraded=True;self.close_connection=True
                upstream.settimeout(15);end=time.monotonic()+1800
                # The client waits for 101 before sending frames, so rfile has
                # no buffered frame data. Both peers implement RFC6455 framing.
                while time.monotonic()<end:
                    readable,_,_=select.select([self.connection,upstream],[],[],1)
                    for src in readable:
                        data=src.recv(65536)
                        if not data:return
                        (upstream if src is self.connection else self.connection).sendall(data)
        except (OSError,ValueError,TypeError):
            if not upgraded:return self.reply(503,management.error('RFS_NATIVE_UNAVAILABLE'))
        finally:self.server.native_slots.release()

    def do_HEAD(self):
        self.reply(405, {'error':'METHOD_NOT_ALLOWED'})

    def archive_stream(self, token):
        lengths=self.headers.get_all('Content-Length',[])
        if self.headers.get('Transfer-Encoding') or len(lengths)!=1 or not re.fullmatch(r'[0-9]{1,16}',lengths[0]):
            return self.reply(400,management.error('RFF_STREAM_SIZE_INVALID'))
        size=int(lengths[0]);upload=self.path==management.IMPORT_PATH
        try:
            if upload:
                if self.headers.get_content_type()!='application/octet-stream':raise ValueError('RFF_CONTENT_TYPE')
                storage=self.headers.get_all('X-RFS-RFF-Storage',[]);key=self.headers.get_all('X-RFS-RFF-Key',[])
                if len(storage)!=1 or len(key)>1:raise ValueError('RFF_STREAM_REQUEST_INVALID')
                request=management.stream_spec({'action':'portable-import','size':size,'storage':storage[0],'key':key[0] if key else None})
            else:
                if self.headers.get_content_type()!='application/json' or not 0<size<=4096:raise ValueError('RFF_STREAM_REQUEST_INVALID')
                raw=self.rfile.read(size);data=management.decode(raw)
                if len(raw)!=size or not isinstance(data,dict) or set(data)!={'id','storage'}:raise ValueError('RFF_STREAM_REQUEST_INVALID')
                request=management.stream_spec({'action':'portable-download',**data})
        except (OSError,ValueError,TypeError,RecursionError):return self.reply(400,management.error('RFF_STREAM_REQUEST_INVALID'))
        if not self.server.stream_slots.acquire(blocking=False):return self.reply(409,management.error('RFF_TRANSFER_BUSY'))
        started=False;sent=False
        try:
            self.connection.settimeout(300)
            with management.stream_connect(token,request) as conn,conn.makefile('rb') as src:
                status,result=management.stream_reply(src)
                if upload and status==100 and result=={'ready':True}:
                    sent=True
                    with conn.makefile('wb') as dst:management.stream_copy(self.rfile,dst,size)
                    conn.shutdown(socket.SHUT_WR)
                    status,result=management.stream_reply(src)
                    return self.reply(status,result)
                if not upload and status==200:
                    total=result.get('size')
                    if type(total) is not int or not 0<total<=2**53-1:raise ValueError('invalid size')
                    self.send_response(200);self.send_header('Content-Type','application/octet-stream');self.send_header('Content-Length',str(total));self.send_header('Content-Disposition','attachment; filename="server-'+request['id']+'.rff"');self.send_header('Cache-Control','no-store');self.send_header('Connection','close');self.end_headers();started=True;self.close_connection=True
                    management.stream_copy(src,self.wfile,total);return
                if status not in (400,401,409,503):raise ValueError('invalid stream response')
                return self.reply(status,result)
        except (OSError,ValueError,TypeError):
            if not started:return self.reply(504 if sent else 503,management.error('MANAGEMENT_OUTCOME_UNKNOWN' if sent else 'RFF_STREAM_UNAVAILABLE'))
            self.close_connection=True
        finally:self.server.stream_slots.release()

    def do_POST(self):
        if self.path not in (management.PATH,management.DOWNLOAD_PATH,management.IMPORT_PATH):
            return self.reply(405, {'error':'METHOD_NOT_ALLOWED'})
        if not self.server.admit():
            return self.reply(429, management.error('RATE_LIMIT'))
        auth = self.headers.get_all('Authorization', [])
        if len(auth) != 1 or not auth[0].startswith('Bearer ') or not management.TOKEN.fullmatch(auth[0][7:]):
            return self.reply(401, management.error('MANAGEMENT_UNAUTHORIZED'))
        if self.path != management.PATH:return self.archive_stream(auth[0][7:])
        lengths = self.headers.get_all('Content-Length', [])
        if self.headers.get('Transfer-Encoding') or len(lengths) != 1 or not re.fullmatch(r'[0-9]{1,5}', lengths[0]) or not 0 < int(lengths[0]) <= management.REQUEST_MAX:
            return self.reply(400, management.error('RPC_REQUEST_SIZE'))
        if self.headers.get_content_type() != 'application/json':
            return self.reply(415, management.error('JSON_REQUIRED'))
        try:
            raw = self.rfile.read(int(lengths[0]))
            if len(raw) != int(lengths[0]): raise ValueError('short request')
            request = management.decode(raw)
        except (OSError, ValueError, RecursionError):
            return self.reply(400, management.error('INVALID_MANAGEMENT_REQUEST'))
        status, result = management.forward(auth[0][7:], request)
        self.connection.settimeout(95)
        return self.reply(status, result, limit=512*1024)

    do_PUT = do_DELETE = do_PATCH = do_OPTIONS = do_HEAD


def notify_ready():
    address = os.environ.get('NOTIFY_SOCKET')
    if not address:
        return
    if address.startswith('@'):
        address = '\0' + address[1:]
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
        sock.sendto(b'READY=1', address)


def main():
    p = argparse.ArgumentParser()
    p.add_argument('mode', choices=('status','serve'))
    args = p.parse_args()
    if args.mode == 'status':
        print(json.dumps(collect(), ensure_ascii=True, allow_nan=False))
    else:
        if os.geteuid() == 0:
            p.error('monitor server must run unprivileged')
        path = Path(os.environ['CREDENTIALS_DIRECTORY']) / 'token.sha256'
        digest = path.read_text(encoding='ascii').strip()
        universal = path.with_name('universal.sha256')
        universal_digest = universal.read_text(encoding='ascii').strip() if universal.is_file() else None
        with Server(('127.0.0.1', PORT), digest, universal_digest=universal_digest) as server:
            notify_ready()
            server.serve_forever(poll_interval=0.5)


if __name__ == '__main__':
    main()
