"""Real OpenSSH + rsync across a veth, with UFW and two independent input hooks."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
import uuid

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import migration as m


class RestrictedTransport(unittest.TestCase):
    def setUp(self):
        suffix=uuid.uuid4().hex[:8]
        self.ns='rfs-source-'+suffix
        self.host='192.0.2.1'
        self.peer='192.0.2.2'
        self.other='192.0.2.3'
        self.veth='rfs'+suffix
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        m.call('ip','netns','add',self.ns)
        self.addCleanup(m.call,'ip','netns','delete',self.ns)
        m.call('ip','link','add',self.veth,'type','veth','peer','name','inside','netns',self.ns)
        self.addCleanup(m.call,'ip','link','delete',self.veth)
        for ip in (self.peer,self.other):m.call('ip','addr','add',ip+'/29','dev',self.veth)
        m.call('ip','link','set',self.veth,'up')
        self.inside('ip','addr','add',self.host+'/29','dev','inside')
        for dev in ('inside','lo'):self.inside('ip','link','set',dev,'up')
        # UFW writes its configuration in a private mount namespace only.
        self.inside('unshare','--mount','--propagation','private','bash','-ec',"""
            cp -a /etc/ufw "$1/ufw"
            mount --bind "$1/ufw" /etc/ufw
            ufw default deny incoming
            ufw --force enable
            LC_ALL=C ufw status verbose | grep 'Status: active'
        """,'ufw-test',str(self.root))
        self.inside('iptables','-N','RFS-AntiScan')
        self.inside('iptables','-A','RFS-AntiScan','-p','tcp','--syn','-j','DROP')
        self.inside('iptables','-I','ufw-before-input','1','-j','RFS-AntiScan')
        self.assertIn('-P INPUT DROP',self.inside('iptables','-S','INPUT'))
        self.inside('nft','add','table','inet','fixture')
        self.inside('nft','add','chain','inet','fixture','incoming','{ type filter hook input priority 5; policy drop; }')
        self.baseline=self.inside('iptables','-S')
        self.original=self.inside('nft','list','table','inet','fixture')
        print('UFW active / INPUT DROP / ufw-before-input -> RFS-AntiScan / nft inet DROP',flush=True)

    def inside(self,*args):
        return m.call('ip','netns','exec',self.ns,*args)

    def test_managed_ports_use_ufw_without_touching_existing_rules(self):
        helper=Path(__file__).resolve().parents[1]/'firewall_ports.py'
        subprocess.run(['ip','netns','exec',self.ns,'unshare','--mount','--propagation','private','bash','-exc',r"""
            mount --bind "$1/ufw" /etc/ufw
            export LC_ALL=C
            ufw --force allow 2233/tcp comment 'user rule'
            ufw --force allow 22/tcp comment 'SSH'
            before=$(ufw show added)
            if python3 -B "$2" open 2233; then exit 1; fi
            if python3 -B "$2" close 2233; then exit 1; fi
            if python3 -B "$2" close 22; then exit 1; fi
            [[ $(ufw show added) == "$before" ]]
            python3 -B "$2" open 40000-40002 --proto both --from 192.0.2.0/29
            iptables -S ufw-user-input | grep -q '40000:40002'
            python3 -B "$2" close 40000-40002 --proto both --from 192.0.2.0/29
            python3 -B "$2" open 40443 --proto tcp --from 2001:db8::/64
            ip6tables -S ufw6-user-input | grep -q '40443'
            python3 -B "$2" close 40443 --proto tcp --from 2001:db8::/64
            [[ $(ufw show added) == "$before" ]]
        """,'ufw-ports-test',str(self.root),str(helper)],check=True)
        self.assertEqual(self.original,self.inside('nft','list','table','inet','fixture'))

    def grant(self,ttl=120):
        issue=m.api_issue()
        folder=m.API_RUN/issue['ticket']
        self.addCleanup(m.api_expire,issue['ticket'])
        grant=m.api_grant(issue['public'],self.peer,ttl=ttl,namespace='/run/netns/'+self.ns)
        self.addCleanup(m.api_revoke,grant['lease'])
        (folder/'key').rename(folder/'identity')
        (folder/'known').write_text('rfs-peer '+grant['hostKey']+'\n')
        spec=dict(grant,run=issue['ticket'],host=self.host,user='root')
        ssh,peer=m.api_transport(spec)
        ssh[ssh.index('ConnectTimeout=15')]='ConnectTimeout=3'
        return grant,ssh,peer,folder

    def clean(self,grant):
        folder=m.lease_folder(grant['lease'])
        for _ in range(80):
            if not folder.exists():break
            time.sleep(.2)
        self.assertFalse(folder.exists())
        self.assertNotIn(':'+str(grant['port'])+' ',self.inside('ss','-lnt'))
        self.assertEqual(self.baseline,self.inside('iptables','-S'))
        self.assertEqual(self.original,self.inside('nft','list','table','inet','fixture'))
        self.assertTrue(m.api_revoke(grant['lease'])['revoked'])

    def https_recovery(self,stack,root,job,stale,run_worker):
        import backup,https_api as h,management,monitor
        import http.client,json,secrets,socketserver,ssl,threading
        from unittest.mock import patch
        ident=job.name
        token=secrets.token_urlsafe(32)
        digest=management.digest_token(token)
        class RPC(socketserver.StreamRequestHandler):
            def handle(self):
                management.broker(self.rfile,self.wfile,digest,
                    lambda req:dict(ok=True,result=m.api_rpc(req)))
        sock=str(self.root/'broker.sock')
        broker=socketserver.UnixStreamServer(sock,RPC)
        backend=monitor.Server(('127.0.0.1',18765),digest,limit=1200)
        for server in (broker,backend):
            threading.Thread(target=server.serve_forever,daemon=True).start()
            stack.callback(server.server_close)
            stack.callback(server.shutdown)
        forward=management.forward
        stack.enter_context(patch.object(management,'forward',lambda t,r:forward(t,r,sock)))
        host='control.example.test'
        key=self.root/'key.pem'
        cert=self.root/'cert.pem'
        m.call('openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1',
               '-subj','/CN='+host,'-addext','subjectAltName=DNS:'+host+',IP:127.0.0.1',
               '-keyout',str(key),'-out',str(cert))
        stack.enter_context(patch.dict(os.environ,SSL_CERT_FILE=str(cert)))
        tls=ssl.create_default_context(cafile=str(cert))
        settings=dict(host=host,port=18443,cert=str(cert),key=str(key),enabled=True,automatic=False)
        self.assertFalse(h.CONFIG.exists())
        self.assertFalse((h.STATE/'settings.json').exists())
        before=h.MAIN.read_bytes()
        active=subprocess.run(['systemctl','is-active','--quiet','nginx']).returncode==0
        def guard(unit,owner=ident):
            f=(m.UNIT_DIR if unit.endswith('.timer') else Path('/run/systemd/system'))/(unit+'.d')/('90-rfs-'+owner+'.conf')
            f.parent.mkdir(exist_ok=True)
            self.assertFalse(f.exists())
            stack.callback(f.unlink,missing_ok=True)
            f.write_text('[Unit]\nConditionPathExists=/run/rfs-'+owner+'\n')
            return f
        def cleanup():
            h.CONFIG.unlink(missing_ok=True)
            (h.STATE/'settings.json').unlink(missing_ok=True)
            h.atomic(h.MAIN,before,0o644)
            m.call('systemctl','daemon-reload')
            m.call('systemctl','restart' if active else 'stop','nginx')
        stack.callback(cleanup)
        h.STATE.mkdir(mode=0o700,parents=True,exist_ok=True)
        backup.atomic_json(h.STATE/'settings.json',settings)
        h.write_config(h.render(settings).encode())
        m.call('systemctl','stop','nginx')
        old=guard(stale)
        web=guard('nginx.service')
        other=guard(stale,uuid.uuid4().hex)
        timer=guard('hermes-fixture.timer')
        m.call('systemctl','daemon-reload')
        self.assertTrue(h.reconcile_migration(settings))
        self.assertFalse(old.exists() or web.exists())
        self.assertTrue(other.exists() and timer.exists())
        # A previous worker left the management process running but fenced.
        old=guard(stale)
        web=guard('nginx.service')
        m.call('systemctl','daemon-reload')
        pid=m.call('systemctl','show','-p','MainPID','--value','nginx')
        def post(op,**params):
            conn=http.client.HTTPSConnection('127.0.0.1',18443,context=tls,timeout=15)
            try:
                conn.request('POST',management.PATH,json.dumps(dict(action='migration-'+op,**params)),
                    {'Authorization':'Bearer '+token,'Content-Type':'application/json','Host':host})
                reply=conn.getresponse()
                data=json.loads(reply.read())
                self.assertEqual(reply.status,200,data)
                return data['result']
            finally:conn.close()
        self.assertEqual(post('status')['id'],ident)
        stop=threading.Event()
        errors=[]
        samples=[]
        def poll():
            while not stop.wait(.35):
                try:samples.append(post('status')['phase'])
                except Exception as exc:errors.append(str(exc))
        thread=threading.Thread(target=poll)
        thread.start()
        try:
            grant,ssh,peer,folder=self.grant()
            (folder/'identity').rename(folder/'key')
            try:
                task=post('resume',id=ident,ticket=folder.name,source='fixture',host=self.host,
                          port=grant['port'],lease=grant['lease'],hostKey=grant['hostKey'],defer=True)
                run_worker(task['run'],'rfs-source-'+grant['lease']+'.service')
            finally:self.clean(grant)
        finally:
            stop.set()
            thread.join()
        self.assertFalse(errors,errors[:3])
        self.assertTrue(samples)
        self.assertEqual(post('status')['phase'],'deferred')
        self.assertFalse(web.exists() or old.exists())
        self.assertTrue(timer.exists() and other.exists())
        self.assertEqual(pid,m.call('systemctl','show','-p','MainPID','--value','nginx'))
        print('CONTROL PLANE PASS / HTTPS polls',len(samples),sorted(set(samples)),flush=True)

    def test_ready_undo_resume_token(self):
        import backup,contextlib
        from unittest.mock import patch
        ident=uuid.uuid4().hex
        root=self.root/'migration'
        job=backup.private_dir(root/ident)
        root.chmod(0o700)
        stage=backup.private_dir(job/'stage')
        payload=self.root/'payload'
        payload.mkdir()
        (payload/'retained').write_bytes(os.urandom(65536))
        path=str(payload)
        staged=stage/path[1:]
        staged.mkdir(parents=True)
        (staged/'retained').write_bytes((payload/'retained').read_bytes())
        inode=(staged/'retained').stat().st_ino
        target=self.root/'destination'
        name='rfs-resume-'+ident+'.service'
        unit=Path('/run/systemd/system')/name
        unit.write_text('[Service]\nExecStart=/usr/bin/sleep infinity\n')
        def cleanup():
            subprocess.run(['systemctl','stop',name])
            unit.unlink(missing_ok=True)
            (Path('/etc/systemd/system')/(name+'.d')/('90-rfs-'+ident+'.conf')).unlink(missing_ok=True)
            m.call('systemctl','daemon-reload')
        self.addCleanup(cleanup)
        m.call('systemctl','daemon-reload')
        m.call('systemctl','start',name)
        machine=m.call('cat','/etc/machine-id')
        common=dict(enabled='',apps=[],docker=[],route='',dirs=[],mounts=[],users='',groups='',dkms='',machine=machine,packages='')
        backup.atomic_json(job/'source.json',dict(common,apps=[name]))
        backup.atomic_json(job/'target.json',common)
        backup.atomic_json(root/'current.json',dict(id=ident,phase='ready',paths=[path],units=[name],
            machine=machine,host=self.host,port=2222,key='',defer=True,api_mode='token',api_source='fixture'))
        (job/'operation.log').write_text('1 prepare\n2 prepare\n3 ready\n')
        (job/'manifest').write_text(path[1:]+'\n')
        backup.atomic_json(job/'dependencies.json',dict(roots=[path],mandatory={path:['dir']},required={}))
        backup.atomic_json(job/'presentation.json',dict(prepared=True,repairRequired=['Python / editable']))
        (job/'apt-preview').touch()
        lib=m.call('dpkg-query','-W',r'-f=${binary:Package}','libpopt0').strip()
        backup.atomic_json(job/'apt-added.json',[lib])
        original=m.call
        queued=[]
        def local(*args):
            if args[0]=='systemd-run' and '--api-run' in args:
                queued.append(args[-1])
                return ''
            if args[0]=='systemctl' and name in args:return 'inactive' if 'ActiveState' in args else 'not-found'
            return original(*args)
        leases=[]
        initial=[]
        def run(action):
            grant,ssh,peer,folder=self.grant()
            leases.append('rfs-source-'+grant['lease']+'.service')
            if action=='resume':
                def remote(*args):return original(*ssh,peer,m.shlex.join(args))
                self.assertEqual(remote('systemctl','is-active',leases[-1]).strip(),'active')
                inventory=m.inventory(remote,dict(compatible=True))
                self.assertIn(name,inventory['units'])
                self.assertNotIn(leases[-1],inventory['units'])
            spec=dict(op=action,run=folder.name,host=self.host,user='root',id=ident,source='fixture',
                      port=grant['port'],lease=grant['lease'],mode='token',defer=True)
            backup.atomic_json(folder/'request.json',spec)
            backup.atomic_json(root/'api.json',dict(op=action,run=folder.name,started=time.time(),running=True,streaming=True))
            try:m.api_run(folder.name)
            finally:self.clean(grant)
        def dispatch(s):
            if s['phase']=='undo':
                with patch.object(backup,'deploy_command',side_effect=AssertionError('unexpected removal')):
                    m.worker(ident,'undo')
            else:m.worker(ident,s['phase'])
        def broken(*args):
            original('sh','-c','echo "fixture command failed" >&2; exit 42')
        def expect(phase):
            self.assertEqual(m.api_read(root/'current.json')['phase'],phase)
            self.assertEqual((staged/'retained').stat().st_ino,inode)
            self.assertEqual(original('systemctl','is-active',name).strip(),'active')
            self.assertEqual(original('dpkg-query','-W',r'-f=${db:Status-Abbrev}',lib).strip(),'ii')
        copy=m.copy_tree
        def deploy(src,dst,*args,**kwargs):
            self.assertEqual(dst,payload)
            copy(src,target,*args,**kwargs)
        sync=m.sync
        def transfer(*args,**kw):
            if not args[4] and not kw.get('repair'):initial.append(leases[-1])
            self.assertEqual(original('systemctl','is-active',leases[-1]).strip(),'active')
            if args[4]:
                self.assertEqual(original('systemctl','show','--value','-p','ActiveState',name).strip(),'inactive')
            sync(*args,**kw)
            self.assertEqual(original('systemctl','is-active',leases[-1]).strip(),'active')
        with contextlib.ExitStack() as stack:
            for field,value in dict(ROOT=root,UNIT_DIR=backup.private_dir(self.root/'units'),call=local,
                    dispatch=dispatch,copy_tree=deploy,sync=transfer,refresh_manifest=lambda *a:[path],
                    source_checks=lambda *a:[]).items():stack.enter_context(patch.object(m,field,value))
            for field in ('prepare_runtime','resume_timer','verify_firewall_stage','checkpoint'):
                stack.enter_context(patch.object(m,field))
            stack.enter_context(patch.object(backup,'runs',return_value=[]))
            state=m.api_read(root/'current.json')
            (payload/'initial').write_text('warm')
            backup.atomic_json(root/'current.json',dict(state,phase='initial'))
            with patch.object(m,'prepare_apt'):
                run('resume')
            inode=(staged/'retained').stat().st_ino
            expect('ready')
            self.assertEqual((staged/'initial').read_text(),'warm')
            with patch.object(m,'prepare_runtime',side_effect=broken),self.assertRaises(subprocess.CalledProcessError):run('start')
            expect('ready')
            with self.assertRaisesRegex(ValueError,'Remv'):run('cancel')
            expect('undo')
            report=m.api_read(job/'presentation.json')
            self.assertEqual(report['originalError']['rc'],42)
            self.assertIn('fixture command failed',report['originalError']['detail'])
            self.assertIn('Remv',report['rollbackError']['detail'])
            self.assertIn('retry',m.api_status()['actions'])
            run('retry')
            expect('ready')
            with patch.object(m,'sync',side_effect=broken),self.assertRaises(subprocess.CalledProcessError):run('start')
            expect('retry')
            # Legacy inventory still names the listener from the first lease.
            stale=leases[0]
            self.assertNotEqual(subprocess.run(['systemctl','is-active','--quiet',stale]).returncode,0)
            state=m.api_read(root/'current.json')
            path_old='/etc/systemd/system/'+stale
            state['units'].append(stale)
            if 'plannedUnits' in state:state['plannedUnits'].append(stale)
            state['paths'].append(path_old)
            backup.atomic_json(root/'current.json',state)
            backup.atomic_json(job/'source.json',dict(common,apps=[name,stale],enabled=stale+' enabled'))
            backup.atomic_json(job/'dependencies.json',dict(roots=[path,path_old],mandatory={path:['dir'],path_old:['file',12]},required={path_old:stale}))
            (job/'manifest').write_text(path[1:]+'\n'+path_old[1:]+'\n')
            backup.atomic_json(job/'application-repairs.json',dict(units=[stale],python=['Python / editable'],packages=['Zapret']))
            (payload/'changed').write_text('cold')
            if os.environ.get('RFS_TEST_CONTROL_PLANE'):
                # Replay the legacy stop error after the cold pass failed.
                failure=subprocess.run(['systemctl','stop',stale],capture_output=True)
                self.assertEqual(failure.returncode,5)
                state.update(phase='recovering',source_live=False,fenced=True)
                for field in ('units','plannedUnits','affected'):
                    state.setdefault(field,[]).extend(['nginx.service',stale,'routerforge-monitor.service'])
                backup.atomic_json(root/'current.json',state)
                def execute(run_id,listener):
                    self.assertEqual(queued,[run_id])
                    leases.append(listener)
                    m.api_run(run_id)
                self.https_recovery(stack,root,job,stale,execute)
            else:run('retry')
            expect('deferred')
            self.assertEqual((target/'changed').read_text(),'cold')
            self.assertTrue(m.api_read(root/'current.json')['source_live'])
            self.assertEqual(m.api_status()['outcome'],'partial')
            self.assertTrue((self.root/'units'/(name+'.d')/('90-rfs-'+ident+'.conf')).exists())
            self.assertEqual(initial,[stale])
            self.assertIn('Python / editable',m.api_status()['summary']['repairRequired'])
            self.assertIn('Zapret',m.api_status()['summary']['repairRequired'])
            for item in ('manifest','dependencies.json','source.json','application-repairs.json','presentation.json'):
                self.assertNotIn(stale,(job/item).read_text())
            self.assertNotIn(stale,(root/'current.json').read_text())
            self.assertFalse((self.root/'units'/(stale+'.d')).exists())
            print('TRANSPORT LIFECYCLE PASS',len(leases),'leases / initial once / expired listener excluded',flush=True)
            print('READY UNDO PASS / renewed SSH / APT retained / source restored / deferred',flush=True)

    def test_scoped_transfer_retry_and_cancel(self):
        grant,ssh,peer,folder=self.grant()
        m.transport_probe(ssh,peer)
        other=ssh+['-b',self.other]
        with self.assertRaisesRegex(ValueError,'MIGRATION_SSH_TIMEOUT'):m.transport_probe(other,peer)
        owner=m.hold_lease(ssh,peer,grant['lease'])
        sample=self.root/'file'
        sample.write_bytes(os.urandom(65536))
        target=self.root/'restored'
        m.call('rsync','-a','-e',m.shlex.join(ssh),peer+':'+str(sample),str(target))
        self.assertEqual(sample.read_bytes(),target.read_bytes())
        self.assertTrue(m.release_lease(owner))
        self.clean(grant)
        m.api_expire(folder.name)
        self.assertFalse((folder/'identity').exists())
        grant,ssh,peer,_=self.grant()
        m.transport_probe(ssh,peer)
        m.api_revoke(grant['lease'])
        self.clean(grant)

    def test_denied_wrong_host_and_timeout(self):
        grant,ssh,peer,folder=self.grant()
        other=m.api_issue()
        self.addCleanup(m.api_expire,other['ticket'])
        key=folder/'identity'
        bad=list(ssh);bad[bad.index(str(key))]=str(m.API_RUN/other['ticket']/'key')
        with self.assertRaisesRegex(ValueError,'MIGRATION_SSH_AUTH_FAILED'):m.transport_probe(bad,peer)
        (folder/'known').write_text('rfs-peer '+other['public']+'\n')
        with self.assertRaisesRegex(ValueError,'MIGRATION_SSH_HOST_KEY_MISMATCH'):m.transport_probe(ssh,peer)
        m.api_revoke(grant['lease'])
        self.clean(grant)

    def test_stream_pause_resume(self):
        import backup
        from concurrent.futures import ThreadPoolExecutor
        from unittest.mock import patch
        import hashlib
        ident='a'*32
        job=self.root/ident
        stage=job/'stage'
        stage.mkdir(parents=True)
        data=self.root/'payload'
        # Distinct blocks prevent an all-zero sparse fixture from matching
        # almost the whole file against a tiny retained prefix on resume.
        with data.open('wb') as f:
            for _ in range(512):f.write(os.urandom(4*1024**2))
        dest=stage/str(data)[1:]
        size=data.stat().st_size
        self.assertEqual(size,2**31)
        print(m.call('rsync','--version').splitlines()[0],flush=True)
        parse=m.api_progress
        samples_seen=[]
        def record(line):
            if '%' in line and len(samples_seen)<4:
                samples_seen.append(line[:160])
                print('RSYNC SAMPLE',repr(line[:160]),flush=True)
            return parse(line)
        original=m.api_transfer
        results=[]
        def limited(argv,*args,**kwargs):
            result=original([argv[0],'--bwlimit=32768',*argv[1:]],*args,**kwargs)
            if not kwargs.get('scan'):results.append(result.stdout)
            return result
        with patch.object(m,'api_progress',record),patch.object(m,'ROOT',self.root),patch.object(m,'API_RUN',backup.private_dir(self.root/'run')),patch.object(m,'api_transfer',limited),ThreadPoolExecutor(1) as pool:
            for attempt in range(2):
                grant,ssh,peer,folder=self.grant(ttl=300)
                owner=m.hold_lease(ssh,peer,grant['lease'])
                run=folder.name
                task=dict(run=run,op='resume',started=time.time(),streaming=True,running=True)
                backup.atomic_json(self.root/'api.json',task)
                backup.atomic_json(self.root/'current.json',dict(apiRun=run,phase='initial',id=ident))
                work=None
                try:
                    with m.migration_lock(self.root):
                        work=pool.submit(m.sync,ssh,peer,stage,[str(data)],False)
                        samples=set()
                        for _ in range(160):
                            if work.done():work.result();self.fail('No progress before exit')
                            status=m.api_rpc(dict(action='migration-status'))
                            row=status['transfer']
                            if row.get('bytes') and row.get('eta') and row.get('speed'):
                                samples.add(row['bytes'])
                                if len(samples)>=2 and row['bytes']>64*1024**2:break
                            time.sleep(.2)
                        self.assertGreaterEqual(len(samples),2,row)
                        self.assertEqual(row['total'],size)
                        self.assertGreater(row['average'],0)
                        self.assertGreater(row['percent'],0)
                        self.assertTrue(status['events'])
                        print('LIVE',attempt,row,flush=True)
                        if not attempt:
                            before=time.monotonic()
                            with self.assertRaisesRegex(ValueError,'STALE'):
                                m.request_sync(job,'b'*32,'pause')
                            m.api_rpc(dict(action='migration-pause',id=ident,run=run))
                            with self.assertRaises(m.TransferStopped):work.result(timeout=10)
                            print('PAUSE seconds',time.monotonic()-before,flush=True)
                            self.assertLess(time.monotonic()-before,10)
                            partial=dest.stat().st_size
                            self.assertTrue(0<partial<size)
                        else:work.result(timeout=200)
                finally:
                    if work is not None and not work.done():
                        try:m.request_sync(job,run,'pause')
                        except ValueError:pass
                        work.exception(timeout=12)
                    released=m.release_lease(owner)
                    if sys.exc_info()[0] is None:self.assertTrue(released)
                    self.clean(grant)
                    m.api_expire(run)
                    self.assertFalse((folder/'identity').exists())
                if not attempt:
                    backup.atomic_json(self.root/'api.json',dict(task,running=False,paused=True))
                    self.assertEqual(m.api_status()['outcome'],'paused')
            print('VERIFY partial',partial,'stats',results,flush=True)
            self.assertGreater(results[0]['Matched data'],partial//2)
            self.assertLess(results[0]['Literal data'],size-partial//2)
            for path in (data,dest):
                with path.open('rb') as f:
                    digest=hashlib.file_digest(f,'sha256').digest()
                    if path==data:expected=digest
                    else:self.assertEqual(digest,expected)
            dest.unlink()
            grant,ssh,peer,folder=self.grant()
            owner=m.hold_lease(ssh,peer,grant['lease'])
            run=folder.name
            backup.atomic_json(self.root/'api.json',dict(task,run=run,started=time.time()))
            backup.atomic_json(self.root/'current.json',dict(apiRun=run,phase='initial',id=ident))
            try:
                with m.migration_lock(self.root):
                    work=pool.submit(m.sync,ssh,peer,stage,[str(data)],False)
                    for _ in range(100):
                        current=m.api_status()['transfer']
                        if current.get('bytes'):break
                        time.sleep(.2)
                    self.assertTrue(current.get('bytes'))
                    m.api_rpc(dict(action='migration-stop',id=ident,run=run))
                    with self.assertRaisesRegex(m.TransferStopped,'stop'):work.result(timeout=10)
                    m.clear_initial(job)
                    self.assertFalse(stage.exists())
                    self.assertEqual(data.stat().st_size,size)
            finally:
                self.assertTrue(m.release_lease(owner))
                self.clean(grant)
                m.api_expire(run)

    def test_fast_tcp(self):
        import backup,hashlib,threading
        from concurrent.futures import ThreadPoolExecutor
        from unittest.mock import patch
        job=self.root/('b'*32)
        job.mkdir()
        src=self.root/'tree'
        src.mkdir()
        def digest(path):
            with path.open('rb') as f:return hashlib.file_digest(f,'sha256').digest()
        for i in range(8):
            (src/str(i)).write_bytes(os.urandom(12*1024**2))
        os.link(src/'0',src/'hard')
        (src/'link').symlink_to('1')
        with (src/'sparse').open('wb') as f:
            f.seek(8*1024**2)
            f.write(b'last')
        os.setxattr(src/'2','user.test',b'preserved')
        m.call('setfacl','-m','u:nobody:r--',str(src/'3'))
        os.chown(src/'4',65534,65534)
        src.chmod(0o751)
        original=m.api_transfer
        def run(mode,stage,pause=False,fail=False,limit=6144):
            grant,ssh,peer,folder=self.grant(ttl=240)
            owner=m.hold_lease(ssh,peer,grant['lease'])
            run=folder.name
            backup.atomic_json(self.root/'api.json',dict(run=run,op='resume',started=time.time(),streaming=True,running=True))
            state=dict(id=job.name,apiRun=run,phase='initial')
            if mode:state['speed']=mode
            backup.atomic_json(self.root/'current.json',state)
            stage.mkdir(exist_ok=True)
            broken=threading.Event()
            seen=[]
            def limited(argv,*args,**kwargs):
                if kwargs.get('lane'):
                    self.assertNotIn('--delete',argv)
                    if fail and kwargs['lane'][1]==0:
                        argv[argv.index('-e')+1]='false'
                        broken.set()
                if not kwargs.get('scan'):argv=[argv[0],f'--bwlimit={limit}',*argv[1:]]
                return original(argv,*args,**kwargs)
            def connections():
                return len(m.call('ss','-Hnt','state','established','dst',self.host,'dport','=',str(grant['port'])).splitlines())
            baseline=connections()
            peak=0
            started=time.monotonic()
            try:
                with patch.object(m,'api_transfer',limited),m.migration_lock(self.root),ThreadPoolExecutor(1) as pool:
                    work=pool.submit(m.sync,ssh,peer,stage,[str(src)],False)
                    while not work.done() and time.monotonic()-started<85:
                        peak=max(peak,connections())
                        row=m.api_status()['transfer']
                        if row.get('workers')==4:
                            seen.append(row.get('bytes',0))
                            if pause and time.monotonic()-started>1.3 and peak-baseline>=4:
                                m.api_rpc(dict(action='migration-pause',id=job.name,run=run))
                                break
                        time.sleep(.15)
                    if pause:
                        with self.assertRaises(m.TransferStopped):work.result(timeout=12)
                    else:work.result(timeout=12)
                    elapsed=time.monotonic()-started
                    print('TCP',mode,'pause',pause,'fail',fail,'base',baseline,'peak',peak,'seconds',round(elapsed,3),'samples',seen[-3:],flush=True)
                    if mode=='fast' and not fail:
                        self.assertGreaterEqual(peak-baseline,4)
                        self.assertTrue(seen)
                        if not pause:self.assertGreater(max(seen),0)
                    if mode=='single':self.assertEqual(peak,1)
                    if fail:
                        self.assertTrue(broken.is_set())
                        self.assertTrue(m.api_read(job/'presentation.json')['fallback'])
            finally:
                released=m.release_lease(owner)
                self.clean(grant)
                m.api_expire(run)
                if sys.exc_info()[0] is None:self.assertTrue(released)
            return elapsed
        def verify(stage):
            dst=stage/str(src)[1:]
            for p in src.iterdir():self.assertEqual(digest(p),digest(dst/p.name))
            self.assertTrue((dst/'hard').samefile(dst/'0'))
            self.assertEqual(os.readlink(dst/'link'),'1')
            self.assertLess((dst/'sparse').stat().st_blocks*512,1024**2)
            self.assertEqual(os.getxattr(dst/'2','user.test'),b'preserved')
            self.assertEqual(os.getxattr(dst/'3','system.posix_acl_access'),os.getxattr(src/'3','system.posix_acl_access'))
            self.assertEqual(((dst/'4').stat().st_uid,(dst/'4').stat().st_gid),(65534,65534))
            self.assertEqual(dst.stat().st_mode,src.stat().st_mode)
            self.assertEqual(int(dst.stat().st_mtime),int(src.stat().st_mtime))
        with patch.object(m,'ROOT',self.root),patch.object(m,'API_RUN',backup.private_dir(self.root/'run')):
            single=run('single',job/'one')
            verify(job/'one')
            fast=run('fast',job/'four')
            verify(job/'four')
            print('THROUGHPUT MiB/s single',96/single,'fast',96/fast,'ratio',single/fast,flush=True)
            self.assertGreater(single/fast,1.4)
            stage=job/'stage'
            old=stage/str(src)[1:]
            old.mkdir(parents=True)
            # Real single-stream basis without speed/options fields in the saved state.
            grant,ssh,peer,folder=self.grant()
            owner=m.hold_lease(ssh,peer,grant['lease'])
            try:
                backup.atomic_json(self.root/'current.json',dict(id=job.name,apiRun=folder.name,phase='initial'))
                m.sync(ssh,peer,stage,[str(src/'7')],False)
            finally:
                self.assertTrue(m.release_lease(owner))
                self.clean(grant)
                m.api_expire(folder.name)
            inode=(old/'7').stat().st_ino
            (old/'stale').touch()
            run('fast',stage,pause=True)
            self.assertTrue((old/'stale').exists())
            self.assertTrue(any(0<p.stat().st_size<(src/p.name).stat().st_size for p in old.iterdir() if p.name.isdigit()))
            # Allow progress2 to emit multiple intervals even on a short delta.
            run('fast',stage,limit=2048)
            verify(stage)
            self.assertFalse((old/'stale').exists())
            self.assertEqual(inode,(old/'7').stat().st_ino)
            run('fast',job/'fallback',fail=True)
            verify(job/'fallback')

    def test_deferred_systemd(self):
        from unittest.mock import patch
        import backup
        ident=uuid.uuid4().hex
        name='rfs-bot-'+ident+'.service'
        marker=Path('/run')/('rfs-bot-'+ident)
        folder=Path('/run/systemd/system')
        unit=folder/name
        job=self.root/ident
        job.mkdir()
        state=dict(id=ident,units=[name],phase='publish',defer=True,source_live=True)
        def publish(s):
            unit.write_text('[Service]\nType=oneshot\nExecStart=/usr/bin/touch '+str(marker)+'\n')
            m.call('systemctl','daemon-reload')
        def phase(value):
            state['phase']=value
            backup.atomic_json(self.root/'current.json',state)
        try:
            with patch.object(m,'ROOT',self.root),patch.object(m,'UNIT_DIR',folder),patch.object(m,'dispatch',publish):
                self.assertFalse(m.publish_workloads(state,{},{},[],job,phase,True))
                self.assertEqual(m.api_status()['outcome'],'deferred')
                m.call('systemctl','start',name)
                self.assertFalse(marker.exists())
                state.update(releasing=True,phase='publish')
                self.assertTrue(m.publish_workloads(state,{},{},[],job,phase,True))
                m.call('systemctl','start',name)
                self.assertTrue(marker.exists())
        finally:
            marker.unlink(missing_ok=True)
            unit.unlink(missing_ok=True)
            drop=folder/(name+'.d')
            (drop/('90-rfs-'+ident+'.conf')).unlink(missing_ok=True)
            if drop.exists():drop.rmdir()
            m.call('systemctl','daemon-reload')

    def test_clone_linger_return(self):
        import pwd
        user='rfstest'+uuid.uuid4().hex[:8]
        m.call('useradd','-m',user)
        uid=pwd.getpwnam(user).pw_uid
        job=self.root/uuid.uuid4().hex
        name='clone-task.service'
        unit='user@'+str(uid)+'.service'
        guard=m.user_guard(job,uid)
        try:
            marker=job/'stage/var/lib/systemd/linger'/user
            marker.parent.mkdir(parents=True)
            marker.touch()
            server=Path('/home')/user/'delayed.py'
            server.write_text("""import socket,time
time.sleep(21)
listeners=[]
for family,addr,port in ((2,'0.0.0.0',8642),(2,'0.0.0.0',8644),(10,'::',8644)):
    s=socket.socket(family)
    if family==10:s.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_V6ONLY,1)
    s.bind((addr,port))
    s.listen()
    listeners.append(s)
time.sleep(180)
""")
            for base in (Path('/'),job/'stage'):
                folder=base/'home'/user/'.config/systemd/user'
                wants=folder/'default.target.wants'
                wants.mkdir(parents=True)
                (folder/name).write_text('[Service]\nExecStart=/usr/bin/python3 '+str(server)+'\n')
                (wants/name).symlink_to('../'+name)
            m.clone_user_services(job,True)
            m.unit_status(m.call,unit)
            runtime=dict(firewall=dict(active=False,families={}),vpn=[],tables=[],fixed_bindings=True,
                ports=[[4,'tcp','0.0.0.0',8642,['python3']],[4,'tcp','0.0.0.0',8644,['python3']],[6,'tcp','::',8644,['python3']]])
            src=dict(runtime=runtime,live_ssh=[])
            self.assertEqual(len(m.source_checks(src,m.call)),3)
            m.check_runtime(job,src,src,[])
            m.call('systemctl','restart',unit)
            errors=m.source_checks(src,m.call)
            self.assertTrue(errors)
            self.assertFalse(m.wait_listeners(src,m.call,lambda:m.source_checks(src,m.call),errors))
            broken=Path('/home')/user/'.config/systemd/user/hermes-fixture.service'
            broken.write_text('[Service]\nExecStart=/usr/bin/python3 -c "import rfs_missing_module"\n')
            prefix=['runuser','-u',user,'--','env','XDG_RUNTIME_DIR=/run/user/'+str(uid),'systemctl','--user']
            m.call(*prefix,'daemon-reload')
            subprocess.run([*prefix,'start',broken.name])
            for _ in range(20):
                if m.call(*prefix,'show','--value','-p','ActiveState',broken.name).strip()=='failed':break
                time.sleep(.2)
            detail=m.listener_diagnostics(src,m.call,['IPv4 tcp/8644'])
            self.assertIn('hermes-fixture.service failed',detail)
            self.assertIn('environment',detail)
            print('DELAYED LISTENERS PASS / 8642 v4 / 8644 v4 + v6 / both directions',flush=True)
            m.clone_user_services(job,False)
            self.assertTrue(guard.exists())
            m.call('systemctl','start',unit)
            self.assertEqual(m.call('systemctl','show','-p','ActiveState','--value',unit).strip(),'inactive')
            print('LINGER RETURN PASS / activation and persistent guard',flush=True)
        finally:
            guard.unlink(missing_ok=True)
            m.call('systemctl','daemon-reload')
            m.call('loginctl','disable-linger',user)
            m.call('systemctl','stop',unit)
            m.call('userdel','-r',user)

    def test_worker_disconnect(self):
        grant,ssh,peer,_=self.grant()
        owner=m.hold_lease(ssh,peer,grant['lease'])
        owner.kill()
        owner.wait()
        self.clean(grant)

    def test_refused(self):
        import socket
        with socket.socket() as sock:
            sock.bind((self.peer,0))
            port=str(sock.getsockname()[1])
            with self.assertRaisesRegex(ValueError,'MIGRATION_SSH_REFUSED'):
                m.transport_probe(['ssh','-p',port,'-o','BatchMode=yes'],'root@'+self.peer)

    def test_nft_only_no_base_chain(self):
        # A fresh network namespace, no iptables shim or default INPUT hook.
        m.call('unshare','--net',sys.executable,'-B','-c', '''
import migration as m,shutil
from unittest.mock import patch
nft=shutil.which("nft")
with patch.object(shutil,"which",lambda name:nft if name=="nft" else None):
    args=("a"*32,"192.0.2.2",45000)
    m.lease_rules(*args,True)
    assert "ip saddr != 192.0.2.2 tcp dport 45000 drop" in m.call(nft,"list","ruleset")
    m.lease_rules(*args,False)
    m.lease_rules(*args,False)
    assert "rfs_lease" not in m.call(nft,"list","ruleset")
''')

    def test_full_clone_deferred(self):
        import backup,shutil,sqlite3,contextlib
        from unittest.mock import patch
        ident=uuid.uuid4().hex
        job=backup.private_dir(self.root/ident)
        stage=backup.private_dir(job/'stage')
        source=self.root/'origin'
        target=self.root/'live'
        def write(root,name,body):
            path=root/name
            path.parent.mkdir(parents=True,exist_ok=True)
            path.write_text(body)
            return path
        for tree in (source,target):
            for name in ('passwd','group','shadow','gshadow'):
                shutil.copy2('/etc/'+name,write(tree,'etc/'+name,''))
            for name in ('etc/machine-id','etc/fstab','etc/netplan/50.yaml','root/.ssh/authorized_keys',
                         'etc/ssh/sshd_config','etc/pam.d/sshd','boot/kernel','opt/routerforge-server/version'):
                write(tree,name,tree.name)
            for name in ('var/lib/dpkg/status','usr/bin/dpkg','usr/sbin/sshd','usr/lib/os-release'):
                shutil.copy2('/'+name,write(tree,name,''))
        write(source,'etc/apt/sources.list.d/disabled.sources','Enabled: no\n')
        write(source,'var/lib/systemd/linger/demo','')
        write(source,'etc/ufw/user.rules','-A ufw-user-input -p tcp --dport 1234 -j ACCEPT\n')
        write(source,'etc/systemd/system/zapret.service','[Service]\nExecStart=/bin/true\n')
        write(source,'etc/systemd/system/multi-user.target.wants/zapret.service','').unlink()
        (source/'etc/systemd/system/multi-user.target.wants/zapret.service').symlink_to('../zapret.service')
        user=write(source,'home/demo/.config/systemd/user/hermes.service','[Service]\nExecStart=/bin/true\n')
        (user.parent/'default.target.wants').mkdir()
        (user.parent/'default.target.wants/hermes.service').symlink_to('../hermes.service')
        write(source,'var/lib/docker/volumes/test/_data/blob','docker-data')
        write(source,'run/runtime','excluded')
        write(source,'var/lib/routerforge-server/migration/old','not a workload')
        write(source,'etc/ssl/fifthace/key.pem','')
        cert=source/'etc/ssl/fifthace'
        m.call('openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=fixture.test',
               '-keyout',str(cert/'key.pem'),'-out',str(cert/'cert.pem'))
        venv=source/'unknown/app/venv'
        m.call('python3','-m','venv','--without-pip',str(venv))
        module=next((venv/'lib').glob('*/site-packages'))/'local_app.py'
        module.write_text('value=391\n')
        keep=write(stage,'unlisted/folder/keep','already transferred')
        ino=keep.stat().st_ino
        data=write(source,'unlisted/folder/keep','already transferred')
        shutil.copystat(data,keep)
        link=write(source,'other/hardlink','')
        link.unlink()
        (source/'other/hardlink').hardlink_to(module)
        os.chown(module,12341,12342)
        os.setxattr(module,'user.rfs',b'xattr')
        m.call('setfacl','-m','u:12343:r',str(module))
        sparse=source/'other/sparse'
        with sparse.open('wb') as f:
            f.seek(16*1024*1024)
            f.write(b'end')
        history='root/hermes-production-repair.WW7WAj/state.pre-repair.db'
        live='srv/worker/state.db'
        db=sqlite3.connect(write(source,live,''))
        self.addCleanup(db.close)
        db.execute('create table events(id integer primary key)')
        db.commit()
        broken=bytearray((source/live).read_bytes())
        broken[100]=0xff
        write(source,history,'').write_bytes(broken)
        self.assertIsNotNone(backup.sqlite_snapshot_check(source/history))
        self.assertEqual(db.execute('pragma journal_mode=wal').fetchone()[0],'wal')
        db.execute('insert into events values (391)')
        db.commit()
        self.assertIn(str(source/live),m.open_sqlite(m.call))
        write(source,'old/.venv/pyvenv.cfg','version = 3.12.0\nhome = /old/python\n')
        write(source,'archives/backup.tar','')
        m.call('tar','-cf',str(source/'archives/backup.tar'),'-C',str(source),history)
        state=dict(id=ident,phase='deferred',defer=True,units=[],paths=['/unlisted'],machine='origin')
        self.assertIn('resume',m.api_actions(state))
        grant,ssh,peer,folder=self.grant()
        try:
            def remote(*args):
                if args==('cat','/etc/machine-id'):args=('cat',str(source/'etc/machine-id'))
                return m.call(*ssh,peer,m.shlex.join(args))
            def phase(value):
                state['phase']=value
                backup.atomic_json(self.root/'current.json',state)
            phase('deferred')
            m.begin_clone(job,state,{},dict(machine=m.call('cat','/etc/machine-id')),remote,phase)
            self.assertEqual(state['phase'],'initial')
            self.assertTrue(state['defer'])
            # Restrict the real root transfer to the disposable source/target pair.
            existing=write(target,'manual/runtime','')
            existing.write_bytes(os.urandom(8*1024**2))
            shutil.copy2(existing,write(source,'manual/runtime',''))
            state.update(apiRun=folder.name,speed='single')
            phase('initial')
            actual=m.api_transfer
            amounts=[]
            def rooted(argv,*args,**kw):
                self.assertEqual(argv[-2],peer+':/')
                argv[-2]=peer+':'+str(source)+'/'
                mode='--compare-dest=' if kw.get('scan') else '--copy-dest='
                argv[argv.index(mode+'/')]=mode+str(target)
                result=actual(argv,*args,**kw)
                self.assertEqual(result.returncode,0,result.stderr)
                if not kw.get('scan'):amounts.append(result.stdout['Total transferred file size'])
                return result
            with patch.object(m,'api_transfer',rooted):
                m.sync(ssh,peer,stage,state['paths'],False)
                self.assertEqual(keep.stat().st_ino,ino)
                self.assertEqual(existing.read_bytes(),(stage/'manual/runtime').read_bytes())
                self.assertFalse(existing.samefile(stage/'manual/runtime'))
                phase('final')
                write(source,'other/late','final')
                m.sync(ssh,peer,stage,state['paths'],True)
            self.assertEqual(amounts[-1],5)
            self.assertLess(amounts[0],existing.stat().st_size+(source/'other/sparse').stat().st_size)
            print('CLONE DELTA PASS / transferred bytes',amounts,flush=True)
            self.assertEqual(keep.stat().st_ino,ino)
            self.assertFalse((stage/'run/runtime').exists())
            self.assertFalse((stage/'var/lib/routerforge-server/migration/old').exists())
            self.assertEqual(m.clone_validate(stage),m.clone_validate(target))
            # Reopen the operation as saved by the old worker after source recovery.
            machine=m.call('cat','/etc/machine-id')
            state.pop('publishPending',None)
            state.update(source_live=True,source_recovered=True,fenced=False,units=[],machine=machine,
                         key='',host=self.host,port=grant['port'],api_mode='token')
            phase('retry')
            common=dict(enabled='',apps=[],docker=[],route='',machine=machine)
            backup.atomic_json(job/'target.json',common)
            backup.atomic_json(job/'source.json',dict(common,portable=True,logical=[{'name':'obsolete'}]))
            (job/'operation.log').write_text('1 final\n2 resume-source\n3 publish\n4 recovering\n5 retry\n')
            backup.atomic_json(job/'application-repairs.json',dict(python=['old venv'],packages=['old APT']))
            backup.atomic_json(job/'presentation.json',dict(abiWarnings=['old ABI'],apt={'warnings':['old APT']},
                repairRequired=['old venv'],originalError=dict(phase='publish',detail='SQLite integrity: '+history),
                rollbackError=dict(phase='recovering',detail='Failed to stop rfs-source-old.service: Unit not loaded')))
            self.assertTrue(m.publish_retry(job,state))
            self.assertFalse(m.publish_retry(job,dict(state,source_live=False)))
            self.assertFalse(m.publish_retry(job,dict(state,publishPending=False)))
            args=dict(id=ident,op='retry',mode='token',user='root',source='fixture',host=self.host,
                      transport=ssh,run=folder.name,port=grant['port'],defer=True)
            publish=m.clone_publish
            probe_sqlite=m.open_sqlite
            def sqlite_at_source_root(remote):
                # The test sender exports a directory as /. Report the same
                # source-relative paths that rsync placed in the staging tree.
                return ['/'+Path(path).relative_to(source).as_posix() for path in probe_sqlite(remote)
                        if Path(path).is_relative_to(source)]
            with contextlib.ExitStack() as stack:
                for key,value in dict(ROOT=self.root,UNIT_DIR=job/'units',clone_publish=lambda *args:publish(*args,target)).items():
                    stack.enter_context(patch.object(m,key,value))
                stack.enter_context(patch.object(m,'open_sqlite',sqlite_at_source_root))
                for key in ('sync','portable_apps','prepare_apt','prepare_tools','host_advisories','import_logical'):
                    stack.enter_context(patch.object(m,key,side_effect=AssertionError(key)))
                stack.enter_context(patch.object(backup,'runs',return_value=[]))
                stack.enter_context(patch.object(m,'resume_timer'))
                m.main('en',choice='2',api=args)
                status=m.api_status()
                self.assertEqual(status['phase'],'deferred')
                self.assertEqual(status['outcome'],'deferred')
                view=status['summary']
                self.assertFalse(view['repairRequired'])
                self.assertNotIn('rollbackError',view)
                self.assertNotIn('originalError',view)
                self.assertNotIn('apt',view)
                self.assertNotIn('abiWarnings',view)
                self.assertTrue(any(history in line for line in status['log']))
                self.assertEqual(view['sqlite'],1)
                self.assertEqual(view['sqliteWarningCount'],1)
                self.assertEqual(m.api_read(job/'sqlite-check.json')['activeErrors'],[])
                saved=m.api_read(self.root/'current.json')
                self.assertIn('/'+live,saved['activeSQLite'])
                saved.update(cloneBlocked=True)
                backup.atomic_json(self.root/'current.json',saved)
                with patch.object(m,'platform_pair',return_value={}),patch.object(m,'clone_platform',return_value=True):
                    m.main('en',choice='2',api=dict(args,op='resume'))
                resumed=m.api_read(self.root/'current.json')
                self.assertEqual(resumed['phase'],'deferred')
                self.assertIn('activate',m.api_actions(resumed))
                self.assertEqual(m.api_actions(dict(resumed,phase='done',cutover=True)),['return'])
            self.assertEqual(keep.stat().st_ino,ino)
            self.assertEqual((stage/history).read_bytes(),broken)
            self.assertEqual((source/(live+'-wal')).read_bytes(),(stage/(live+'-wal')).read_bytes())
            self.assertTrue(m.clone_sqlite(job,['/'+history]))
            self.assertFalse(m.clone_sqlite(job,['/'+live]))
            print('PUBLISH RETRY PASS / saved state / historical warning / no sync',flush=True)
            self.assertFalse((target/'other/late').exists())
            m.clone_apply(stage,target,job)
            self.assertEqual((target/'other/late').read_text(),'final')
            self.assertEqual((target/history).read_bytes(),broken)
            for name in ('archives/backup.tar','old/.venv/pyvenv.cfg'):
                self.assertEqual((target/name).read_bytes(),(source/name).read_bytes())
            with contextlib.closing(sqlite3.connect(target/live)) as restored:
                self.assertEqual(restored.execute('select id from events').fetchall(),[(391,)])
            print('SQLITE WAL PASS / committed row / damaged history byte equality',flush=True)
            for name in ('etc/machine-id','etc/fstab','etc/netplan/50.yaml','root/.ssh/authorized_keys',
                         'etc/ssh/sshd_config','etc/pam.d/sshd','boot/kernel','opt/routerforge-server/version'):
                self.assertEqual((target/name).read_text(),'live')
            for name in ('etc/apt/sources.list.d/disabled.sources','var/lib/docker/volumes/test/_data/blob',
                         'etc/ssl/fifthace/key.pem','var/lib/dpkg/status','var/lib/systemd/linger/demo'):
                self.assertEqual((source/name).read_bytes(),(target/name).read_bytes())
            self.assertEqual((source/'etc/ufw/user.rules').read_bytes(),(stage/'etc/ufw/user.rules').read_bytes())
            for name in ('etc/systemd/system/multi-user.target.wants/zapret.service',
                         'home/demo/.config/systemd/user/default.target.wants/hermes.service'):
                self.assertTrue((target/name).is_symlink())
                self.assertEqual((target/name).read_bytes(),(source/name).read_bytes())
            result=target/module.relative_to(source)
            self.assertTrue(result.samefile(target/'other/hardlink'))
            self.assertEqual((result.stat().st_uid,result.stat().st_gid),(12341,12342))
            self.assertEqual(os.getxattr(result,'user.rfs'),b'xattr')
            self.assertIn('user:12343:r--',m.call('getfacl','-n',str(result)))
            self.assertLess((target/'other/sparse').stat().st_blocks*512,sparse.stat().st_size//2)
            self.assertEqual(m.call(str(target/'unknown/app/venv/bin/python'),'-c','import local_app;print(local_app.value)').strip(),'391')
            m.call('openssl','verify','-CAfile',str(target/'etc/ssl/fifthace/cert.pem'),str(target/'etc/ssl/fifthace/cert.pem'))
            saved=dict(resumed,phase='retry',source_live=True,fenced=False)
            m.view_update(job,originalError=dict(phase='start',op='activate',command='ufw',rc=1))
            self.assertTrue(m.activation_retry(job,saved))
            self.assertFalse(m.activation_retry(job,dict(saved,published=False)))
            inode=(target/'other/hardlink').stat().st_ino
            (source/'other/late').write_text('delta after failed activation')
            (target/'manual/runtime').write_text('destination unchanged by retry')
            state.update(activationRetry=True)
            phase('final')
            with patch.object(m,'api_transfer',rooted):
                m.sync(ssh,peer,stage,['/'],True)
            self.assertIn(Path('other/late'),m.activation_changes(job))
            self.assertNotIn(Path('manual/runtime'),m.activation_changes(job))
            with patch.object(m,'clone_packages',side_effect=AssertionError),patch.object(m,'clone_apply',side_effect=AssertionError):
                m.refresh_activation(job,saved,common,common,target)
            self.assertEqual((target/'other/late').read_text(),'delta after failed activation')
            self.assertEqual((target/'other/hardlink').stat().st_ino,inode)
            self.assertEqual((target/'manual/runtime').read_text(),'destination unchanged by retry')
            print('START RETRY PASS / saved clone / delta only',flush=True)
            print('FULL ROOT PASS / token SSH / deferred delta / hardlinks ACL sparse xattrs / venv TLS',flush=True)
        finally:
            subprocess.run([*ssh,'-O','exit',peer])
            m.api_revoke(grant['lease'])

    def test_expiry(self):
        grant,ssh,peer,_=self.grant(ttl=5)
        m.transport_probe(ssh,peer)
        self.clean(grant)


if __name__=='__main__':unittest.main()
