"""Portable planner checks and Linux-only real rsync, ACL and Worker tests."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import migration as m


class LiveInventory(unittest.TestCase):
    def test_isolated_stdin(self):
        with tempfile.TemporaryDirectory() as work:
            env = dict(os.environ)
            env.pop('PYTHONPATH',None)
            env.pop('PYTHONHOME',None)
            payload = m.inventory_payload()
            check = ('import sys\nassert sys.flags.isolated and sys.flags.no_site\n'
                     'assert not ({"managed_proxy","backup","proxy","public_proxy","software_inventory"} & set(sys.modules))\n')
            data = subprocess.check_output([sys.executable,'-I','-S','-B','-'],cwd=work,
                env=env,input=(payload+check).encode(),timeout=45)
            result = json.loads(data)
            self.assertEqual(result['mode'],'read_only')
            self.assertIn('systemctl',result['sources'])
            self.assertIsNone(result['lastOperation'])
            self.assertFalse(result['updateAvailable'])
            self.assertFalse(result['packageAvailable'])
            self.assertEqual(list(Path(work).iterdir()),[])

    def test_resume_inventory_password_port(self):
        import contextlib
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as work, contextlib.ExitStack() as stack:
            root = Path(work)
            ident = 'c'*32
            job = root/ident
            job.mkdir()
            (job/'stage').mkdir()
            (job/'stage/partial').write_text('kept')
            state = root/'current.json'
            state.write_text(json.dumps(dict(id=ident,phase='inventory',host='example.test',port=11122,key='')))
            backup = SimpleNamespace(Engine=lambda:None,runs=lambda e:[],utc=lambda:'test',
                private_dir=lambda p:root if p.name=='migration' else p,
                atomic_json=lambda p,data:p.write_text(json.dumps(data)))
            stack.enter_context(patch.dict(sys.modules,backup=backup))
            stack.enter_context(patch.object(m,'migration_lock',lambda r:contextlib.nullcontext()))
            stack.enter_context(patch('builtins.input',side_effect=['2']))
            stack.enter_context(patch('builtins.print'))
            stack.enter_context(patch('shutil.which',return_value='/usr/bin/rsync'))
            stack.enter_context(patch('software_inventory.scan',return_value={}))
            stack.enter_context(patch.object(m,'call',return_value='source'))
            stack.enter_context(patch.object(m,'discover',return_value=[]))
            stack.enter_context(patch.object(m,'resume_timer'))
            stack.enter_context(patch.object(m,'sync',side_effect=KeyboardInterrupt))
            host = dict(apps=[],enabled='',docker=[],sources='',legacy='')
            stack.enter_context(patch.object(m,'inspect_host',side_effect=[
                dict(host,machine='source'),dict(host,machine='target')]))
            probe = stack.enter_context(patch.object(m.subprocess,'check_output',return_value=b'{}'))
            stack.callback(os.umask,os.umask(0o077))
            with self.assertRaises(KeyboardInterrupt):
                m.main('en')
            argv = probe.call_args.args[0]
            self.assertEqual(argv[:3],['ssh','-p','11122'])
            self.assertEqual(argv[-2:],['root@example.test','python3 -I -S -B -'])
            self.assertNotIn('BatchMode=yes',argv)
            self.assertNotIn('-i',argv)
            resumed = json.loads(state.read_text())
            self.assertEqual((resumed['id'],resumed['phase']),(ident,'initial'))
            self.assertEqual((job/'stage/partial').read_text(),'kept')

    def test_public_ipv4_merge(self):
        a,b,d = '1.1.1.1','8.8.8.8','9.9.9.9'
        public = m.ipv4_addresses(lambda *args:json.dumps([{'addr_info':[
            {'family':'inet','local':x} for x in (a,b,'10.0.0.1')]}]))
        mapping = m.address_map(dict(public_ipv4=public,route='dev eth0 src '+a),
                                dict(public_ipv4=[d],route='dev ens3 src '+d))
        self.assertEqual(mapping,{a:d,b:d})
        with tempfile.TemporaryDirectory() as work:
            p = Path(work)/'app.conf'
            p.write_text(f'listen {a}:443\nbind={b}:8443\npeer={a}\nsecret={b}\n')
            m.adapt(p,'','',mapping=mapping)
            self.assertEqual(p.read_text(),f'listen {d}:443\nbind={d}:8443\npeer={a}\nsecret={b}\n')
        live = m.listeners(lambda *args:f'tcp LISTEN 0 128 {a}:443 0.0.0.0:*\n'
                           f'udp UNCONN 0 0 {b}:443 0.0.0.0:*')
        self.assertFalse(m.binding_conflicts(mapping,live,[]))
        self.assertTrue(m.binding_conflicts(mapping,live,[('tcp','0.0.0.0',443,True)]))
        live.update(m.configured_listeners(f'# bind {a}:80\nListenStream={b}:443\n'))
        self.assertIn(d+':443',m.binding_conflicts(mapping,live,[])[0])



class Manifest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.job = Path(tmp.name).resolve()
        self.stage = self.job/'stage'
        self.live = '/opt/mtproxyl/config.toml'
        self.old = '/opt/mtproxymax/mtproxy/config.toml'
        self.src = dict(apps=['mtproxyl.service'],mounts=['/var/lib/docker',self.old],
                        definitions='/opt/retired/old',software={'rows':[{'name':'MTProxyMax'}]},
                        packages='',dkms='')
        self.props = 'Id=mtproxyl.service\nEnvironmentFiles=/etc/optional.env (ignore_errors=yes)'
        self.meta = {'/var/lib/docker':['dir'],'/opt/mtproxyl':['dir'],self.live:['file',4]}
        for path in ('var/lib/docker','opt/mtproxyl'):
            (self.stage/path).mkdir(parents=True)
        self.repairs = []

    def remote(self,*argv):
        if argv[0]=='systemctl':
            return self.props
        if argv[0]=='docker':
            return '/var/lib/docker\n'
        if argv[0]=='python3':
            return json.dumps({p:self.meta.get(p,['missing']) for p in argv[5:]})
        if 'echo running' in argv[-1]:
            return 'running'
        if 'docker inspect' in argv[-1]:
            return '\n'.join(name+' '+state+' '+json.dumps([{'Source':path,'Type':'bind'}])
                for name,state,path in [('/mtproxyl','true',self.live),('/retired','false',self.old)])
        return '/opt/mtproxyl\n'

    def repair(self,paths):
        self.repairs.extend(paths)
        for path in paths:
            (self.stage/path[1:]).write_text('data')

    def refresh(self):
        from types import SimpleNamespace
        def save(p,data):
            p.write_text(json.dumps(data))
        with patch.dict(sys.modules,backup=SimpleNamespace(protected_package=lambda _:False)):
            return m.refresh_manifest(self.src,dict(packages=''),self.remote,self.job,self.repair,save)

    def test_retired_mount_and_partial_stage(self):
        previous = self.job/'original.json'
        previous.write_text('{"/opt/mtproxyl":false}')
        other = self.stage/'kept'
        other.write_text('existing')
        self.assertEqual(set(self.refresh()),{'/opt/mtproxyl','/var/lib/docker'})
        self.assertEqual(self.repairs,[self.live])
        self.assertNotIn(self.old,self.src['mounts'])
        report = json.loads((self.job/'dependencies.json').read_text())
        self.assertEqual(report['skipped'][self.old],'optional missing')
        self.assertEqual(report['skipped']['/opt/retired/old'],'stale')
        self.assertEqual(report['skipped']['/etc/optional.env'],'optional missing')
        self.assertIn(self.live,report['mandatory'])
        self.assertNotIn(self.old,report['mandatory'])
        self.refresh()
        self.assertEqual(self.repairs,[self.live])
        self.assertEqual(other.read_text(),'existing')
        self.assertEqual(previous.read_text(),'{"/opt/mtproxyl":false}')

    def test_active_bind_missing(self):
        del self.meta[self.live]
        with self.assertRaisesRegex(ValueError,'Docker /mtproxyl'):
            self.refresh()
        self.assertFalse(self.repairs)

    def test_active_service_and_broken_link(self):
        self.props += '\nEnvironmentFiles=/etc/mandatory.env (ignore_errors=no)'
        with self.assertRaisesRegex(ValueError,'mandatory.env'):
            self.refresh()
        self.meta['/etc/mandatory.env'] = ['broken']
        with self.assertRaisesRegex(ValueError,'broken'):
            self.refresh()

    def test_incomplete_repair_blocks_cutover(self):
        self.repair = lambda paths:None
        with self.assertRaisesRegex(ValueError,'Staging incomplete'):
            self.refresh()

    def test_retry_rebuilds_saved_operation_without_prepare(self):
        import contextlib
        from types import SimpleNamespace
        root = self.job/'state'
        root.mkdir()
        ident = 'e'*32
        job = root/ident
        job.mkdir()
        self.job = job
        self.stage = job/'stage'
        for path in ('var/lib/docker','opt/mtproxyl'):
            (self.stage/path).mkdir(parents=True)
        def save(p,data):
            p.write_text(json.dumps(data))
        def private(path):
            return root if path.name=='migration' else path
        fake = SimpleNamespace(Engine=lambda:None,runs=lambda e:[],utc=lambda:'test',
            private_dir=private,atomic_json=save,protected_package=lambda _:False)
        state = root/'current.json'
        save(state,dict(phase='retry',id=ident,host='source',key='',port=11122,
                        machine='src',units=['mtproxyl.service'],paths=[self.old],source_recovered=True))
        save(job/'source.json',dict(self.src,enabled='',docker=[],machine='src'))
        save(job/'target.json',dict(apps=[],enabled='',docker=[],machine='dst',packages=''))
        save(job/'original.json',{'/opt/mtproxyl':False})
        def cmd(*args):
            if args[0]=='ssh':
                import shlex
                values = shlex.split(args[-1])
                return 'src' if values[0]=='cat' else self.remote(*values)
            return 'loaded' if args[0]=='systemctl' else 'dst'
        def sync(ssh,peer,stage,paths,final,repair):
            self.assertFalse(final)
            if repair is True:
                self.repair(paths)
        with contextlib.ExitStack() as stack:
            stack.enter_context(patch.dict(sys.modules,backup=fake,software_inventory=SimpleNamespace()))
            stack.enter_context(patch.object(m,'migration_lock',lambda r:contextlib.nullcontext()))
            stack.enter_context(patch.object(m,'resources'))
            stack.enter_context(patch.object(m,'call',cmd))
            stack.enter_context(patch.object(m,'sync',sync))
            dispatch = stack.enter_context(patch.object(m,'dispatch'))
            stop = stack.enter_context(patch.object(m,'control'))
            stack.enter_context(patch('builtins.input',side_effect=['2','']))
            stack.callback(os.umask,os.umask(0o077))
            m.main('en')
            dispatch.assert_not_called()
            stop.assert_not_called()
        saved = json.loads(state.read_text())
        self.assertEqual(saved['id'],ident)
        self.assertNotIn(self.old,saved['paths'])
        self.assertEqual(self.repairs,[self.live])
        self.assertEqual(json.loads((job/'original.json').read_text()),{'/opt/mtproxyl':False})

    def test_stat_batch(self):
        file = self.job/'file'
        file.write_text('abc')
        paths = [str(file),str(self.job/'missing')]
        data = m.probe_paths(lambda _,*args:subprocess.check_output([sys.executable,*args],text=True),paths)
        self.assertEqual(data[paths[0]],['file',3])
        self.assertEqual(data[paths[1]],['missing'])



class Planner(unittest.TestCase):
    def test_acl_order_after_id_swap(self):
        import struct
        def encode(a,b):
            return struct.pack('<IHHIHHI',2,2,a,991,2,b,992)
        self.assertEqual(m.mapped_acl(encode(4,6),{2:{991:992,992:991}}),encode(6,4))

    def test_conflict(self):
        src = {'packages':'mtr\t1\nlinux-image-test\t2\npostgresql\t16\n'}
        dst = {'packages':'mtr-tiny\t1\n'}
        self.assertEqual(m.package_plan(src,dst,lambda n:n.startswith('linux-')),['postgresql'])

    def test_identity_collision(self):
        def run(*args):
            return {'passwd':'root:x:0:0::/:/bin/bash\napp:x:998:990::/:/bin/false',
                    'group':'root:x:0:\napp:x:990:'}[args[1]]
        self.assertEqual(m.identities({'users':'app:x:991:992::/:/bin/false','groups':'app:x:992:'},run),
                         ['--usermap=991:998','--groupmap=992:990'])

    def test_context(self):
        with tempfile.TemporaryDirectory() as d:
            old,new = 'dev eth0 src 192.0.2.1','dev ens3 src 198.51.100.2'
            for name,data,expected in [
                ('bind.conf',b'listen 192.0.2.1:42\n# dev eth0',b'listen 198.51.100.2:42\n# dev eth0'),
                ('a.sh',b'ip link set dev eth0 up',b'ip link set dev ens3 up'),
                ('history.log',b'listen 192.0.2.1',None),('x.conf',b'\0bind 192.0.2.1',None),
                ('remote.ini',b'peer=192.0.2.1',None)]:
                p = Path(d)/name
                p.write_bytes(data)
                m.adapt(p,old,new)
                self.assertEqual(p.read_bytes(),expected or data)

    def test_discovery(self):
        src = dict(packages='',dkms='',mounts=['/srv/bind'],definitions='EnvironmentFiles=/etc/odd/app.cfg')
        paths = m.discover(src,dict(packages=''),lambda *a:'/root/.acme.sh\n/root/cert\n'
            '/etc/ssh/sshd_config\n/etc/netplan/a.yaml\n/etc/machine-id\n/var/lib/containerd\n'
            '/var/lib/docker\n/etc/systemd/system/AntiScan.service.d\n',protected=lambda _:False)
        self.assertEqual(set(paths),{'/root/.acme.sh','/root/cert','/srv/bind','/etc/odd/app.cfg',
            '/var/lib/containerd','/var/lib/docker','/etc/systemd/system/AntiScan.service.d'})

    def test_dynamic_units(self):
        self.assertEqual(m.app_units('ssh.service x\nAntiScan.service x\ncustom.timer x\n'
                                     'routerforge-monitor.service x\nsystemd-networkd.service x'),
                         ['AntiScan.service','custom.timer'])

    def test_late_failure(self):
        with patch.object(m.time,'sleep'):
            with self.assertRaises(ValueError):
                states = iter(['active','0','active','0','failed'])
                m.control(lambda *a:next(states) if 'show' in a else '',['app.service'],False,'a'*32)



    def test_ambiguous_values_and_credentials(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d)/'app.conf'
            path.write_text('listen 192.0.2.1:80 # 192.0.2.1\npeer=192.0.2.1\n'
                            'bind=192.0.2.1 token=secret\ninterface=eth0\n')
            review = set()
            m.adapt(path,'dev eth0 src 192.0.2.1','dev ens3 src 198.51.100.1',review)
            self.assertEqual(path.read_text(),'listen 198.51.100.1:80 # 192.0.2.1\npeer=192.0.2.1\n'
                             'bind=192.0.2.1 token=secret\ninterface=ens3\n')
            self.assertEqual(review,{(str(path),2),(str(path),3)})

    def test_bounded_transport_retries(self):
        from unittest.mock import Mock
        with patch.object(m.time,'sleep'):
            error = subprocess.CalledProcessError(255,'ssh')
            action = Mock(side_effect=[error,error,'connected'])
            self.assertEqual(m.retry(action),'connected')
            failure = Mock(side_effect=error)
            with self.assertRaises(RuntimeError):
                m.retry(failure)
            self.assertEqual(failure.call_count,3)
            fatal = Mock(side_effect=subprocess.CalledProcessError(23,'rsync'))
            with self.assertRaises(RuntimeError):
                m.retry(fatal,(10,12,30,255))
            self.assertEqual(fatal.call_count,1)

    def test_sqlite_integrity(self):
        import sqlite3
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            db = sqlite3.connect(root/'app.db')
            db.execute('create table t(v)')
            db.close()
            m.verify_sqlite(root,['/app.db'])
            (root/'app.db').write_bytes(b'SQLite format 3\0'+b'x'*256)
            with self.assertRaises(sqlite3.DatabaseError):
                m.verify_sqlite(root,['/app.db'])

    def test_failure_fences_before_restarting(self):
        state = dict(id='a'*32,units=['demo.service'],machine='source',fenced=True)
        events = []
        def remote(*args):
            return 'source'
        with patch.object(m,'call',return_value='loaded'),patch.object(m,'control',
                side_effect=lambda cmd,units,stop,ident:events.append((cmd is remote,stop))):
            m.recover_source(state,{'docker':[]},remote,events.append)
        self.assertEqual(events,['recovering',(False,True),(True,False),'retry'])
        self.assertFalse(state['fenced'])
        with patch.object(m,'call',return_value='loaded'),patch.object(m,'control',
                side_effect=ValueError('not stopped')) as control:
            with self.assertRaises(ValueError):
                m.recover_source(state,{'docker':[]},remote,events.append)
            self.assertEqual(control.call_count,1)

    def test_disconnect_resume_and_undo(self):
        import contextlib
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as work, contextlib.ExitStack() as stack:
            root = Path(work)
            stack.enter_context(patch.object(m,'UNIT_DIR',root))
            def atomic(p,data):
                p.write_text(json.dumps(data))
            def private(p):
                if str(p).endswith('migration'):
                    return root
                p.mkdir(exist_ok=True)
                return p
            fake = SimpleNamespace(Engine=lambda:None,runs=lambda e:[],private_dir=private,
                                   atomic_json=atomic,utc=lambda:'test')
            stack.enter_context(patch.dict(sys.modules,backup=fake,software_inventory=SimpleNamespace()))
            stack.enter_context(patch.object(m,'migration_lock',lambda r:contextlib.nullcontext()))
            job = root/('a'*32)
            job.mkdir()
            state = root/'current.json'
            atomic(state,dict(phase='initial',id=job.name,host='source',key='',port=22,
                              machine='src',units=['demo.service'],paths=['/opt/demo']))
            for name,machine in [('source','src'),('target','dst')]:
                atomic(job/(name+'.json'),dict(enabled='',apps=[],docker=[],ufw='',machine=machine))
            active = {'src':True,'dst':False}
            def cmd(*args):
                if args[0]=='ssh':
                    return 'inactive' if 'systemctl' in args[-1] else 'src'
                if args[0]=='systemctl':
                    return 'loaded'
                return 'dst'
            def control(run,units,stop,ident):
                side = 'dst' if run is cmd else 'src'
                if units:
                    active[side] = not stop
                self.assertFalse(all(active.values()))
            phases = []
            stack.enter_context(patch.object(m,'call',cmd))
            stack.enter_context(patch.object(m,'control',control))
            stack.enter_context(patch.object(m,'network'))
            stack.enter_context(patch.object(m,'resources'))
            stack.enter_context(patch.object(m,'refresh_manifest',return_value=['/opt/demo']))
            stack.enter_context(patch.object(m,'dispatch',lambda s:phases.append(s['phase'])))
            stack.enter_context(patch.object(m,'sync',side_effect=[None,KeyboardInterrupt,None]))
            stack.enter_context(patch('builtins.input',side_effect=['2','STOP','3','ROLLBACK']))
            stack.enter_context(patch('builtins.print'))
            old = os.umask(0o077)
            stack.callback(os.umask,old)
            with self.assertRaises(KeyboardInterrupt):
                m.main('en')
            self.assertEqual(json.loads(state.read_text())['phase'],'final')
            self.assertFalse(any(active.values()))
            m.main('en',automatic=job.name)
            self.assertEqual(active,dict(src=False,dst=True))
            m.main('en')
            self.assertEqual(active,dict(src=True,dst=False))
            self.assertEqual(phases,['prepare','publish','undo'])
            self.assertEqual(json.loads(state.read_text())['phase'],'cancelled')


@unittest.skipUnless(sys.platform=='linux' and os.geteuid()==0,'Linux root fixture')
class Linux(unittest.TestCase):
    def test_two_pass_remote_protocol(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            source,stage = root/'source',root/'stage'
            source.mkdir()
            stage.mkdir()
            transport = root/'local-transport'
            transport.write_text('#!/bin/sh\nshift\nexec "$@"\n')
            transport.chmod(0o700)
            db = source/'db'
            db.write_bytes(b'old')
            stale = source/'stale'
            stale.touch()
            m.sync([str(transport)],'fixture',stage,[str(source)],False)
            dest = stage/db.relative_to('/')
            self.assertEqual(dest.read_bytes(),b'old')
            (dest.parent/'stale').unlink()
            (dest.parent/'kept').touch()
            m.sync([str(transport)],'fixture',stage,[str(source)],False,repair='missing')
            self.assertTrue((dest.parent/'kept').exists())
            self.assertTrue((dest.parent/'stale').exists())
            timestamp = db.stat().st_mtime_ns
            db.write_bytes(b'new')
            os.utime(db,ns=(timestamp,timestamp))
            stale.unlink()
            m.sync([str(transport)],'fixture',stage,[str(source)],True)
            self.assertEqual(dest.read_bytes(),b'new')
            self.assertFalse((dest.parent/'stale').exists())

    def test_cold_sync(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            source,stage = root/'source',root/'stage'
            source.mkdir()
            stage.mkdir()
            f = source/'db'
            f.write_bytes(b'old')
            os.chown(f,991,992)
            subprocess.run(['setfacl','-m','u:995:r',str(f)],check=True)
            subprocess.run(['setfacl','-m','d:g:992:rx',str(source)],check=True)
            m.copy_tree(source,stage,['--usermap=991:998,995:996','--groupmap=992:990'],True)
            self.assertEqual((stage/'db').stat().st_uid,998)
            self.assertEqual((stage/'db').stat().st_gid,990)
            self.assertIn('user:996:r--',m.call('getfacl','-n',str(stage/'db')))
            self.assertIn('default:group:990:r-x',m.call('getfacl','-n',str(stage)))
            (stage/'stale').touch()
            f.write_bytes(b'final-write')
            m.copy_tree(source,stage,exact=True)
            self.assertFalse((stage/'stale').exists())
            self.assertEqual((stage/'db').read_bytes(),b'final-write')

    def test_worker_preserves_manifest_error(self):
        import backup
        with tempfile.TemporaryDirectory() as d:
            engine = backup.Engine(Path(d)/'engine')
            with patch.object(backup.subprocess,'run'):
                run = backup.start(engine,'migration','a'*32,snapshot='publish')
            detail = 'Missing data: /opt/active/config.toml'
            with patch.object(m,'worker',side_effect=ValueError(detail)):
                with self.assertRaisesRegex(backup.Failure,'Missing data'):
                    backup.execute(engine,run['id'])
            self.assertEqual(backup.run_get(engine,run['id'])['error'],detail)

    def test_worker_undo(self):
        import backup
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            job = root/('a'*32)
            job.mkdir()
            file = root/'database'
            file.write_text('before')
            m.checkpoint(job,file)
            file.write_text('after')
            m.checkpoint(job,file)
            backup.atomic_json(root/'current.json',dict(id=job.name,phase='undo'))
            for name in ('source','target'):
                backup.atomic_json(job/(name+'.json'),{})
            engine = backup.Engine(root/'engine')
            with patch.object(m,'ROOT',root),patch.object(backup.subprocess,'run') as launch:
                data = backup.start(engine,'migration',job.name,snapshot='undo')
                launch.assert_called_once()
            with patch.object(m,'ROOT',root),patch.object(m,'call',side_effect=lambda *a:
                    '' if a[0]=='systemctl' else subprocess.check_output(a,text=True)):
                backup.execute(engine,data['id'])
            self.assertEqual(backup.run_get(engine,data['id'])['state'],'success')
            self.assertEqual(file.read_text(),'before')
            m.restore_files(job)
            self.assertEqual(file.read_text(),'before')


if __name__=='__main__':
    unittest.main()
