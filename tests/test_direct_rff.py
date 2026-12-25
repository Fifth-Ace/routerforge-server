"""Direct RFF archive and retention acceptance without invoking Restic."""
import contextlib
import io
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import backup as b

class DirectRFF(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix='rfs-direct-test-',dir=str(Path.home()));self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name);self.e=b.Engine(self.root/'engine');self.e.restic=None
        self.source=self.root/'source';self.source.mkdir();(self.source/'data').write_bytes(b'data\0'*10000)
        (self.source/'symlink').symlink_to('data');os.link(self.source/'data',self.source/'hardlink')
        self.repo=self.root/'archives';self.storage='nas:local'
        self.profile=b.profile_add_rpc(self.e,{'id':'local','repository':str(self.repo),'mount':None,'backend':'local','password':'','initialize':True,'credentials':None,'format':'rff'})
        self.assertFalse((self.e.profile_path('local')/'password').exists())
    def task(self,name='task',**kw):
        return b.task_save(self.e,dict({'id':name,'profile':'local','mode':'files','paths':[str(self.source)],'format':'rff'},**kw))
    def backup(self,t):
        with patch.object(self.e,'run',side_effect=AssertionError('Restic must never run')):return b.task_backup(self.e,t)
    def ids(self):return {x['id'] for x in b.rff_list(self.e,self.storage)}
    def wire(self,ident):
        out=io.BytesIO();b.rff_download(self.e,ident,out,self.storage);return out.getvalue()
    def test_progress_events_and_terminal_history(self):
        task=self.task()
        with patch.object(b.subprocess,'run'):
            queued=b.start(self.e,'backup',task['id'])
        log=self.e.runs/(queued['id']+'.log')
        with log.open('w') as stream,contextlib.redirect_stdout(stream):
            b.execute(self.e,queued['id'])
        events=[json.loads(line) for line in log.read_text().splitlines() if line.startswith('{')]
        phases=list(dict.fromkeys(x['phase'] for x in events))
        self.assertEqual(phases,['prepare','scan','pack','verify','publish','rotate'])
        self.assertTrue(all(x['message_type']=='rff_progress' for x in events))
        self.assertEqual([x['entries'] for x in events if x['phase']=='scan'][-1],4)
        size=(self.repo/b.run_get(self.e,queued['id'])['result_archive']/'archive.rff').stat().st_size
        self.assertEqual([x['archive_bytes'] for x in events if x['phase']=='pack'][-1],size)
        self.assertEqual([x['bytes_done'] for x in events if x['phase']=='verify'][-1],size)
        row=b.run_status(self.e,queued['id'],True)
        self.assertEqual(row['state'],'success');self.assertEqual(row['progress']['phase'],'rotate')
        self.assertEqual(row['progress']['archive_size'],size)
        self.assertGreaterEqual(row['progress']['phase_seconds'],0)
        # A malformed line must not break status polling or displace valid telemetry.
        with log.open('a') as stream:stream.write('\n{"message_type":"rff_progress","phase_started":"bad"}\n')
        self.assertEqual(b.run_status(self.e,queued['id'],True)['progress']['phase'],'rotate')

    def test_upload_progress_is_optional_and_exact(self):
        import threading
        sample='-rw-r--r-- 1 1000 1000 125 Dec 14 12:00 archive.rff'
        self.assertEqual(b.remote_progress_size([sample],500),125)
        self.assertIsNone(b.remote_progress_size([sample],100))
        self.assertIsNone(b.remote_progress_size(['not an ls record'],500))
        progress=b.RFFProgress(True);out=io.StringIO();polled=threading.Event()
        original_report=progress.report
        def report(**kwargs):
            original_report(**kwargs)
            if kwargs.get('bytes_done')==125:polled.set()
        progress.report=report
        with contextlib.redirect_stdout(out),patch.object(b,'sftp_batch',return_value=[sample]):
            progress.begin('upload',total_bytes=500,archive_size=500);progress.last=0
            with progress.observe_upload(self.root,'fixture','/partial/archive.rff',500,interval=.01):
                self.assertTrue(polled.wait(2))
        events=[json.loads(x) for x in out.getvalue().splitlines()]
        self.assertIn(125,[x.get('bytes_done') for x in events])
        self.assertEqual(events[-1]['bytes_done'],500)
        out=io.StringIO()
        with contextlib.redirect_stdout(out),patch.object(b,'sftp_batch',side_effect=b.Failure('telemetry unavailable')):
            progress.begin('upload',total_bytes=500,archive_size=500)
            with self.assertRaisesRegex(RuntimeError,'transfer failed'):
                with progress.observe_upload(self.root,'fixture','/partial/archive.rff',500,interval=.01):
                    raise RuntimeError('transfer failed')
        self.assertFalse(any(x.get('bytes_done')==500 for x in map(json.loads,out.getvalue().splitlines())))

    def test_roundtrip_optional_encryption_and_links(self):
        for encrypted in (False,True):
            key='ab'*32 if encrypted else None;t=self.task(name='encrypted' if encrypted else 'open',encrypted=encrypted,key=key,compression='maximum' if encrypted else 'fast')
            self.assertNotIn('key',t)
            if key:self.assertNotIn(key,json.dumps(b.tasks(self.e)))
            ident=self.backup(t);wire=self.wire(ident);compressed=io.BytesIO();b.decode(io.BytesIO(wire),compressed,key)
            tar=subprocess.run(['zstd','-q','-d','-c'],input=compressed.getvalue(),capture_output=True,check=True).stdout
            prefix='payload/'+str(self.source.relative_to('/'))
            with tarfile.open(fileobj=io.BytesIO(tar)) as f:
                self.assertEqual(f.extractfile(prefix+'/data').read(),(self.source/'data').read_bytes())
                self.assertEqual(f.getmember(prefix+'/symlink').linkname,'data')
                links=[f.getmember(prefix+'/'+n) for n in ('data','hardlink')];self.assertTrue(any(x.islnk() for x in links))
                for x in links:self.assertEqual(f.extractfile(x).read(),(self.source/'data').read_bytes())
            other=b.Engine(self.root/('fresh-'+str(encrypted)))
            imported=b.rff_import(other,io.BytesIO(wire),key);self.assertEqual(imported['snapshot']['type'],'server-direct-backup-v1')
            self.assertEqual(imported['sha256'],b.file_digest(self.repo/ident/'archive.rff')[1])
            if key:
                with self.assertRaises((ValueError,OSError)):b.rff_import(other,io.BytesIO(wire),'cd'*32)
    def test_rotation_after_success_only_and_isolation(self):
        t=self.task(retention={'last':2});first=self.backup(t);second=self.backup(t)
        other=self.backup(self.task('other',retention={'last':1}));foreign=self.repo/'manual-backup.tar';foreign.write_text('leave me alone')
        # Failure after capture, before publishing, must never remove an old archive.
        with patch.object(b,'rff_commit',side_effect=b.Failure('fixture-storage-failure')):
            with self.assertRaisesRegex(b.Failure,'fixture-storage-failure'):self.backup(t)
        self.assertEqual(self.ids(),{first,second,other});self.assertTrue(foreign.is_file())
        third=self.backup(t);self.assertEqual(self.ids(),{second,third,other})
        b.rpc(self.e,{'action':'rff-pin','storage':self.storage,'id':second});fourth=self.backup(t);fifth=self.backup(t)
        self.assertEqual(self.ids(),{second,fourth,fifth,other})
        with self.assertRaisesRegex(b.RFFError,'RFF_ARCHIVE_PINNED'):b.rpc(self.e,{'action':'rff-delete','storage':self.storage,'id':second})
        b.rpc(self.e,{'action':'rff-unpin','storage':self.storage,'id':second});b.rpc(self.e,{'action':'rff-delete','storage':self.storage,'id':second});self.assertEqual(self.ids(),{fourth,fifth,other})
        self.assertEqual(foreign.read_text(),'leave me alone')
    def test_default_unlimited_age_and_failed_validation(self):
        self.assertEqual(self.task()['retention'],{'last':7})
        t=self.task(retention={'last':0});ids={self.backup(t) for _ in range(3)};self.assertEqual(self.ids(),ids)
        rows=b.direct_owned(self.e,t);rows[0]['created_epoch']-=3*86400;b.atomic_json(b.direct_owned_path(self.e,t),rows)
        identity=t['identity'];t=self.task(retention={'last':0},max_age_days=1);self.assertEqual(t['identity'],identity);new=self.backup(t)
        self.assertEqual(self.ids(),ids-{rows[0]['id']}|{new})
        with patch.object(b,'rff_verify',side_effect=b.RFFError('RFF_CAPTURE_VERIFY_FAILED')):
            with self.assertRaisesRegex(b.RFFError,'RFF_CAPTURE_VERIFY_FAILED'):self.backup(t)
        self.assertEqual(self.ids(),ids-{rows[0]['id']}|{new})
    def test_consistent_sqlite_capture(self):
        db=self.source/'live.db'
        with contextlib.closing(sqlite3.connect(db)) as conn:
            conn.execute('PRAGMA journal_mode=WAL');conn.execute('CREATE TABLE t(v TEXT)');conn.execute("INSERT INTO t VALUES ('consistent')");conn.commit()
            t=self.task(mode='applications',sqlite=[str(db)]);ident=self.backup(t)
        raw=io.BytesIO();b.decode(io.BytesIO(self.wire(ident)),raw,None);tar=subprocess.run(['zstd','-q','-d','-c'],input=raw.getvalue(),capture_output=True,check=True).stdout
        with tarfile.open(fileobj=io.BytesIO(tar)) as f:
            files=f.getnames();self.assertNotIn('payload/'+str(db.relative_to('/')),files)
            name=next(x for x in files if x.endswith('/sqlite-000.db'));copy=self.root/'copy.db';copy.write_bytes(f.extractfile(name).read())
        with contextlib.closing(sqlite3.connect(copy)) as conn:self.assertEqual(conn.execute('SELECT v FROM t').fetchall(),[('consistent',)])
    def test_worker_queue_without_restic(self):
        t=self.task(encrypted=True,key='ab'*32,schedule='daily');t['schedule_since']=b.time.time()-86401;b.atomic_json(b.task_path(self.e,'task'),t)
        with patch.object(b.subprocess,'run') as command:
            queued=b.tick(self.e);self.assertTrue(queued['scheduled']);self.assertIn('systemd-run',' '.join(command.call_args.args[0]))
        self.assertNotIn('ab'*32,json.dumps(queued))
        secret=self.e.runs/(queued['id']+'.rff-key');self.assertEqual(secret.read_text(),'ab'*32)
        b.execute(self.e,queued['id']);r=b.run_get(self.e,queued['id']);self.assertEqual(r['state'],'success');self.assertIn(r['result_archive'],self.ids());self.assertFalse(secret.exists());self.assertEqual(r['storage'],self.storage)
    def test_sftp_transport_simulated_readback_and_rotation(self):
        import shlex
        remote=self.root/'remote';remote.mkdir();dest=remote/'RFF';corrupt=False
        creds={'host':'nas.example','port':22022,'username':'fixture','auth':'password','secret':'fixture-password','fingerprint':'SHA256:'+'A'*43}
        def configure(p,spec):
            *_,alias=b.sftp_credentials(spec);return alias,{k:spec[k] for k in ('host','port','username','auth','fingerprint')}
        def batch(p,alias,commands,timeout=25):
            cwd=Path('/');rows=[]
            for command in commands:
                op,*args=shlex.split(command);ignore=op.startswith('-');op=op.lstrip('-')
                try:
                    if op=='cd':
                        cwd=Path(args[0]);
                        if not cwd.is_dir():raise FileNotFoundError()
                    elif op=='ls':
                        for entry in cwd.iterdir():rows.append(('drwxr-xr-x' if entry.is_dir() else '-rw-r--r--')+' 1 user group 1 Dec 14 12:00 '+entry.name if '-la' in args else entry.name)
                    elif op=='mkdir':Path(args[0]).mkdir()
                    elif op=='rmdir':Path(args[0]).rmdir()
                    elif op=='rm':Path(args[0]).unlink()
                    elif op=='rename':Path(args[0]).rename(args[1])
                    elif op in ('put','get'):
                        shutil.copyfile(args[0],args[1])
                        if corrupt and op=='get' and '/.partial-' in args[0] and args[0].endswith('/archive.rff'):
                            with open(args[1],'ab') as out:out.write(b'corrupt')
                    else:raise AssertionError(command)
                except OSError:
                    if not ignore:raise b.Failure('SFTP_DIRECTORY_NOT_FOUND') from None
            return rows
        spec={'id':'nas','repository':str(dest),'mount':None,'backend':'sftp','password':'','initialize':True,'credentials':creds,'format':'rff'}
        with patch.object(b,'sftp_configure',side_effect=configure),patch.object(b,'sftp_batch',side_effect=batch):
            b.profile_add_rpc(self.e,spec)
            t=self.task('remote-task',profile='nas',retention={'last':2});first=self.backup(t);second=self.backup(t)
            corrupt=True
            with self.assertRaisesRegex(b.RFFError,'RFF_REMOTE_VERIFY_FAILED'):self.backup(t)
            self.assertEqual({x['id'] for x in b.rff_list(self.e,'nas:nas')},{first,second});self.assertFalse(any(x.name.startswith('.partial-') for x in dest.iterdir()))
            corrupt=False;third=self.backup(t)
            self.assertEqual({x['id'] for x in b.rff_list(self.e,'nas:nas')},{second,third});self.assertFalse((dest/first).exists())
            other=b.Engine(self.root/'reattached');b.profile_add_rpc(other,dict(spec,initialize=False))
            self.assertFalse(any(x['owned'] for x in b.rff_list(other,'nas:nas')))
            out=io.BytesIO();b.rff_download(other,third,out,'nas:nas');self.assertEqual(out.getvalue(),(dest/third/'archive.rff').read_bytes())
    def test_task_and_storage_lifecycle(self):
        task=self.task('lifecycle',schedule='daily');ident=self.backup(task)
        checked=b.rpc(self.e,{'action':'profile-check','id':'local'});self.assertEqual(checked,{'id':'local','checked':True})
        renamed=b.rpc(self.e,{'action':'profile-label','id':'local','label':'Мой NAS'});self.assertEqual(renamed['label'],'Мой NAS');self.assertEqual(renamed['id'],'local')
        t=b.rpc(self.e,{'action':'task-enable','id':'lifecycle','enabled':False});self.assertFalse(t['enabled'])
        self.assertEqual(t['identity'],task['identity'])
        with self.assertRaisesRegex(b.Failure,'TASK_PAUSED'):b.start(self.e,'backup','lifecycle')
        self.assertEqual(b.tick(self.e),{'state':'idle'})
        edited=self.task('lifecycle',schedule='weekly');self.assertFalse(edited['enabled'])
        b.rpc(self.e,{'action':'task-enable','id':'lifecycle','enabled':True})
        b.rpc(self.e,{'action':'profile-enable','id':'local','enabled':False})
        with self.assertRaisesRegex(b.Failure,'STORAGE_PAUSED'):b.start(self.e,'backup','lifecycle')
        self.assertEqual(b.tick(self.e),{'state':'idle'})
        self.assertEqual(self.ids(),{ident})
        b.rpc(self.e,{'action':'profile-enable','id':'local','enabled':True})
        self.assertEqual(b.rpc(self.e,{'action':'task-delete','id':'lifecycle'}),{'id':'lifecycle','deleted':True})
        self.assertEqual(b.tasks(self.e),[]);self.assertEqual(self.ids(),{ident});self.assertTrue(b.rff_list(self.e,self.storage)[0]['owned'])

    def test_sftp_profile_edit_atomic_and_rotation_destination(self):
        import shlex
        remote=self.root/'remote';remote.mkdir();old_path=remote/'old';new_path=remote/'new'/'DS1'
        creds={'host':'nas.example','port':22022,'username':'fixture','auth':'password','secret':'fixture-password','fingerprint':'SHA256:'+'A'*43}
        key={'fingerprint':creds['fingerprint'],'algorithm':'ssh-ed25519','key':'fixture'}
        def batch(p,alias,commands,timeout=25):
            if (p/'sftp-password').read_text().strip()!='fixture-password':raise b.Failure('SFTP_AUTH_FAILED')
            cwd=Path('/');rows=[]
            for command in commands:
                op,*args=shlex.split(command);ignore=op.startswith('-');op=op.lstrip('-')
                try:
                    if op=='cd':
                        cwd=Path(args[0]);
                        if not cwd.is_dir():raise FileNotFoundError()
                    elif op=='ls':
                        target=Path(args[-1]) if args and args[-1].startswith('/') else cwd
                        entries=list(target.iterdir()) if target.is_dir() else [target]
                        for entry in entries:rows.append(('drwxr-xr-x' if entry.is_dir() else '-rw-r--r--')+f' 1 user group {entry.stat().st_size} Dec 14 12:00 '+entry.name if '-la' in args or '-ln' in args else entry.name)
                    elif op=='mkdir':Path(args[0]).mkdir()
                    elif op=='rmdir':Path(args[0]).rmdir()
                    elif op=='rm':Path(args[0]).unlink()
                    elif op=='rename':Path(args[0]).rename(args[1])
                    elif op in ('put','get'):shutil.copyfile(args[0],args[1])
                    else:raise AssertionError(command)
                except OSError:
                    if not ignore:raise b.Failure('SFTP_DIRECTORY_NOT_FOUND') from None
            return rows
        spec={'id':'nas','repository':str(old_path),'mount':None,'backend':'sftp','password':'','initialize':True,'credentials':creds,'format':'rff'}
        with patch.object(b,'sftp_keys',return_value=[key]),patch.object(b,'sftp_batch',side_effect=batch):
            b.profile_add_rpc(self.e,spec)
            t=self.task('remote-lifecycle',profile='nas',retention={'last':1});first=self.backup(t)
            registry=b.direct_owned_path(self.e,t);rows=b.direct_owned(self.e,t);rows[0].pop('target');b.atomic_json(registry,rows)
            old_profile=self.e.profile('nas');p=self.e.profile_path('nas');old_config=(p/'sftp-config').read_bytes()
            edit={'id':'nas','label':'DSNAS','repository':str(new_path),'initialize':True,'credentials':dict(creds,secret='wrong')}
            with self.assertRaisesRegex(b.Failure,'SFTP_AUTH_FAILED'):b.rpc(self.e,{'action':'profile-update','spec':edit})
            self.assertEqual(self.e.profile('nas'),old_profile);self.assertEqual((p/'sftp-config').read_bytes(),old_config)
            edit['credentials']=dict(creds,secret='')
            result=b.rpc(self.e,{'action':'profile-update','spec':edit});self.assertEqual(result['label'],'DSNAS');self.assertEqual(result['id'],'nas')
            self.assertTrue(new_path.is_dir());self.assertNotIn('.profile-edit-',(p/'sftp-config').read_text());self.assertIn(str(p)+'/sftp-known-hosts',(p/'sftp-config').read_text())
            self.assertEqual((p/'sftp-password').read_text().strip(),'fixture-password')
            self.assertEqual(b.task_get(self.e,t['id'])['identity'],t['identity']);self.assertTrue((old_path/first/'archive.rff').is_file())
            second=self.backup(t);third=self.backup(t)
            self.assertFalse((new_path/second).exists());self.assertTrue((new_path/third/'archive.rff').is_file());self.assertTrue((old_path/first/'archive.rff').is_file())
            self.assertEqual(b.rpc(self.e,{'action':'profile-check','id':'nas'}),{'id':'nas','checked':True})
            edit['repository']=str(old_path);edit['initialize']=False;b.rpc(self.e,{'action':'profile-update','spec':edit})
            self.assertEqual([x['id'] for x in b.rff_list(self.e,'nas:nas')],[first]);self.assertTrue(b.rff_list(self.e,'nas:nas')[0]['owned'])
            with self.assertRaisesRegex(b.Failure,'STORAGE_USED_BY_TASKS'):b.rpc(self.e,{'action':'profile-remove','id':'nas'})
            b.rpc(self.e,{'action':'task-delete','id':t['id']});b.rpc(self.e,{'action':'profile-remove','id':'nas'})
            self.assertFalse(p.exists());self.assertTrue((old_path/first/'archive.rff').is_file());self.assertTrue((new_path/third/'archive.rff').is_file())

    def test_full_server_plan_and_capture(self):
        mountinfo='''1 0 8:1 / / rw - ext4 /dev/vda1 rw
2 1 8:2 / /boot rw - ext4 /dev/vda2 rw
3 1 8:3 / /mnt/data rw - ext4 /dev/vdb1 rw
4 1 0:42 / /mnt/nas rw - nfs nas:/backup rw
5 1 8:1 /var /bind-var rw - ext4 /dev/vda1 rw
6 1 8:3 / /mnt/duplicate rw - ext4 /dev/vdb1 rw
7 1 0:43 / /run rw - tmpfs tmpfs rw
8 1 7:0 / /snap/pkg ro - squashfs /dev/loop0 ro
9 1 8:4 / /var/tmp rw - ext4 /dev/vdc1 rw
10 1 8:5 / /mnt/backup rw - ext4 /dev/vdd1 rw
'''
        profiles=self.e.list_profiles()+[{'id':'mounted-backup','backend':'local','repository':'/mnt/backup/repo','mount':'/mnt/backup'}]
        with patch.object(self.e,'list_profiles',return_value=profiles):plan=b.full_server_plan(self.e,mountinfo)
        self.assertEqual(plan['sources'],['/','/boot','/mnt/data'])
        self.assertEqual({x['target'] for x in plan['skipped_mounts']},{'/mnt/nas','/bind-var','/mnt/duplicate','/run','/snap/pkg','/var/tmp','/mnt/backup'})
        self.assertIn('/mnt/backup',plan['excludes'])
        # Full worker exercises the real RFF codec and staging manifest, but
        # uses small isolated fixture directories in place of the live root.
        local=self.source/'disk';local.mkdir();(local/'disk-data').write_text('second filesystem')
        remote=self.source/'remote';remote.mkdir();(remote/'must-not-copy').write_text('NAS data')
        fixture=self.e.plan('files',[str(self.source)]);fixture.update(mode='full',sources=[str(self.source),str(local)],local_mounts=[str(local)],mount_boundaries=[str(local),str(remote)],skipped_mounts=[{'target':str(remote),'reason':'not-local-disk'}])
        t=self.task('FULL',mode='full',paths=[])
        with patch.object(b,'full_server_plan',return_value=fixture),patch.object(b,'system_inventory',return_value={'fixture':True}):ident=self.backup(t)
        compressed=io.BytesIO();b.decode(io.BytesIO(self.wire(ident)),compressed,None)
        tar=subprocess.run(['zstd','-q','-d','-c'],input=compressed.getvalue(),capture_output=True,check=True).stdout
        with tarfile.open(fileobj=io.BytesIO(tar)) as f:
            names=f.getnames();prefix='payload/'+str(self.source.relative_to('/'))
            self.assertEqual(f.extractfile(prefix+'/disk/disk-data').read(),b'second filesystem')
            self.assertEqual(names.count(prefix+'/disk/disk-data'),1)
            self.assertFalse(any('must-not-copy' in x for x in names))
            manifest=json.loads(f.extractfile(next(x for x in names if x.endswith('/manifest.json'))).read())
            self.assertEqual(manifest['scope']['mode'],'full');self.assertFalse(manifest['scope']['bare_metal_restore'])
            self.assertTrue(any(x.endswith('/system-inventory.json') for x in names))
        with self.assertRaisesRegex(b.Failure,'FULL_SERVER_TAKES_NO_PATHS'):
            self.task('bad',mode='full')
    def test_root_member_and_mount_boundary(self):
        work=self.root/'work';work.mkdir();meta={'type':'server-direct-backup-v1','snapshot':'a'*64,'time':'now','paths':['/']};(work/b.MARKER).write_text(json.dumps(meta));out=io.BytesIO()
        plan={'sources':['/'],'excludes':[str(p) for p in Path('/').iterdir()]}
        b.direct_pack(plan,work,out,'fast',None);self.assertEqual(b.rff_verify(io.BytesIO(out.getvalue()),io.BytesIO(),work,None)['snapshot'],meta)

    def recovery_fixture(self, key=None, unsafe=None, configure=None):
        stage=self.root/'recovery-fixture';stage.mkdir();payload=stage/'payload'
        capture=payload/'var/lib/routerforge-server/backup-engine-capture'/('a'*32)
        capture.mkdir(parents=True)
        (payload/'etc').mkdir();(payload/'usr').mkdir();(payload/'usr/bin').mkdir()
        (payload/'bin').symlink_to('usr/bin');(payload/'etc/absolute-link').symlink_to('/usr/bin')
        data=payload/'etc/app.conf';data.write_bytes(b'configuration\n');data.chmod(0o640)
        os.link(data,payload/'etc/second.conf')
        os.setxattr(data,'user.rff-test',b'preserved')
        sparse=payload/'var/sparse';sparse.touch()
        with sparse.open('r+b') as f:f.seek(8*1024*1024);f.write(b'end')
        meta={'type':'server-direct-backup-v1','snapshot':'b'*64,'time':'now','paths':['/','/'+str(capture.relative_to(payload))]}
        (stage/b.MARKER).write_text(json.dumps(meta))
        (capture/'manifest.json').write_text(json.dumps({'scope':{'mode':'full','sources':['/']},'databases':[]}))
        (capture/'system-inventory.json').write_text(json.dumps({'host':'fixture-source','os_release':'ID=ubuntu\nVERSION_ID="24.04"\n'}))
        if configure is not None:configure(payload,capture)
        tarpath=self.root/'fixture.tar'
        subprocess.run(['tar','--format=pax','--numeric-owner','--acls','--xattrs','--sparse','-C',str(stage),'-cf',str(tarpath),b.MARKER,'payload'],check=True)
        if unsafe:
            with tarfile.open(tarpath,'a') as f:
                m=tarfile.TarInfo(unsafe);m.size=3;f.addfile(m,io.BytesIO(b'bad'))
        ident='c'*32;entry=self.repo/ident;entry.mkdir()
        packed=subprocess.run(['zstd','-q','-c',str(tarpath)],capture_output=True,check=True).stdout
        with (entry/'archive.rff').open('wb') as out:b.encode(io.BytesIO(packed),out,'fast',key,encrypted=key is not None)
        size,digest=b.file_digest(entry/'archive.rff')
        (entry/'metadata.json').write_text(json.dumps({'id':ident,'bytes':size,'sha256':digest,'snapshot':meta,'format':{'version':2,'encrypted':key is not None,'profile':'fast'}}))
        return ident,entry

    def test_recovery_background_rpc_and_progress(self):
        ident,entry=self.recovery_fixture('ab'*32)
        before=b.file_digest(entry/'archive.rff')
        request={'action':'recovery-stage-start','storage':self.storage,'id':ident,'key':'ab'*32}
        with patch.object(b.subprocess,'run'):
            queued=b.rpc(self.e,request)
        self.assertEqual(queued['state'],'queued');self.assertEqual(queued['operation'],'recovery-stage')
        self.assertNotIn('ab'*32,json.dumps(queued))
        secret=self.e.runs/(queued['id']+'.rff-key');self.assertTrue(secret.exists())
        log=self.e.runs/(queued['id']+'.log')
        with log.open('w') as stream,contextlib.redirect_stdout(stream):
            b.execute(self.e,queued['id'])
        row=b.rpc(self.e,{'action':'run','id':queued['id']})
        self.assertEqual(row['state'],'success');self.assertFalse(row['recovery']['live_apply'])
        self.assertEqual(row['recovery']['source_os']['VERSION_ID'],'24.04')
        self.assertEqual(row['progress']['phase'],'recovery-extract')
        self.assertFalse(secret.exists());self.assertNotIn('ab'*32,json.dumps(row))
        self.assertEqual(b.file_digest(entry/'archive.rff'),before)
        self.assertTrue((Path(row['result_target'])/'etc/app.conf').is_file())

    def test_recovery_background_local_catalog_and_wrong_key(self):
        ident,entry=self.recovery_fixture('ab'*32)
        target=b.rff_catalog(self.e)/ident;entry.rename(target)
        before=b.file_digest(target/'archive.rff')
        with patch.object(b.subprocess,'run'):
            queued=b.rpc(self.e,{'action':'recovery-stage-start','storage':'server','id':ident,'key':'cd'*32})
        with contextlib.redirect_stdout(io.StringIO()),self.assertRaises(b.RFFError):
            b.execute(self.e,queued['id'])
        row=b.run_get(self.e,queued['id']);self.assertEqual(row['state'],'failed')
        self.assertNotIn('result_target',row);self.assertFalse((self.e.runs/(queued['id']+'.rff-key')).exists())
        self.assertEqual(list(self.e.restores.iterdir()),[]);self.assertEqual(b.file_digest(target/'archive.rff'),before)
        with patch.object(b.subprocess,'run'):
            queued=b.rpc(self.e,{'action':'recovery-stage-start','storage':'server','id':ident,'key':'ab'*32})
        with contextlib.redirect_stdout(io.StringIO()):b.execute(self.e,queued['id'])
        self.assertEqual(b.run_get(self.e,queued['id'])['state'],'success')

    def test_recovery_background_request_validation(self):
        for request in (
            {'action':'recovery-stage-start','storage':'nas:../oops','id':'a'*32,'key':None},
            {'action':'recovery-stage-start','storage':'server','id':'../oops','key':None},
            {'action':'recovery-stage-start','storage':'server','id':'a'*32,'key':'bad'},
            {'action':'recovery-stage-start','storage':'server','id':'a'*32,'key':None,'extra':True},
        ):
            with self.assertRaises((b.Failure,b.RFFError)):b.rpc(self.e,request)
        self.assertEqual(b.runs(self.e),[])

    def test_recovery_stage_full_tree_and_metadata(self):
        ident,entry=self.recovery_fixture('ab'*32)
        before=b.file_digest(entry/'archive.rff')
        with contextlib.redirect_stdout(io.StringIO()):
            plan=b.recovery_prepare(self.e,ident,self.storage,'ab'*32)
            self.assertIsNone(plan['stage']);self.assertFalse(plan['live_apply'])
            result=b.recovery_prepare(self.e,ident,self.storage,'ab'*32,True)
        dest=Path(result['stage']);self.assertEqual(result['source_os']['VERSION_ID'],'24.04')
        self.assertEqual((dest/'etc/app.conf').read_bytes(),b'configuration\n')
        self.assertEqual((dest/'etc/app.conf').stat().st_mode&0o777,0o640)
        self.assertEqual(os.getxattr(dest/'etc/app.conf','user.rff-test'),b'preserved')
        self.assertEqual((dest/'etc/app.conf').stat().st_ino,(dest/'etc/second.conf').stat().st_ino)
        self.assertEqual(os.readlink(dest/'bin'),'usr/bin')
        self.assertEqual(os.readlink(dest/'etc/absolute-link'),'/usr/bin')
        self.assertEqual((dest/'var/sparse').stat().st_size,8*1024*1024+3)
        self.assertLess((dest/'var/sparse').stat().st_blocks*512,1024*1024)
        self.assertEqual(json.loads((dest.parent/'recovery.json').read_text())['archive'],ident)
        self.assertEqual(b.file_digest(entry/'archive.rff'),before)
        self.assertFalse((dest.parent/'source.rff').exists())

    def test_recovery_unencrypted_full_archive(self):
        ident,entry=self.recovery_fixture()
        with contextlib.redirect_stdout(io.StringIO()):
            plan=b.recovery_prepare(self.e,ident,self.storage,None,True)
        self.assertFalse(plan['format']['encrypted']);self.assertFalse(plan['live_apply'])
        self.assertTrue((Path(plan['stage'])/'etc/app.conf').is_file())
        self.assertFalse(plan['os_compatible'])  # Legacy fixture has no architecture evidence.

    def test_rff_and_live_restore_the_same_application_files(self):
        import migration as m
        job=self.root/'live';stage=job/'stage';stage.mkdir(parents=True)
        relative='srv/sample'
        damaged=b.SQLITE_HEADER+b'x'*256

        def configure(payload,capture):
            app=payload/relative;app.mkdir(parents=True)
            config=app/'config';config.write_text('fixture configuration');config.chmod(0o640)
            (app/'config.link').symlink_to('config')
            os.link(config,app/'config.hard')
            os.setxattr(config,'user.rf-fixture',b'config')
            (app/'old.db').write_bytes(damaged)
            live=app/'events.db3'
            with contextlib.closing(sqlite3.connect(live)) as conn:
                conn.execute('PRAGMA journal_mode=WAL')
                conn.execute('CREATE TABLE events (id INTEGER)')
                conn.execute('INSERT INTO events VALUES (391)');conn.commit()
                live.chmod(0o640)
                b.sqlite_copy(str(live),capture/'sqlite-000.db')
                m.call(*m.clone_rsync([]),str(payload)+'/',str(stage)+'/')
            meta=live.stat();live.unlink()
            manifest=capture/'manifest.json';doc=json.loads(manifest.read_text())
            doc['databases']=[dict(type='sqlite',file='sqlite-000.db',automatic=True,
                                   source='/'+relative+'/events.db3',uid=meta.st_uid,gid=meta.st_gid,mode=0o640)]
            manifest.write_text(json.dumps(doc))

        ident,_=self.recovery_fixture(configure=configure)
        plan=b.recovery_prepare(self.e,ident,self.storage,None,True)
        archived=self.root/'archived-app';archived.mkdir()
        b.deploy_rsync(Path(plan['stage'])/relative,archived)
        self.assertEqual(m.clone_sqlite(job,['/'+relative+'/events.db3']),[])
        self.assertIn('old.db',m.api_read(job/'sqlite-check.json')['warnings'][0])
        target=self.root/'live-target';target.mkdir()
        m.copy_clone_changes(stage,target,job,job/'rollback')
        for app in (archived,target/relative):
            self.assertEqual((app/'old.db').read_bytes(),damaged)
            self.assertEqual((app/'config').read_text(),'fixture configuration')
            self.assertTrue((app/'config').samefile(app/'config.hard'))
            self.assertEqual(os.readlink(app/'config.link'),'config')
            self.assertEqual(os.getxattr(app/'config','user.rf-fixture'),b'config')
            meta=(app/'events.db3').stat()
            self.assertEqual((meta.st_uid,meta.st_gid,meta.st_mode&0o777),(os.getuid(),os.getgid(),0o640))
            with contextlib.closing(sqlite3.connect(app/'events.db3')) as conn:
                self.assertEqual(conn.execute('SELECT id FROM events').fetchall(),[(391,)])

    def test_recovery_remote_read_only(self):
        import shlex
        ident,entry=self.recovery_fixture(); commands=[]
        def batch(p,alias,lines,timeout=25):
            commands.extend(lines)
            for line in lines:
                op,source,dest=shlex.split(line);self.assertEqual(op,'get')
                shutil.copyfile(source,dest)
            return []
        before=b.file_digest(entry/'archive.rff')
        with contextlib.redirect_stdout(io.StringIO()),patch.object(b,'remote_rff',return_value=(self.root,'fixture',str(self.repo))),patch.object(b,'sftp_batch',side_effect=batch):
            plan=b.recovery_prepare(self.e,ident,'nas:fixture',None,True)
        self.assertEqual(len(commands),2);self.assertTrue(all(x.startswith('get ') for x in commands))
        self.assertEqual(b.file_digest(entry/'archive.rff'),before)
        self.assertTrue((Path(plan['stage'])/'etc/app.conf').is_file())
        self.assertFalse(any(b.rff_catalog(self.e).glob('.download-*')))

    def test_recovery_rejects_symlink_traversal(self):
        ident,entry=self.recovery_fixture(unsafe='payload/bin/escape')
        with contextlib.redirect_stdout(io.StringIO()),self.assertRaisesRegex(b.RFFError,'RECOVERY_NON_DIRECTORY_PARENT'):
            b.recovery_prepare(self.e,ident,self.storage,None,True)
        self.assertFalse(list(self.e.restores.iterdir()))

    def test_recovery_rejects_wrong_key_and_changed_archive(self):
        ident,entry=self.recovery_fixture('ab'*32)
        with contextlib.redirect_stdout(io.StringIO()),self.assertRaisesRegex(b.RFFError,'RFF_KEY_OR_INTEGRITY_FAILED'):
            b.recovery_prepare(self.e,ident,self.storage,'cd'*32,True)
        self.assertFalse(list(self.e.restores.iterdir()))
        with (entry/'archive.rff').open('ab') as out:out.write(b'changed')
        with contextlib.redirect_stdout(io.StringIO()),self.assertRaisesRegex(b.RFFError,'RECOVERY_ARCHIVE_HASH_MISMATCH'):
            b.recovery_prepare(self.e,ident,self.storage,'ab'*32,True)
        self.assertFalse(list(self.e.restores.iterdir()))

if __name__=='__main__':unittest.main()
