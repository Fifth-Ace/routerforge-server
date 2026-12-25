"""Prepared-stage deployment: actual file copies; Docker CLI contract via fake daemon."""
import contextlib
import io
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
import uuid
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import backup as b
import migration as m


class Deployment(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.base=Path(self.tmp.name).resolve();self.target=self.base/'target';self.target.mkdir()
        self.e=b.Engine(self.base/'engine');self.stage='a'*32;self.archive='b'*32
        stage=self.e.restores/'rff-recovery-fixture';stage.mkdir(mode=0o700)
        self.root=stage/'root';self.root.mkdir()
        for p in ('etc/systemd/system','home','srv/app','opt/routerforge-server','opt/existing','var/www/routerforge-acme','root','var/lib/docker/volumes/app_db/_data','var/lib/routerforge-server/backup-engine-capture/'+'c'*32):
            (self.root/p).mkdir(parents=True,exist_ok=True)
        for p in ('home','srv','opt/existing','var/www','root','var/lib/docker/volumes'):
            (self.target/p).mkdir(parents=True,exist_ok=True)
        (self.root/'etc/passwd').write_text('root:x:0:0:root:/root:/bin/bash\n')
        (self.root/'etc/group').write_text('root:x:0:\n')
        (self.root/'srv/app/compose.yml').write_text('services: {}\n')
        (self.root/'srv/app/file').write_text('restored\n');os.link(self.root/'srv/app/file',self.root/'srv/app/hard')
        (self.root/'srv/app/link').symlink_to('file')
        (self.root/'var/lib/docker/volumes/app_db/_data/db').write_bytes(b'database fixture')
        (self.root/'etc/systemd/system/custom.service').write_text('[Service]\n')
        self.inventory={'docker':{'containers':[{'name':'app-web-1','compose_project':'app','compose_files':'/srv/app/compose.yml'},{'name':'standalone','compose_project':'','compose_files':''}],'volumes':[{'name':'app_db','driver':'local','mountpoint':'/var/lib/docker/volumes/app_db/_data'}]}}
        manifest='var/lib/routerforge-server/backup-engine-capture/'+'c'*32+'/manifest.json'
        (self.root/manifest).write_text('{}');(self.root/manifest).with_name('system-inventory.json').write_text(json.dumps(self.inventory))
        recovery={'archive':self.archive,'archive_sha256':'d'*64,'source_os':{'ID':'ubuntu','VERSION_ID':'24.04'},'target_os':{'ID':'ubuntu','VERSION_ID':'26.04'},'stage':str(self.root),'live_apply':False}
        b.atomic_json(stage/'recovery.json',dict(recovery,manifest_path=manifest))
        b.atomic_json(b.run_path(self.e,self.stage),{'id':self.stage,'operation':'recovery-stage','profile':'server','snapshot':self.archive,'state':'success','created_epoch':1,'recovery':recovery})
    def plan(self):return b.deploy_plan(self.e,self.stage,self.target)
    def item(self,kind,name):return next(x for x in self.plan()['items'] if x['kind']==kind and x['name']==name)
    def test_plan_reuses_stage_and_preserves_target(self):
        p=self.plan();self.assertFalse(p['whole_system']);self.assertEqual(self.item('data','/srv/app')['state'],'ready')
        self.assertEqual(self.item('data','/opt/existing')['state'],'TARGET_EXISTS')
        self.assertEqual(self.item('compose','app')['depends'],[self.item('data','/srv/app')['id']])
        self.assertNotIn('Docker: standalone',p['not_migrated']);self.assertEqual(self.item('container','standalone')['state'],'DEPLOY_CONTAINER_METADATA_MISSING_OR_AMBIGUOUS');self.assertIn('systemd: custom.service',p['not_migrated'])
        self.assertFalse(any('routerforge' in x['name'] for x in p['items']))
        self.assertFalse((self.target/'srv/app').exists())
    def test_selection_binding_and_dependency(self):
        p=self.plan();data=self.item('data','/srv/app')['id'];compose=self.item('compose','app')['id']
        with self.assertRaisesRegex(b.Failure,'DEPLOY_DATA_SELECTION_REQUIRED'):b.deploy_selection(p,p['digest'],[compose])
        with self.assertRaisesRegex(b.Failure,'DEPLOY_PLAN_CHANGED'):b.deploy_selection(p,'0'*64,[data])
        self.assertEqual(len(b.deploy_selection(p,p['digest'],[data,compose])),2)
        (self.target/'srv/app').mkdir();self.assertNotEqual(p['digest'],self.plan()['digest'])
    def test_rejects_stage_escape(self):
        row=b.run_get(self.e,self.stage);row['recovery']['stage']='/';b.atomic_json(b.run_path(self.e,self.stage),row)
        with self.assertRaisesRegex(b.Failure,'DEPLOY_STAGE_MISSING'):self.plan()
    def test_source_and_target_symlinks_not_followed(self):
        (self.root/'srv/link').symlink_to('/etc');(self.target/'srv/app').symlink_to(self.target/'opt/existing')
        self.assertFalse(any(x['name']=='/srv/link' for x in self.plan()['items']))
        self.assertEqual(self.item('data','/srv/app')['state'],'TARGET_PATH_LINK')
    @unittest.skipUnless(shutil.which('rsync'),'rsync needed')
    def test_real_copy_hardlinks_and_no_overwrite(self):
        item=self.item('data','/srv/app');b.deploy_copy_item(self.root,item,self.target)
        dst=self.target/'srv/app';self.assertEqual((dst/'file').read_text(),'restored\n')
        self.assertEqual((dst/'file').stat().st_ino,(dst/'hard').stat().st_ino)
        self.assertEqual(os.readlink(dst/'link'),'file')
        (dst/'file').write_text('target edit')
        with self.assertRaisesRegex(b.Failure,'DEPLOY_TARGET_CHANGED'):b.deploy_copy_item(self.root,item,self.target)
        self.assertEqual((dst/'file').read_text(),'target edit');self.assertEqual((self.root/'srv/app/file').read_text(),'restored\n')
    def test_account_conflict(self):
        (self.root/'home/example').mkdir();(self.root/'etc/passwd').write_text('example:x:12345:12345::/home/example:/bin/bash\n');(self.root/'etc/group').write_text('example:x:12345:\n')
        p=b.deploy_plan(self.e,self.stage,self.target,lambda a:'ACCOUNT_UID_CONFLICT')
        self.assertEqual(next(x for x in p['items'] if x['name']=='/home/example')['state'],'ACCOUNT_UID_CONFLICT')
    @unittest.skipUnless(shutil.which('rsync'),'rsync needed')
    def test_home_keys_omitted(self):
        (self.root/'home/example/.ssh').mkdir(parents=True);(self.root/'home/example/.ssh/authorized_keys').write_text('old keys');(self.root/'home/example/data').write_text('data')
        item={'kind':'data','name':'/home/example','account':{'name':'example'}}
        b.deploy_copy_item(self.root,item,self.target,account_create=lambda account,call:None)
        self.assertFalse((self.target/'home/example/.ssh').exists());self.assertEqual((self.target/'home/example/data').read_text(),'data')
    @unittest.skipUnless(shutil.which('rsync'),'rsync needed')
    def test_sqlite_capture_applied_to_excluded_database(self):
        manifest=next(self.root.glob('var/lib/routerforge-server/backup-engine-capture/*/manifest.json'))
        manifest.write_text(json.dumps({'databases':[{'type':'sqlite','source':'/srv/app/application.db','file':'sqlite-000.db'},{'type':'postgresql','database':'sample','file':'postgresql-000.dump'}]}))
        with sqlite3.connect(manifest.parent/'sqlite-000.db') as db:db.execute('create table sample(value text)');db.execute("insert into sample values ('restored')")
        _,_,inventory=b.deploy_stage(self.e,self.stage)
        self.assertIn('postgresql: sample',self.plan()['not_migrated'])
        self.assertEqual(b.deploy_copy_item(self.root,self.item('data','/srv/app'),self.target,inventory=inventory),1)
        with sqlite3.connect(self.target/'srv/app/application.db') as db:self.assertEqual(db.execute('select value from sample').fetchall(),[('restored',)])
        self.assertFalse((self.root/'srv/app/application.db').exists())
    def config(self):return {'services':{'web':{'image':'nginx','volumes':[{'type':'volume','source':'db','target':'/data'}]}},'volumes':{'db':{'name':'app_db'}},'networks':{'default':{'name':'app_default'}}}
    def test_compose_policy_and_volume(self):
        roots=[self.target/'srv/app'];roots[0].mkdir()
        cfg=self.config();self.assertEqual(b.deploy_compose_validate(cfg,self.root,self.target,roots,self.inventory)['app_db'][0],'db')
        cfg['services']['web']['volumes'].append({'type':'bind','source':'/etc','target':'/host'})
        with self.assertRaisesRegex(b.Failure,'DEPLOY_COMPOSE_HOST_PATH_UNRESTORED'):b.deploy_compose_validate(cfg,self.root,self.target,roots,self.inventory)
        cfg=self.config();cfg['services']['web']['privileged']=True
        with self.assertRaisesRegex(b.Failure,'DEPLOY_COMPOSE_HOST_ACCESS_UNSUPPORTED'):b.deploy_compose_validate(cfg,self.root,self.target,roots,self.inventory)
    @unittest.skipUnless(shutil.which('rsync'),'rsync needed')
    def test_compose_volume_restored_before_start(self):
        item=self.item('compose','app');b.deploy_copy_item(self.root,self.item('data','/srv/app'),self.target)
        commands=[];volume=self.target/'var/lib/docker/volumes/app_db/_data'
        def call(argv,**kw):
            commands.append(argv)
            if argv[0]!='docker':return b.deploy_command(argv,**kw)
            if argv[1:3]==['ps','-aq']:return ''
            if argv[1:3]==['volume','ls']:return ''
            if argv[1:3]==['volume','create']:volume.mkdir(parents=True);return 'app_db\n'
            if argv[1:3]==['volume','inspect']:return '/var/lib/docker/volumes/app_db/_data\n'
            if 'config' in argv:return json.dumps(self.config())
            if 'up' in argv:self.assertEqual((volume/'db').read_bytes(),b'database fixture');return None
            if 'ps' in argv:return 'running-container\n'
            self.fail(str(argv))
        result=b.deploy_compose(self.root,item,self.inventory,[self.target/'srv/app'],self.target,call)
        self.assertEqual(result,{'running':1,'volumes':1});self.assertTrue(any('up' in a for a in commands))
    @unittest.skipUnless(shutil.which('rsync'),'rsync needed')
    def test_execute_data_and_persist_without_nas(self):
        p=self.plan();item=self.item('data','/srv/app');ident='e'*32
        data={'id':ident,'operation':'recovery-deploy','profile':'deployment','state':'running','snapshot':self.stage,'deploy_digest':p['digest'],'deploy_items':[item['id']],'created_epoch':2}
        b.atomic_json(b.run_path(self.e,ident),data)
        def call(argv,**kw):
            if argv[0]=='systemctl':return 'active\n'
            return b.deploy_command(argv,**kw)
        with contextlib.redirect_stdout(io.StringIO()),patch.object(b,'deploy_dependencies',return_value=None):b.deploy_execute(self.e,data,self.target,call)
        row=b.run_get(self.e,ident);self.assertEqual(row['deployment']['selected_items_verified'],1);self.assertFalse(row['deployment']['whole_system'])
        self.assertEqual((self.target/'srv/app/file').read_text(),'restored\n')

    def test_target_gate_spans_queue_and_worker(self):
        self.addCleanup(os.umask,os.umask(0o077))
        lock_root=b.private_dir(self.e.root.parent/'migration')
        p=self.plan();item=self.item('data','/srv/app')
        request=dict(action='recovery-deploy-start',stage=self.stage,digest=p['digest'],items=[item['id']])
        with patch.object(m,'ROOT',lock_root),patch.object(m,'API_RUN',lock_root/'run'),patch.object(b,'deploy_plan') as plan:
            with m.recovery_target_lock(lock_root):
                self.assertFalse(m.api_status()['active'])
                with self.assertRaisesRegex(b.Failure,'BACKUP_ENGINE_BUSY'):
                    b.rpc(self.e,request)
                with self.assertRaisesRegex(b.Failure,'MIGRATION_BUSY'):
                    b.rpc(self.e,{'action':'migration-prepare','host':'source.example'})
            b.atomic_json(lock_root/'current.json',dict(phase='recovering',fenced=True))
            with self.assertRaisesRegex(b.Failure,'BACKUP_ENGINE_BUSY'):
                b.rpc(self.e,request)
            (lock_root/'current.json').unlink()
            b.atomic_json(lock_root/'api.json',dict(op='prepare',running=True,started=time.time(),run='a'*32))
            with self.assertRaisesRegex(b.Failure,'BACKUP_ENGINE_BUSY'):
                b.rpc(self.e,request)
            (lock_root/'api.json').unlink()
            plan.assert_not_called()
        with patch.object(b,'deploy_plan',return_value=p),patch.object(b.subprocess,'run'):
            job=b.rpc(self.e,request)
        with patch.object(m,'ROOT',lock_root),patch.object(m,'API_RUN',lock_root/'run'),patch.object(b,'Engine',return_value=self.e):
            with self.assertRaisesRegex(b.Failure,'MIGRATION_BUSY'):
                b.rpc(self.e,{'action':'migration-prepare','host':'source.example'})
            self.assertFalse((lock_root/'api.json').exists())
            with self.assertRaisesRegex(ValueError,'MIGRATION_BUSY'):
                m.main('en',choice='1')

        def verify_worker_lock(engine, data):
            with self.assertRaises(BlockingIOError):
                with m.recovery_target_lock(lock_root):pass
            self.assertEqual(data['id'],job['id'])

        with patch.object(b,'deploy_execute',side_effect=verify_worker_lock):
            b.execute(self.e,job['id'])
        self.assertEqual(b.run_get(self.e,job['id'])['state'],'success')

    @unittest.skipUnless(os.geteuid()==0 and Path('/run/systemd/system').is_dir() and shutil.which('rsync'),
                         'root systemd and rsync fixture required')
    def test_interrupted_worker_reuses_committed_file_copy(self):
        item=self.item('data','/srv/app')
        b.deploy_copy_item(self.root,item,self.target)
        ident=uuid.uuid4().hex;unit=b.unit_name(ident)
        data=dict(id=ident,operation='recovery-deploy',snapshot=self.stage,state='running',
                  created_epoch=time.time()-60,deployment={'items':[
                      dict(id=item['id'],kind='data',state='success'),
                      dict(id='pending-health',kind='unit-activate',state='success',active=True),
                      dict(id='verified-health',kind='unit-activate',state='success',active=True,health_verified=True),
                  ]})
        b.atomic_json(b.run_path(self.e,ident),data)
        subprocess.run(['systemd-run','--quiet','--unit='+unit,'--property=Type=exec','/usr/bin/sleep','120'],check=True)
        self.addCleanup(subprocess.run,['systemctl','stop',unit],check=False,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        self.assertEqual(b.deploy_completed(self.e,self.stage),set())
        self.assertEqual(self.item('merge','/srv/app')['state'],'ready')
        subprocess.run(['systemctl','stop',unit],check=True)
        published=self.target/'srv/app/file'
        inode=published.stat().st_ino
        self.assertEqual(b.run_status(self.e,ident)['state'],'interrupted')
        self.assertEqual(b.deploy_completed(self.e,self.stage),{item['id'],'verified-health'})
        self.assertEqual(self.item('data','/srv/app')['state'],'restored')
        self.assertEqual(published.stat().st_ino,inode)
        with self.e.lock():b.lifecycle_idle(self.e)
        record=b.run_get(self.e,ident)
        self.assertEqual(record['state'],'interrupted')
        self.assertIn('interrupted_at',record)
        self.assertNotIn('finished',record)
        with patch.object(b,'unit_active',side_effect=AssertionError('interruption already recorded')):
            self.assertEqual(self.item('data','/srv/app')['state'],'restored')

    @unittest.skipUnless(hasattr(b,'rpc'),'full engine integration runs in Linux CI')
    def test_worker_rpc_existing_stage_and_no_cancel(self):
        p=self.plan();item=self.item('data','/srv/app')
        with patch.object(b,'deploy_plan',return_value=p),patch.object(b.subprocess,'run'):
            self.assertEqual(b.rpc(self.e,{'action':'recovery-deploy-plan','stage':self.stage}),p)
            row=b.rpc(self.e,{'action':'recovery-deploy-start','stage':self.stage,'digest':p['digest'],'items':[item['id']]})
        self.assertEqual(row['operation'],'recovery-deploy');self.assertEqual(row['snapshot'],self.stage);self.assertEqual(row['state'],'queued')
        with self.assertRaisesRegex(b.Failure,'DEPLOY_NOT_CANCELLABLE'):b.cancel(self.e,row['id'])
        with patch.object(b,'deploy_execute') as apply:b.execute(self.e,row['id'])
        apply.assert_called_once();self.assertEqual(b.run_get(self.e,row['id'])['state'],'success')

if __name__=='__main__':unittest.main()
