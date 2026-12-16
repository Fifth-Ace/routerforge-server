import json
import contextlib
import os
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch
import shutil
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import backup as b

class TaskTest(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.base=Path(tmp.name).resolve(); self.e=b.Engine(self.base/'engine',restic='/usr/bin/restic')
        self.repo=self.base/'repo';self.repo.mkdir();self.src=self.base/'src';self.src.mkdir()
        self.ex=patch.object(b,'EXCLUDED',());self.ex.start();self.addCleanup(self.ex.stop)
        with patch.object(self.e,'run'):
            self.e.add('local',str(self.repo),None,'fixture-password',True)
    def task(self,**kw):
        return b.task_save(self.e,dict(id='app',profile='local',mode='applications',paths=[str(self.src)],**kw))
    def test_sftp_and_s3(self):
        self.assertEqual(b.remote_repository('sftp','sftp:storage:/repo/test'),'sftp:storage:/repo/test')
        for bad in ['sftp:-oProxyCommand:/repo','sftp:host:/a/../b','sftp:host:/','sftp:host:/a//b','sftp:host:/a b']:
            with self.assertRaises(b.Failure): b.remote_repository('sftp',bad)
        for bad in ['s3:http://host/bucket','s3:https://user:pass@host/bucket','s3:https://host/bucket?token=abc','s3:https://host/../bucket']:
            with self.assertRaises(b.Failure): b.remote_repository('s3',bad)
        self.assertEqual(b.remote_repository('s3','s3:https://s3.example.test:443/bucket/path'),'s3:https://s3.example.test:443/bucket/path')
    def test_credentials_and_remote_args(self):
        pw=self.base/'secret.json';b.atomic_json(pw,{'AWS_ACCESS_KEY_ID':'fixture','AWS_SECRET_ACCESS_KEY':'fixture-secret'})
        def fixture(cmd,**kw):
            env=kw['env'];self.assertNotIn('fixture-secret',' '.join(cmd));self.assertNotIn('RESTIC_PASSWORD',env);self.assertNotIn('AWS_PROFILE',env)
            if 's3:' in cmd[2]: self.assertEqual(env['AWS_SECRET_ACCESS_KEY'],'fixture-secret')
            else: self.assertIn('sftp.args=-oBatchMode=yes -oStrictHostKeyChecking=yes',cmd)
            return subprocess.CompletedProcess(cmd,0,'[]')
        with patch.dict(os.environ,{'RESTIC_PASSWORD':'bad','AWS_PROFILE':'bad'}),patch.object(b.subprocess,'run',side_effect=fixture):
            s=self.e.add('object','s3:https://s3.example.test/bucket',None,'repo-pass',False,'s3',pw)
            self.e.add('nas','sftp:storage:/repo',None,'repo-pass',False,'sftp')
        self.assertNotIn('AWS_SECRET_ACCESS_KEY',json.dumps(self.e.list_profiles()));self.assertEqual((self.e.profile_path('object')/'credentials.json').stat().st_mode & 0o777,0o600)
        self.assertIn(str(self.repo),self.e.plan('files',[str(self.src)])['excludes']);self.assertNotIn(s['repository'],self.e.plan('files',[str(self.src)])['excludes'])
        pw.chmod(0o644)
        with self.assertRaises(b.Failure): b.credentials(pw)
    def test_task_validation_and_namespace(self):
        t=self.task(schedule='hourly'); t2=self.task(schedule='daily');self.assertEqual(t['identity'],t2['identity'])
        t3=self.task(sqlite=[],postgresql=['sample']);self.assertNotEqual(t['identity'],t3['identity'])
        for opts in [{'retention':{'daily':3}},{'retention':{'last':True}},{'postgresql':['x=evil']},{'schedule':'*/5 * * * *'},{'sqlite':[str(self.repo)]}]:
            with self.assertRaises(b.Failure): self.task(**opts)
    def test_sqlite_wal_and_staging(self):
        db=self.src/'live.db'; out=self.base/'copy.db'
        with contextlib.closing(sqlite3.connect(db)) as conn:
            conn.execute('PRAGMA journal_mode=WAL'); conn.execute('CREATE TABLE t(v TEXT)');conn.execute('INSERT INTO t VALUES (?)',('committed',));conn.commit()
            self.assertTrue(Path(str(db)+'-wal').is_file());b.sqlite_copy(str(db),out)
            with contextlib.closing(sqlite3.connect(out)) as cp: self.assertEqual(cp.execute('SELECT v FROM t').fetchall(),[('committed',)])
            t=self.task(sqlite=[str(db)])
            def check(spec,mode,paths,plan,tag):
                stage=Path(plan['sources'][-1]);self.assertTrue((stage/'sqlite-000.db').exists());self.assertIn(str(db)+'-wal',plan['excludes']);self.assertIn(str(self.e.root),plan['excludes']);self.assertEqual(tag,'rfs-task-'+t['identity']);return 'a'*64
            with patch.object(self.e,'backup',side_effect=check): self.assertEqual(b.task_backup(self.e,t),'a'*64)
            self.assertFalse((self.e.capture/t['identity']).exists())
    def test_capture_failure(self):
        db=self.src/'invalid.db';db.write_bytes(b'not a sqlite database');t=self.task(sqlite=[str(db)])
        with patch.object(self.e,'backup') as run:
            with self.assertRaises(sqlite3.Error): b.task_backup(self.e,t)
            run.assert_not_called()
        self.assertFalse((self.e.capture/t['identity']).exists())
    def test_dump_commands(self):
        calls=[]
        def dump(cmd,**kwargs):
            calls.append(cmd);kwargs['stdout'].write(b'fixture');return subprocess.CompletedProcess(cmd,0)
        with patch.object(b.subprocess,'run',side_effect=dump),patch.object(b.shutil,'which',return_value='/usr/bin/mysqldump'):
            b.dump_database('postgresql','app',self.base/'pg');b.dump_database('mysql','app',self.base/'my')
        self.assertIn('--no-password',calls[0]);self.assertIn('--single-transaction',calls[1]);self.assertEqual(calls[0][-1],'app')
    def test_retention_preview_and_scope(self):
        t=self.task(retention={'last':2,'daily':7})
        with patch.object(self.e,'run') as r:
            b.retention(self.e,t); args=r.call_args.args[1:];self.assertIn('--dry-run',args);self.assertIn('rfs-task-'+t['identity'],args);self.assertIn('--host',args);self.assertNotIn('--prune',args)
            b.retention(self.e,t,True);self.assertNotIn('--dry-run',r.call_args.args[1:])
    def test_partial_snapshot_not_retained(self):
        t=self.task()
        with patch.object(self.e,'run',side_effect=b.Failure('RESTIC_EXIT_3')) as r:
            with self.assertRaises(b.Failure): b.task_backup(self.e,t)
            self.assertEqual(r.call_count,1);self.assertNotIn('rfs-task-'+t['identity'],r.call_args.args)
    def test_success_tag_rechecks_snapshot_id(self):
        t=self.task()
        original='a'*64; tagged='b'*64
        responses=[subprocess.CompletedProcess([],0,''),subprocess.CompletedProcess([],0,json.dumps([{'id':original}])),subprocess.CompletedProcess([],0,''),subprocess.CompletedProcess([],0,json.dumps([{'id':tagged,'tags':['rfs-task-'+t['identity']]}]))]
        with patch.object(self.e,'run',side_effect=responses) as r:
            self.assertEqual(b.task_backup(self.e,t),tagged);self.assertEqual(r.call_args_list[2].args[1:],('tag','--add','rfs-task-'+t['identity'],original))
    def test_worker_launch_and_execute(self):
        t=self.task()
        with patch.object(b.subprocess,'run') as command:
            r=b.start(self.e,'backup','app');argv=command.call_args.args[0];self.assertIn('execute',argv);self.assertEqual(argv[-1],r['id']);self.assertNotIn(str(self.src),' '.join(argv))
            with self.assertRaisesRegex(b.Failure,'BACKUP_ENGINE_BUSY'): b.start(self.e,'backup','app')
        with patch.object(b,'task_backup',return_value='b'*64): b.execute(self.e,r['id'])
        result=b.run_status(self.e,r['id']);self.assertEqual(result['state'],'success');self.assertEqual(result['result_snapshot'],'b'*64)
    def test_worker_failure_and_cancel(self):
        self.task()
        with patch.object(b.subprocess,'run'):
            r=b.start(self.e,'backup','app')
        with patch.object(b,'task_backup',side_effect=b.Failure('TEST_FAIL')):
            with self.assertRaises(b.Failure): b.execute(self.e,r['id'])
        self.assertEqual(b.run_get(self.e,r['id'])['state'],'failed')
        with patch.object(b.subprocess,'run'),patch.object(b,'unit_active',return_value=True):
            r=b.start(self.e,'backup','app');self.assertEqual(b.cancel(self.e,r['id'])['state'],'cancelled')
    def test_schedule(self):
        t=self.task(schedule='hourly');t['schedule_since']=time.time()-3601;b.atomic_json(b.task_path(self.e,'app'),t)
        with patch.object(b,'start',return_value={'state':'queued'}) as r:
            self.assertEqual(b.tick(self.e)['state'],'queued');r.assert_called_once_with(self.e,'backup','app',scheduled=True)
        t['schedule_since']=time.time();b.atomic_json(b.task_path(self.e,'app'),t);self.assertEqual(b.tick(self.e)['state'],'idle')
    def test_rpc_boundary(self):
        self.task();self.assertEqual(b.rpc(self.e,{'action':'capabilities'})['schema'],1);self.assertEqual(len(b.rpc(self.e,{'action':'tasks'})),1)
        for bad in [{'action':'exec','cmd':'id'},{'action':'start','task':'app','path':'/etc'},{'action':'run','id':'../file'},{'action':'restore','profile':'local','snapshot':'latest'}]:
            with self.assertRaises(b.Failure): b.rpc(self.e,bad)
    def test_rpc_configuration(self):
        self.assertEqual(b.rpc(self.e,{'action':'capabilities'})['configuration'],1)
        repo=self.base/'remote';repo.mkdir()
        spec={'id':'new','backend':'local','repository':str(repo),'mount':None,'password':'fixture-password','initialize':True,'credentials':None}
        with patch.object(self.e,'run'):
            result=b.rpc(self.e,{'action':'profile-add','spec':spec})
        self.assertEqual(result['id'],'new');self.assertNotIn('password',result)
        self.assertNotIn('password',json.dumps(b.rpc(self.e,{'action':'profiles'})))
        raw={'id':'app','profile':'new','mode':'files','paths':[str(self.src)],'schedule':'daily','retention':{'last':2}}
        saved=b.rpc(self.e,{'action':'task-save','spec':raw});self.assertEqual(saved['schedule'],'daily')
        with patch.object(self.e,'run',return_value=subprocess.CompletedProcess([],0,'keep 2')) as run:
            self.assertEqual(b.rpc(self.e,{'action':'retention-preview','task':'app'}),{'preview':'keep 2','applied':False})
            self.assertIn('--dry-run',run.call_args.args);self.assertTrue(run.call_args.kwargs['capture'])
        with patch.object(b,'scheduler') as enable,patch.object(b,'scheduler_status',return_value={'active':True,'enabled':True,'installed':True}):
            self.assertTrue(b.rpc(self.e,{'action':'scheduler-set','enabled':True})['active']);enable.assert_called_once_with(True)
        for bad in [{'action':'profile-add','spec':dict(spec,command='id')},{'action':'profile-add','spec':dict(spec,password='abc\n')},{'action':'scheduler-set','enabled':'false'},{'action':'retention-apply','task':'app'},{'action':'task-save','spec':dict(raw,command='id')}]:
            with self.assertRaises(b.Failure): b.rpc(self.e,bad)

    def test_rpc_s3_secret_not_returned(self):
        spec={'id':'cloud','backend':'s3','repository':'s3:https://storage.example/bucket','mount':None,'password':'fixture-password','initialize':False,'credentials':{'AWS_ACCESS_KEY_ID':'key','AWS_SECRET_ACCESS_KEY':'fixture-secret'}}
        with patch.object(self.e,'run'):
            result=b.rpc(self.e,{'action':'profile-add','spec':spec})
        self.assertNotIn('fixture-secret',json.dumps(result));self.assertNotIn('fixture-secret',json.dumps(b.rpc(self.e,{'action':'profiles'})))
        self.assertEqual((self.e.profile_path('cloud')/'credentials.json').stat().st_mode & 0o777,0o600)
        self.assertEqual(list(self.e.root.glob('.credentials-*')),[])

    def test_docker_inventory(self):
        replies=[subprocess.CompletedProcess([],0,'app\timage:1\tUp\tproject\t/srv/compose.yml\n'),subprocess.CompletedProcess([],0,'data\n'),subprocess.CompletedProcess([],0,'data\tlocal\t/var/lib/docker/volumes/data/_data\n')]
        network = {'Name':'project_default','Id':'net1','Driver':'bridge',
                   'IPAM':{'Driver':'default','Config':[{'Subnet':'172.22.0.0/16'}]}}
        replies.extend([subprocess.CompletedProcess([],0,'net1\n'),
                        subprocess.CompletedProcess([],0,json.dumps(network)+'\n')])
        with patch.object(b.Path,'exists',return_value=True),patch.object(b.shutil,'which',return_value='/usr/bin/docker'),patch.object(b.subprocess,'run',side_effect=replies) as run:
            data=b.docker_inventory();self.assertEqual(data['containers'][0]['compose_project'],'project');self.assertEqual(data['volumes'][0]['name'],'data');self.assertTrue(data['volume_inspection_ok']);self.assertEqual(run.call_args_list[0].args[0][1:3],['--host','unix:///var/run/docker.sock'])
        self.assertEqual(run.call_args_list[3].args[0][3:],['network','ls','-q'])
        self.assertEqual(run.call_args_list[4].args[0][3:],['network','inspect','--format','{{json .}}','net1'])
        self.assertEqual(data['networks'][0]['Name'],'project_default')
        self.assertEqual(data['networks'][0]['IPAM']['Config'][0]['Subnet'],'172.22.0.0/16')

    def test_system_plan_metadata(self):
        t=b.task_save(self.e,{'id':'system','profile':'local','mode':'system'})
        with patch.object(b,'system_inventory',return_value={'host':'fixture'}),patch.object(self.e,'backup') as run:
            def check(spec,mode,paths,plan,tag):
                self.assertEqual(plan['sources'][0],'/');self.assertTrue((Path(plan['sources'][-1])/'system-inventory.json').is_file());self.assertIn(str(self.e.root),plan['excludes']);return 'c'*64
            run.side_effect=check;self.assertEqual(b.task_backup(self.e,t),'c'*64)
    @unittest.skipUnless(shutil.which('restic'),'Restic required for real integration')
    def test_real_task_restore(self):
        self.e=b.Engine(self.base/'real-engine'); repo=self.base/'real-repo';repo.mkdir()
        spec=b.rpc(self.e,{'action':'profile-add','spec':{'id':'real','backend':'local','repository':str(repo),'mount':None,'password':'fixture-password','initialize':True,'credentials':None}})
        db=self.src/'live.db'
        with contextlib.closing(sqlite3.connect(db)) as conn:
            conn.execute('PRAGMA journal_mode=WAL');conn.execute('CREATE TABLE t(v TEXT)');conn.execute("INSERT INTO t VALUES ('first')");conn.commit()
            t=b.rpc(self.e,{'action':'task-save','spec':{'id':'app','profile':'real','mode':'applications','paths':[str(self.src)],'sqlite':[str(db)],'retention':{'last':1}}})
            first=b.task_backup(self.e,t);conn.execute("INSERT INTO t VALUES ('second')");conn.commit();second=b.task_backup(self.e,t);self.assertNotEqual(first,second)
            self.e.check(spec);target=Path(self.e.restore(spec,first));stage=target/(self.e.capture/t['identity']).relative_to('/')
            with contextlib.closing(sqlite3.connect(stage/'sqlite-000.db')) as copy: self.assertEqual(copy.execute('SELECT v FROM t').fetchall(),[('first',)])
            self.assertFalse((target/db.relative_to('/')).exists());self.assertFalse(b.rpc(self.e,{'action':'retention-preview','task':'app'})['applied']);self.assertEqual(len(json.loads(self.e.run(spec,'snapshots','--json',capture=True).stdout)),2)

if __name__=='__main__': unittest.main()
