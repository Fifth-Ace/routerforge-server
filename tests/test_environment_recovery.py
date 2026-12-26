"""Environment recovery contracts. Real logical SQL import in the isolated CI job."""
import contextlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
import uuid
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import backup as b
import test_recovery_deploy as previous

class Environment(unittest.TestCase):
    def setUp(self):
        previous.Deployment.setUp(self)
        self.manifest=next(self.root.glob('var/lib/routerforge-server/backup-engine-capture/*/manifest.json'))
        self.invfile=self.manifest.with_name('system-inventory.json')
        self.inv=json.loads(self.invfile.read_text())
    def write_inventory(self):self.invfile.write_text(json.dumps(self.inv))
    def plan(self):return b.deploy_plan(self.e,self.stage,self.target)
    def status(self,root,packages):
        p=root/'var/lib/dpkg/status';p.parent.mkdir(parents=True,exist_ok=True)
        p.write_text('\n\n'.join('Package: '+name+'\nStatus: install ok installed\nPriority: '+priority+'\nVersion: '+version for name,priority,version in packages)+'\n')
    def test_application_packages_not_base_os(self):
        self.status(self.root,[('jq','optional','1.7'),('nginx','optional','1.22'),('linux-image-generic','optional','6.8'),('openssh-server','optional','1'),('bash','required','5')])
        self.status(self.target,[('nginx','optional','1.30')]);self.inv['commands']={'manual_packages':{'ok':True,'output':'jq\nnginx\nlinux-image-generic\nopenssh-server\nbash\n'}};self.write_inventory()
        rows=[x for x in self.plan()['items'] if x['kind']=='package'];self.assertEqual([(x['name'],x['source_version']) for x in rows],[('jq','1.7')]);self.assertEqual(rows[0]['state'],'ready')
    def test_apt_refuses_existing_package_upgrade_or_removal(self):
        for preview in ('Inst libc6 [2.39] (2.40 Ubuntu)', 'Remv existing [1]', 'Purg existing [1]', 'Inst openssh-server (1 Ubuntu)'):
            calls=[]
            def call(a,**kw):calls.append(a);return preview if '-s' in a else None
            with self.assertRaisesRegex(b.Failure,'DEPLOY_APT_WOULD_'):b.env_apt_apply(['jq'],call)
            self.assertFalse(any('-y' in a for a in calls))
    def test_apt_uses_target_repo_and_verifies(self):
        calls=[]
        def call(a,**kw):
            calls.append(a)
            if '-s' in a:return 'Inst jq (1.7 Ubuntu)\nInst libudev1:amd64 (255 Ubuntu)\nConf jq (1.7 Ubuntu)\n'
            if a[0]=='dpkg-query':return 'install ok installed'
        b.env_apt_apply(['jq'],call)
        install=next(a for a in calls if '-y' in a);self.assertIn('--no-remove',install);self.assertIn('--no-upgrade',install);self.assertIn('jq',install)
    def test_apt_replaces_only_the_confirmed_tool(self):
        for extra in ('','Remv openssh-server [1]\n'):
            calls=[]
            def call(argv,**kwargs):
                calls.append(argv)
                if '-s' in argv:return 'Remv mtr-tiny [1]\nInst mtr (2 Ubuntu)\n'+extra
                if argv[0]=='dpkg-query':
                    return 'ii \tmtr-tiny\t optional\n' if 'db:Status-Abbrev' in argv[2] else 'install ok installed'
            if extra:
                with self.assertRaisesRegex(b.Failure,'openssh-server'):b.env_apt_apply(['mtr'],call)
                self.assertFalse(any('-y' in argv for argv in calls))
            else:
                b.env_apt_apply(['mtr'],call)
                install=next(argv for argv in calls if '-y' in argv)
                self.assertEqual(install[-2:],['mtr','mtr-tiny-'])
                self.assertNotIn('--no-remove',install)
    def test_sql_items_only_logical_dumps(self):
        self.manifest.write_text(json.dumps({'databases':[{'type':'postgresql','database':'appdb','file':'postgresql-000.dump'},{'type':'mysql','database':'app_sql','file':'mysql-001.sql'},{'type':'mysql','database':'mysql','file':'mysql-002.sql'},{'type':'postgresql','database':'missing','file':'postgresql-003.dump'}]}))
        for name in ('postgresql-000.dump','mysql-001.sql','mysql-002.sql'):(self.manifest.parent/name).write_bytes(b'dump')
        p=self.plan();rows=[x for x in p['items'] if x['kind'] in ('postgresql','mysql')];self.assertEqual([(x['kind'],x['name']) for x in rows],[('postgresql','appdb'),('mysql','app_sql')]);self.assertIn('postgresql: missing',p['not_migrated']);self.assertTrue(any(x.startswith('mysql: mysql') for x in p['not_migrated']))
    def test_native_data_and_unit_dependency(self):
        app=self.root/'usr/local/x-ui';app.mkdir(parents=True);exe=app/'x-ui';exe.write_text('#!/bin/sh\nexit 0\n');exe.chmod(0o755)
        (self.target/'usr/local').mkdir(parents=True);(self.target/'etc/systemd/system').mkdir(parents=True)
        (self.root/'etc/x-ui').mkdir();(self.root/'etc/x-ui/config.json').write_text('{}');(self.root/'etc/systemd/system/x-ui.service').write_text('[Unit]\nDescription=X UI\n[Service]\nExecStart=/usr/local/x-ui/x-ui\n[Install]\nWantedBy=multi-user.target\n')
        (self.root/'etc/systemd/system/ssh.service').write_text('[Service]\nExecStart=/usr/local/x-ui/x-ui\n')
        self.inv['commands']={'units':{'ok':True,'output':'x-ui.service enabled enabled\n'}};self.write_inventory()
        p=self.plan();unit=next(x for x in p['items'] if x['kind']=='unit');self.assertEqual(unit['name'],'x-ui.service');self.assertTrue(unit['enabled']);self.assertEqual(set(unit['depends']),{x['id'] for x in p['items'] if x['name'] in ('/usr/local/x-ui','/etc/x-ui')});self.assertIn('systemd: ssh.service',p['not_migrated'])
        with self.assertRaisesRegex(b.Failure,'DEPLOY_DATA_SELECTION_REQUIRED'):b.deploy_selection(p,p['digest'],[unit['id']])
    def test_unit_publish_verify_and_rollback(self):
        src=self.root/'etc/systemd/system/fixture.service';src.write_text('[Service]\nExecStart=/srv/app/file\n')
        (self.target/'etc/systemd/system').mkdir(parents=True);exe=self.target/'srv/app/file';exe.parent.mkdir();exe.write_text('fixture');exe.chmod(0o755)
        item={'kind':'unit','name':'fixture.service','executable':'/srv/app/file','enabled':True};calls=[]
        def call(a,**kw):
            calls.append(a)
            if '--property=LoadState' in a:return 'not-found\n'
            if 'show' in a:return 'ActiveState=failed\n'
        with self.assertRaisesRegex(b.Failure,'DEPLOY_UNIT_NOT_ACTIVE'):b.env_restore_unit(self.root,item,self.target,call)
        self.assertFalse((self.target/'etc/systemd/system/fixture.service').exists());self.assertTrue(any('stop' in a for a in calls));self.assertTrue(exe.exists())
        def good(a,**kw):
            if '--property=LoadState' in a:return 'not-found\n'
            if 'show' in a:
                return 'ActiveState=inactive\nType=oneshot\nConditionResult=yes\nResult=success\nExecMainStatus=0\nExecMainStartTimestampMonotonic=120\n'
        self.assertTrue(b.env_restore_unit(self.root,item,self.target,good)['active']);self.assertEqual((self.target/'etc/systemd/system/fixture.service').read_bytes(),src.read_bytes())
    def test_db_existing_not_overwritten(self):
        (self.manifest.parent/'postgresql-000.dump').write_bytes(b'dump');self.manifest.write_text(json.dumps({'databases':[{'type':'postgresql','database':'app','file':'postgresql-000.dump'}]}));_,_,inv=b.deploy_stage(self.e,self.stage)
        item=next(x for x in self.plan()['items'] if x['kind']=='postgresql');calls=[]
        def dbcall(a,**kw):calls.append(a);return '1\n'
        with self.assertRaisesRegex(b.Failure,'DEPLOY_DATABASE_EXISTS'):b.env_database_restore(self.root,item,inv,lambda *a,**kw:None,dbcall)
        self.assertEqual(len(calls),1)
    def test_pg_import_uses_non_admin_login_and_locks_it(self):
        (self.manifest.parent/'postgresql-000.dump').write_bytes(b'fixture');self.manifest.write_text(json.dumps({'databases':[{'type':'postgresql','database':'app','file':'postgresql-000.dump'}]}));_,_,inv=b.deploy_stage(self.e,self.stage);item=next(x for x in self.plan()['items'] if x['kind']=='postgresql');calls=[]
        def dbcall(a,**kw):
            calls.append((a,kw))
            if a[0]=='pg_restore':self.assertIn('fixture',kw['data'].read().decode());self.assertIn('PGPASSWORD',kw['env']);self.assertNotIn(kw['env']['PGPASSWORD'],' '.join(a));self.assertIn('--no-owner',a)
            if kw.get('capture'):return '1\n' if 'count(*)' in a[-1] else ''
        report=b.env_database_restore(self.root,item,inv,lambda *a,**kw:None,dbcall);self.assertFalse(report['credentials_restored']);self.assertEqual(report['tables'],1);self.assertTrue(any('NOLOGIN PASSWORD NULL' in a[-1] for a,kw in calls));self.assertTrue(any(kw.get('sensitive') for a,kw in calls))

@unittest.skipUnless(os.environ.get('RFS_REQUIRE_SQL')=='1','real SQL servers run in separate Linux CI job')
class RealDatabase(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.root=Path(self.temp.name).resolve();self.name='rfs_test_'+uuid.uuid4().hex[:12];self.inv={'_deploy_capture':{'base':'/','databases':[]}}
        # deploy_inside rejects //, so put dumps under a normal captured dir.
        (self.root/'capture').mkdir();self.inv['_deploy_capture']['base']='/capture'
    def command(self,a,**kw):return b.env_db_command(a,**kw)
    def test_postgresql_actual_logical_roundtrip(self):
        admin=['runuser','-u','postgres','--'];db=self.name;psql=[*admin,'psql','-X','-v','ON_ERROR_STOP=1','-At','--dbname='+db]
        self.command([*admin,'createdb',db]);self.addCleanup(lambda:subprocess.run([*admin,'dropdb','--if-exists',db],check=False))
        self.command([*psql,'-c',"CREATE TABLE sample(value text); INSERT INTO sample VALUES ('restored');"])
        dest=self.root/'capture/postgresql-000.dump'
        with dest.open('wb') as f:subprocess.run([*admin,'pg_dump','--format=custom','--dbname='+db],stdout=f,check=True)
        self.command([*admin,'dropdb',db]);row=b.env_database_restore(self.root,{'kind':'postgresql','name':db,'file':dest.name,'package':'postgresql'},self.inv)
        role=row['owner'];self.addCleanup(lambda:subprocess.run([*admin,'psql','-X','--dbname=postgres','-c','DROP ROLE IF EXISTS '+role],check=False));self.addCleanup(lambda:subprocess.run([*admin,'dropdb','--if-exists',db],check=False))
        self.assertEqual(self.command([*psql,'-c','SELECT value FROM sample'],capture=True).strip(),'restored');self.assertEqual(row['tables'],1)
        self.assertEqual(self.command([*admin,'psql','-X','-At','--dbname=postgres','-c',"SELECT rolcanlogin FROM pg_roles WHERE rolname='"+role+"'"],capture=True).strip(),'f')
    def test_mariadb_actual_logical_roundtrip(self):
        db=self.name;cli=['mysql','--no-defaults','--protocol=socket','--user=root','--batch','--skip-column-names'];
        self.command([*cli,'-e','CREATE DATABASE `'+db+'`; CREATE TABLE `'+db+'`.sample(value text); INSERT INTO `'+db+"`.sample VALUES ('restored');"]);self.addCleanup(lambda:subprocess.run([*cli,'-e','DROP DATABASE IF EXISTS `'+db+'`'],check=False))
        dest=self.root/'capture/mysql-000.sql';dump=shutil.which('mariadb-dump') or shutil.which('mysqldump');self.assertTrue(dump)
        with dest.open('wb') as f:subprocess.run([dump,'--no-defaults','--user=root','--single-transaction','--quick','--routines','--events','--triggers','--databases',db],stdout=f,check=True)
        self.command([*cli,'-e','DROP DATABASE `'+db+'`']);row=b.env_database_restore(self.root,{'kind':'mysql','name':db,'file':dest.name,'package':'mariadb-server'},self.inv);owner=row['owner'];self.addCleanup(lambda:subprocess.run([*cli,'-e',"DROP USER IF EXISTS '"+owner+"'@'localhost'"],check=False));self.addCleanup(lambda:subprocess.run([*cli,'-e','DROP DATABASE IF EXISTS `'+db+'`'],check=False))
        self.assertEqual(self.command([*cli,'-e','SELECT value FROM `'+db+'`.sample'],capture=True).strip(),'restored');self.assertEqual(row['tables'],1)

if __name__=='__main__':unittest.main()
