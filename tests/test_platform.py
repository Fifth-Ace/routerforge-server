"""Application-level release matrix, not a systemd or kernel acceptance test."""
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import backup as b
import migration as m


class Planner(unittest.TestCase):
    def test_platform(self):
        for old in b.UBUNTU_RELEASES:
            for new in b.UBUNTU_RELEASES:
                a=dict(ID='ubuntu',VERSION_ID=old)
                z=dict(ID='ubuntu',VERSION_ID=new)
                self.assertTrue(b.ubuntu_pair(a,z,'x86_64'))
                self.assertFalse(b.ubuntu_pair(a,z,'aarch64'))
                self.assertFalse(b.ubuntu_host(dict(a,VERSION_CODENAME='jammy'),'x86_64'))
        self.assertFalse(b.ubuntu_host(dict(ID='ubuntu',VERSION_ID='22.04'),'x86_64'))

    def test_packages(self):
        names=['libc6','linux-image-generic','libfoo1','python3.12-venv','nginx','unrelated','amneziawg-dkms']
        src=dict(packages='\n'.join(n+'\t1' for n in names),manual=names[:5],portable=True,logical=[])
        self.assertEqual(m.package_plan(src,{'packages':''},b.protected_package),['amneziawg-dkms','binutils','nginx','python3-venv'])
        self.assertEqual(list(m.portable_paths(['/var/lib/mysql','/etc/postgresql/16','/etc/apt/trusted.gpg.d/a.gpg','/opt/app'])),['/opt/app'])
        with self.assertRaisesRegex(b.Failure,'COMPAT_SQL'):
            list(m.portable_paths(['/var/lib/mongodb']))

    def test_sql(self):
        src=dict(dirs=['/var/lib/mysql'],packages='mariadb-server\t1')
        items=m.sql_catalog(src,lambda *a:'mysql\ninformation_schema\napp\n')
        self.assertEqual([x['name'] for x in items],['app'])
        src.update(logical=items)
        with tempfile.TemporaryDirectory() as work:
            folder=Path(work)
            (folder/'logical').mkdir()
            with patch.object(b,'env_database_restore',return_value={'tables':3}) as restore:
                m.import_logical(folder,src)
                m.import_logical(folder,src)
                self.assertEqual(restore.call_count,1)
        with self.assertRaisesRegex(b.Failure,'COMPAT_SQL'):
            m.sql_catalog(src,lambda *a:'bad db\n')

    def test_bad_elf_and_local_venv(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            (root/'bad.so').write_bytes(b'\x7fELF'+bytes(16))
            with self.assertRaisesRegex(b.Failure,'COMPAT_ARCH'):
                b.portable_tree(root,Path('/app'),root/'cache')
            (root/'pyvenv.cfg').write_text('version = 3.12.2\ninclude-system-site-packages = false\n')
            site=root/'lib/python3.12/site-packages'
            site.mkdir(parents=True)
            (site/'private.egg-link').touch()
            with self.assertRaisesRegex(b.Failure,'COMPAT_VENV_LOCAL'):
                b.venv_lock(root)

    def test_repository(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            key=root/'etc/apt/keyrings/vendor.gpg'
            key.parent.mkdir(parents=True)
            key.touch(0o644)
            for old,new in [('noble','resolute'),('resolute','noble')]:
                (root/'vendor.list').write_text('deb [signed-by=/etc/apt/keyrings/vendor.gpg] https://vendor.example/ubuntu '+old+' main')
                body=b.env_apt_recipe(root,root,'/vendor.list',dict(ID='ubuntu',VERSION_CODENAME=old),dict(ID='ubuntu',VERSION_CODENAME=new))
                self.assertIn('Suites: '+new+'\n',body)


@unittest.skipUnless(os.getenv('RFS_REQUIRE_SQL')=='1','isolated CI SQL servers only')
class DatabaseTransfer(unittest.TestCase):
    def test_logical(self):
        import uuid
        name='rfs_platform_'+uuid.uuid4().hex[:12]
        for kind,package,admin in [('postgresql','postgresql',['runuser','-u','postgres','--','psql','-X','-At','-d','postgres','-c']),
                                   ('mysql','mariadb-server',['mysql','--protocol=socket','-NBe'])]:
            with self.subTest(kind=kind),tempfile.TemporaryDirectory() as tmp:
                job=Path(tmp)
                item=dict(kind=kind,package=package,file='data.dump',name=name)
                src=dict(logical=[item])
                m.call(*admin,'CREATE DATABASE '+name)
                try:
                    query=['runuser','-u','postgres','--','psql','-X','-At','-d',name,'-c'] if kind=='postgresql' else ['mysql',name,'-NBe']
                    m.call(*query,'CREATE TABLE sample(val int); INSERT INTO sample VALUES (42)')
                    # Execute the very same quoted dump command locally in the disposable job.
                    for probe in (True,False):m.sql_snapshot(job,src,['bash'],'-c',probe)
                    m.call(*admin,'DROP DATABASE '+name)
                    m.import_logical(job,src)
                    m.import_logical(job,src)
                    self.assertEqual(m.call(*query,'SELECT val FROM sample').strip(),'42')
                finally:m.call(*admin,'DROP DATABASE IF EXISTS '+name)


def exercise():
    release=b.recovery_os(Path('/etc/os-release').read_text())
    assert release['VERSION_ID']==os.environ['RELEASE'] and m.platform_info(m.call)['compatible']
    root=Path('/fixture')
    app=root/'app'
    if os.environ['ROLE']=='source':
        app.mkdir()
        shutil.copyfile('/etc/os-release',root/'release')
        subprocess.run(['/usr/bin/python3','-m','venv',app/'venv'],check=True)
        subprocess.run([app/'venv/bin/python','-m','pip','install','--only-binary=:all:','packaging==25.0'],check=True)
        (app/'venv/state.txt').write_text('retained')
        shutil.copy2('/bin/true',app/'binary')
        with sqlite3.connect(app/'db') as db:
            db.execute('create table t as select 42 as value')
        return
    original=b.recovery_os((root/'release').read_text())
    assert b.ubuntu_pair(original,release,os.uname().machine)
    cache=root/'cache'
    try:b.portable_tree(app/'binary',Path('/app/binary'),cache)
    except b.Failure as error:
        assert str(error).startswith('COMPAT_GLIBC') and original['VERSION_ID']=='26.04' and release['VERSION_ID']=='24.04'
        print('Blocked incompatible native dependency:',error)
        (app/'binary').unlink()
    else:subprocess.run([app/'binary'],check=True)
    # Run the production Recovery copy and the staged migration rebuild independently.
    b.deploy_copy_item(root,{'name':'/app'},inventory={'_portable':True})
    subprocess.run(['/app/venv/bin/python','-c',"import packaging; assert packaging.__version__=='25.0'"],check=True)
    assert Path('/app/venv/state.txt').read_text()=='retained'
    job=root/'job'
    (job/'stage/opt').mkdir(parents=True)
    app.rename(job/'stage/opt/app')
    m.portable_apps(job,['/opt/app'])
    m.portable_apps(job,['/opt/app'],True)
    m.portable_apps(job,['/opt/app'],True)
    app=Path('/opt/app')
    app.parent.mkdir(exist_ok=True)
    shutil.copytree(job/'stage/opt/app',app,symlinks=True)
    assert (app/'venv/state.txt').read_text()=='retained'
    subprocess.run([app/'venv/bin/python','-c',"import packaging,sys; assert packaging.__version__=='25.0' and sys.version_info[:2]=="+repr(sys.version_info[:2])],check=True)
    with sqlite3.connect(app/'db') as db:
        assert db.execute('select * from t').fetchone()==(42,)
    print('APPLICATION PASS',original['VERSION_ID'],'->',release['VERSION_ID'],sys.version)


if __name__=='__main__':
    if os.getenv('ROLE') in ('source','target'):exercise()
    unittest.main(verbosity=2)
