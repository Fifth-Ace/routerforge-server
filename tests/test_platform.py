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


def exercise_apt(root,original,release):
    import base64,json
    from urllib.request import urlopen
    job=root/'prepare'
    stage=job/'stage'
    stage.mkdir(parents=True)
    (stage/'payload').write_bytes(b'done')
    inode=(stage/'payload').stat().st_ino
    names=['dnsutils','rfs-old-tool','jq','rfs-absent-one','rfs-absent-two','python3-distutils']
    files={'/etc/apt/sources.list.d/saved.list.distUpgrade':b'# deb https://example.invalid noble main\n'}
    docker=release['VERSION_ID']=='26.04'
    if docker:
        names.append('containerd.io')
        files['/etc/apt/keyrings/docker.asc']=urlopen('https://download.docker.com/linux/ubuntu/gpg',timeout=40).read()
        files['/etc/apt/sources.list.d/docker.list.disabled']=b'deb [signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu noble stable\n'
    def remote(*args):
        return json.dumps(dict(files={k:base64.b64encode(v).decode() for k,v in files.items()},transitional={'rfs-old-tool':['jq']}))
    src=dict(portable=True,logical=[],manual=names,packages=''.join(n+'\t1\n' for n in names),dkms='')
    dst=dict(release=release)
    try:m.prepare_apt(job,src,dst,remote)
    except b.Failure as error:
        print('APT report',m.api_read(job/'presentation.json')['apt'],flush=True)
        assert 'COMPAT_PACKAGE' in str(error),str(error)
    else:raise AssertionError('missing packages accepted')
    result=m.api_read(job/'presentation.json')['apt']
    assert result['missing']==['rfs-absent-one','rfs-absent-two'],result
    assert 'rfs-old-tool → jq' in result['replacements'],result
    assert 'dnsutils → bind9-dnsutils' in result['replacements'],result
    assert Path('/etc/apt/rfs-saved/prepare/etc/apt/sources.list.d/saved.list.distUpgrade').read_bytes()==files['/etc/apt/sources.list.d/saved.list.distUpgrade']
    src['manual']=[n for n in names if not n.startswith('rfs-absent')]
    m.prepare_apt(job,src,dst,remote)
    assert (stage/'payload').stat().st_ino==inode and (stage/'payload').read_bytes()==b'done'
    assert 'bind9-dnsutils' in (job/'apt-preview').read_text()
    if docker:
        active=[p for p in Path('/etc/apt/sources.list.d').glob('*.sources') if 'download.docker.com' in p.read_text()]
        assert len(active)==1 and 'Suites: resolute' in active[0].read_text()
        assert 'containerd.io' in (job/'apt-preview').read_text()
    print('APT PREPARE PASS',original['VERSION_ID'],release['VERSION_ID'],m.api_read(job/'presentation.json')['apt'],flush=True)


def exercise():
    release=b.recovery_os(Path('/etc/os-release').read_text())
    assert release['VERSION_ID']==os.environ['RELEASE'] and m.platform_info(m.call)['compatible']
    root=Path('/fixture')
    app=root/'app'
    if os.environ['ROLE']=='source':
        app.mkdir()
        import json
        assert '/etc/apt/sources.list.d/ubuntu.sources' in json.loads(m.call('python3','-c',m.APT_EXPORT))['files'] or Path('/etc/apt/sources.list').exists()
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
    exercise_apt(root,original,release)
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
