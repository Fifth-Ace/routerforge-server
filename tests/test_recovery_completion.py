"""W4.16A: actual additive filesystem restore, Docker config and lifecycle contracts.
The real Docker fixture runs separately in Linux CI; no production state is used.
"""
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

class Completion(unittest.TestCase):
    def setUp(self):
        previous.Deployment.setUp(self)
        self.manifest=next(self.root.glob('var/lib/routerforge-server/backup-engine-capture/*/manifest.json'))
        self.invfile=self.manifest.with_name('system-inventory.json')
        self.inv=json.loads(self.invfile.read_text())
    def plan(self):return b.deploy_plan(self.e,self.stage,self.target)
    def web(self):
        src=self.root/'var/www/html';dst=self.target/'var/www/html';src.mkdir();dst.mkdir()
        (src/'index.html').write_text('archive page');(dst/'index.html').write_text('target page')
        (src/'assets').mkdir();(dst/'assets').mkdir();(src/'assets/a.css').write_text('new css')
        (src/'new.txt').write_text('new content');os.link(src/'new.txt',src/'hard.txt')
        return src,dst
    def container(self,host=None,points=None,name='standalone',ident='f'*64):
        root=self.root/'var/lib/docker/containers'/ident;root.mkdir(parents=True,exist_ok=True)
        cfg={'ID':ident,'Name':'/'+name,'Image':'sha256:'+'1'*64,'Config':{'Image':'fixture:1','Hostname':ident[:12],'Env':['PRIVATE_VALUE=fixture-secret'],'Cmd':['one','two'],'Entrypoint':['/bin/app','--flag'],'Labels':{}},'NetworkSettings':{'Networks':{'bridge':{}}},'MountPoints':points or {}}
        (root/'config.v2.json').write_text(json.dumps(cfg));(root/'hostconfig.json').write_text(json.dumps(host or {'NetworkMode':'bridge','RestartPolicy':{'Name':'unless-stopped','MaximumRetryCount':0}}))
        layer=self.root/'var/lib/docker/image/overlay2/layerdb/mounts'/ident;layer.mkdir(parents=True,exist_ok=True);(layer/'mount-id').write_text(ident)
        (self.root/'var/lib/docker/overlay2'/ident/'diff').mkdir(parents=True,exist_ok=True)
        self.inv['docker']['containers']=[{'name':name,'compose_project':'','compose_files':'','image':'fixture:1','status':'Up 1 day'}];self.invfile.write_text(json.dumps(self.inv));return ident
    def item(self,kind):return next(x for x in self.plan()['items'] if x['kind']==kind)
    @unittest.skipUnless(shutil.which('rsync'),'rsync needed')
    def test_merge_add_missing_preserve_existing_and_hardlinks(self):
        src,dst=self.web();item=self.item('merge');self.assertEqual(item['state'],'ready');self.assertFalse(any(x['kind']=='data' and x['name']==item['name'] for x in self.plan()['items']))
        report=b.env_merge_restore(self.root,item,self.target,self.inv)
        self.assertEqual((dst/'index.html').read_text(),'target page');self.assertEqual((src/'index.html').read_text(),'archive page')
        self.assertEqual((dst/'assets/a.css').read_text(),'new css');self.assertEqual((dst/'new.txt').stat().st_ino,(dst/'hard.txt').stat().st_ino)
        self.assertEqual(report['preserved_entries'],1);self.assertEqual(report['preserved_paths'],['index.html'])
        second=b.env_merge_restore(self.root,item,self.target,self.inv);self.assertEqual(second['added_entries'],0)
    @unittest.skipUnless(shutil.which('rsync'),'rsync needed')
    def test_merge_never_follows_existing_target_symlink(self):
        src,dst=self.web();outside=self.target/'outside';outside.mkdir();(dst/'assets').rmdir();(dst/'assets').symlink_to(outside)
        report=b.env_merge_restore(self.root,self.item('merge'),self.target,self.inv)
        self.assertIn('assets',report['preserved_paths']);self.assertFalse((outside/'a.css').exists());self.assertTrue((dst/'assets').is_symlink())
    @unittest.skipUnless(shutil.which('rsync'),'rsync needed')
    def test_merge_source_symlink_not_published(self):
        src,dst=self.web();(src/'secret').symlink_to('/etc/shadow')
        with self.assertRaisesRegex(b.Failure,'DEPLOY_MERGE_SYMLINK_REQUIRES_REVIEW'):b.env_merge_restore(self.root,self.item('merge'),self.target,self.inv)
        self.assertFalse((dst/'new.txt').exists());self.assertFalse((dst/'secret').exists())
    def test_container_plan_no_secrets_and_vector_arguments(self):
        ident=self.container();item=self.item('container');self.assertEqual(item['state'],'ready');self.assertNotIn('Docker: standalone',self.plan()['not_migrated']);self.assertNotIn('fixture-secret',json.dumps(self.plan()))
        body,image,image_id,volumes,depends=b.env_container_spec(self.root,ident,'standalone',self.inv,[])
        self.assertEqual(body['Entrypoint'],['/bin/app','--flag']);self.assertEqual(body['Cmd'],['one','two']);self.assertEqual(body['Env'],['PRIVATE_VALUE=fixture-secret']);self.assertNotIn('Hostname',body);self.assertEqual(body['Image'],image_id);self.assertEqual(image,'fixture:1');self.assertEqual(volumes,[]);self.assertEqual(depends,[])
    def test_host_and_custom_network_plan(self):
        ident=self.container(host={'NetworkMode':'host'})
        p=self.root/'var/lib/docker/containers'/ident/'config.v2.json'
        cfg=json.loads(p.read_text());cfg['NetworkSettings']['Networks']={'host':{}};p.write_text(json.dumps(cfg))
        item=self.item('container');self.assertEqual(item['state'],'ready');self.assertEqual(item['network_mode'],'host');self.assertFalse(item['default_select'])
        body,*_=b.env_container_spec(self.root,ident,'standalone',self.inv,[]);self.assertEqual(body['HostConfig']['NetworkMode'],'host');self.assertNotIn('NetworkingConfig',body)
        hp=p.with_name('hostconfig.json');hp.write_text(json.dumps({'NetworkMode':'host','CapAdd':['NET_ADMIN']}))
        self.assertEqual(self.item('container')['state'],'DEPLOY_CONTAINER_HOST_NETWORK_PRIVILEGES_UNSUPPORTED')
        cfg['NetworkSettings']['Networks']={'private-net':{'IPAddress':'172.29.55.2','IPPrefixLen':24,'Gateway':'172.29.55.1','Aliases':['myapp']}}
        p.write_text(json.dumps(cfg));hp.write_text(json.dumps({'NetworkMode':'private-net'}))
        item=self.item('container');self.assertEqual(item['state'],'ready');self.assertTrue(item['network_reconstructed']);self.assertFalse(item['default_select']);self.assertEqual(item['network_profiles'][0]['subnet'],'172.29.55.0/24')
        self.assertEqual(item['network_endpoints']['private-net']['IPAMConfig']['IPv4Address'],'172.29.55.2')

    def test_existing_definition_matches_without_replacement(self):
        name='complex.service';unit='/etc/systemd/system/'+name;asset='/usr/local/bin/fixture-app'
        for tree in (self.root,self.target):
            p=tree/unit.lstrip('/');p.parent.mkdir(parents=True,exist_ok=True);p.write_text('[Service]\nExecStart=/usr/local/bin/fixture-app\n')
            a=tree/asset.lstrip('/');a.parent.mkdir(parents=True,exist_ok=True);a.write_text('#!/bin/sh\nexit 0\n');a.chmod(0o755)
        self.assertTrue(b.env_unit_definition_matches(self.root,self.target,name,[name],[asset]))
        rows=b.env_unit_definitions(self.root,self.target,[],set(),['systemd: '+name]);self.assertEqual(rows[0]['state'],'restored')
        (self.target/asset.lstrip('/')).write_text('different')
        self.assertFalse(b.env_unit_definition_matches(self.root,self.target,name,[name],[asset]))
        rows=b.env_unit_definitions(self.root,self.target,[],set(),['systemd: '+name]);self.assertNotEqual(rows[0]['state'],'restored')

    def test_container_unsupported_host_configuration(self):
        for host in ({'NetworkMode':'container:other'},{'NetworkMode':'bridge','Privileged':True},{'NetworkMode':'bridge','Devices':[{'PathOnHost':'/dev/sda'}]},{'NetworkMode':'bridge','CapAdd':['SYS_MODULE']}):
            self.container(host=host);self.assertNotEqual(self.item('container')['state'],'ready');self.assertNotIn('Docker: standalone',self.plan()['not_migrated'])
    def test_container_writable_layer_not_silently_discarded(self):
        ident=self.container();diff=self.root/'var/lib/docker/overlay2'/ident/'diff';(diff/'changed').write_text('not in image')
        self.assertEqual(self.item('container')['state'],'DEPLOY_CONTAINER_IMAGE_METADATA_MISSING')
        (diff/'changed').unlink();diff.rmdir();self.assertEqual(self.item('container')['state'],'DEPLOY_CONTAINER_WRITABLE_LAYER_UNKNOWN')
    def test_bind_link_and_missing_file(self):
        folder=self.root/'opt/mtproxymax'
        folder.mkdir()
        (folder/'mtproxy').symlink_to('/opt/mtproxymax/conf')
        (folder/'conf').mkdir()
        points={'/app/config':dict(Type='bind',Source='/opt/mtproxymax/mtproxy/config.toml',RW=False)}
        self.container(points=points,name='mtproxymax')
        self.assertEqual(self.item('container')['state'],'DEPLOY_BIND_SOURCE_MISSING')
        (folder/'conf/config.toml').write_text('fixture')
        row=self.item('container')
        self.assertEqual(row['state'],'ready',row)
        self.assertEqual(row['depends'],[b.deploy_item_id('data','/opt/mtproxymax')])

    def test_read_only_target_kernel(self):
        host={'NetworkMode':'bridge','CapAdd':['NET_ADMIN'],'Sysctls':{'net.ipv4.ip_forward':'1'}}
        points={'/lib/modules':dict(Type='bind',Source='/lib/modules',RW=True)}
        ident=self.container(host=host,points=points,name='amnezia-awg2')
        with patch.object(b,'env_host_modules',return_value='/usr/lib/modules'):
            row=self.item('container')
            self.assertEqual(row['state'],'ready',row);self.assertFalse(row['default_select'])
            body=b.env_container_spec(self.root,ident,'amnezia-awg2',self.inv,[])[0]
            self.assertEqual(body['HostConfig']['Mounts'],[dict(Type='bind',Source='/usr/lib/modules',Target='/lib/modules',ReadOnly=True)])
        with patch.object(b,'env_host_modules',side_effect=b.Failure('DEPLOY_TARGET_MODULES_MISSING')):
            self.assertEqual(self.item('container')['state'],'DEPLOY_TARGET_MODULES_MISSING')

    def test_container_bind_dependency_and_unrestored_path(self):
        points={'/app':{'Type':'bind','Source':'/srv/app','Destination':'/app','RW':False,'Propagation':'rprivate'}}
        self.container(points=points);item=self.item('container');dep=next(x['id'] for x in self.plan()['items'] if x['name']=='/srv/app');self.assertEqual(item['depends'],[dep])
        with self.assertRaisesRegex(b.Failure,'DEPLOY_DATA_SELECTION_REQUIRED'):b.deploy_selection(self.plan(),self.plan()['digest'],[item['id']])
        points['/app']['Source']='/etc';self.container(points=points);self.assertEqual(self.item('container')['state'],'DEPLOY_CONTAINER_BIND_NOT_PORTABLE')
    @unittest.skipUnless(shutil.which('rsync'),'rsync needed')
    def test_container_local_volume_restored_before_create(self):
        loc='/var/lib/docker/volumes/app_db/_data';points={'/data':{'Type':'volume','Name':'app_db','Driver':'local','Source':loc,'Destination':'/data','RW':True}}
        self.container(points=points);item=self.item('container');self.assertEqual(item['state'],'ready');commands=[];token=[];dest=self.target/loc.lstrip('/')
        def call(a,**kw):
            commands.append(a)
            if a[0]!='docker':return b.deploy_command(a,**kw)
            self.assertEqual(a[1:3],['--host','unix:///var/run/docker.sock']);a=[a[0],*a[3:]]
            if a[1:3] in (['ps','-a'],['volume','ls']):return ''
            if a[1:3]==['image','inspect']:return 'sha256:'+'1'*64
            if a[1:3]==['volume','create']:token.append(a[a.index('--label')+1].split('=',1)[1]);dest.mkdir(parents=True);return 'app_db'
            if a[1:3]==['volume','inspect']:return token[0] if '.Labels' in a[4] else loc
            if a[1]=='start':return ''
            if a[1]=='inspect':return 'running healthy'
            self.fail(str(a))
        def create(name,body):self.assertEqual(name,'standalone');self.assertEqual((dest/'db').read_bytes(),b'database fixture');self.assertEqual(body['HostConfig']['Mounts'][0]['Source'],'app_db');return '2'*64
        result=b.env_container_restore(self.root,item,self.inv,[],self.target,call,create)
        self.assertTrue(result['running']);self.assertEqual(result['volumes'],1);self.assertNotIn('fixture-secret',str(commands))
    def test_container_image_mismatch_and_existing_volume_stop_before_create(self):
        self.container();item=self.item('container');commands=[]
        def call(a,**kw):commands.append(a);return 'sha256:'+'9'*64 if a[3:5]==['image','inspect'] else ''
        with self.assertRaisesRegex(b.Failure,'DEPLOY_CONTAINER_IMAGE_VERSION_CHANGED'):b.env_container_restore(self.root,item,self.inv,[],self.target,call,lambda *a:self.fail('create'))
        self.assertFalse(any('create' in a for a in commands))
        self.container(points={'/data':{'Type':'volume','Name':'app_db','Driver':'local','Source':'/var/lib/docker/volumes/app_db/_data','Destination':'/data','RW':True}});item=self.item('container')
        def existing(a,**kw):return 'app_db\n' if a[3:5]==['volume','ls'] else ''
        with self.assertRaisesRegex(b.Failure,'DEPLOY_TARGET_VOLUME_EXISTS'):b.env_container_restore(self.root,item,self.inv,[],self.target,existing,lambda *a:self.fail('create'))
    def test_worker_merge_report_persisted_without_nas(self):
        self.web();plan=self.plan();item=next(x for x in plan['items'] if x['kind']=='merge');ident='e'*32
        data={'id':ident,'operation':'recovery-deploy','profile':'deployment','state':'running','snapshot':self.stage,'deploy_digest':plan['digest'],'deploy_items':[item['id']],'created_epoch':2}
        b.atomic_json(b.run_path(self.e,ident),data)
        def call(a,**kw):return 'active\n' if a[0]=='systemctl' else b.deploy_command(a,**kw)
        with contextlib.redirect_stdout(io.StringIO()),patch.object(b,'deploy_dependencies',return_value=None):b.deploy_execute(self.e,data,self.target,call)
        row=b.run_get(self.e,ident)['deployment'];self.assertEqual(row['items'][0]['preserved_entries'],1);self.assertFalse(row['whole_system']);self.assertEqual(row['selected_items_verified'],1)

@unittest.skipUnless(os.environ.get('RFS_REQUIRE_DOCKER')=='1','live Docker fixture runs in Linux CI')
class RealDocker(unittest.TestCase):
    def test_migration_systemd_recreates_container(self):
        import migration as m
        image='busybox:1.36.1'
        name='rfs-lifecycle-'+uuid.uuid4().hex[:12]
        idle=name+'-idle'
        def run(*args):
            return m.call('docker',*args).strip()
        for item in (name,idle):
            self.addCleanup(subprocess.run,['docker','rm','-f',item],stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL,check=False)
        run('pull',image)
        options=['--name',name,'--env','DEMO=ok','--restart','unless-stopped',image,'sleep','240']
        old=run('run','-d',*options)
        stopped=run('create','--name',idle,image,'sleep','240')
        # Limit the inventory to this fixture even on a shared test runner.
        original=m.call
        with tempfile.TemporaryDirectory() as work,patch.object(m,'call') as local:
            def fixture(*args):
                if args[:3]==('docker','ps','-aq'):
                    args=(*args,'--filter','name='+name)
                return original(*args)
            local.side_effect=fixture
            job=Path(work)
            src={}
            m.freeze_docker(src,job,local)
            self.assertEqual(src['docker'],[old])
            self.assertNotIn('DEMO=ok',json.dumps(src))
            self.assertEqual((job/'docker-private.json').stat().st_mode & 0o077,0)
            original('systemd-run','--unit='+name,'--wait','--collect','--property=Type=oneshot',
                     '/bin/sh','-ec','docker rm -f "$1"; shift; exec docker run -d "$@"','controller',name,*options)
            new=run('inspect','--format','{{.Id}}',name)
            self.assertNotEqual(old,new)
            local.reset_mock()
            m.reconcile_docker(local,src,job)
            m.verify_store(src)
            self.assertFalse(any(c.args[:2] in [('docker','start'),('docker','stop'),('docker','rm')]
                                 for c in local.call_args_list))
            run('rm','-f',name)
            run('start',idle)
            m.reconcile_docker(local,src,job)
            row=json.loads(run('inspect',name))[0]
            self.assertTrue(row['State']['Running'])
            self.assertIn('DEMO=ok',row['Config']['Env'])
            self.assertEqual(row['HostConfig']['RestartPolicy']['Name'],'unless-stopped')
            self.assertEqual(run('inspect','--format','{{.State.Running}}',stopped),'false')

    def test_real_engine_create_and_start_exact_image(self):
        image='busybox:1.36.1';suffix=uuid.uuid4().hex[:12];old='rfs-source-'+suffix;new='rfs-target-'+suffix
        def run(*a):return subprocess.check_output(['docker',*a],text=True).strip()
        self.addCleanup(lambda:subprocess.run(['docker','rm','-f',new],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=False));self.addCleanup(lambda:subprocess.run(['docker','rm','-f',old],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=False))
        run('info','--format','{{.ServerVersion}}');run('pull',image);ident=run('run','-d','--name',old,image,'sleep','240');row=json.loads(run('inspect',ident))[0]
        with tempfile.TemporaryDirectory() as d:
            root=Path(d).resolve();p=root/'var/lib/docker/containers'/ident;p.mkdir(parents=True)
            config={'ID':ident,'Name':'/'+new,'Image':row['Image'],'Config':row['Config'],'NetworkSettings':row['NetworkSettings'],'MountPoints':{}}
            (p/'config.v2.json').write_text(json.dumps(config));(p/'hostconfig.json').write_text(json.dumps(row['HostConfig']))
            layer=root/'var/lib/docker/image/overlay2/layerdb/mounts'/ident;layer.mkdir(parents=True);(layer/'mount-id').write_text(ident);(root/'var/lib/docker/overlay2'/ident/'diff').mkdir(parents=True)
            inv={'docker':{'containers':[{'name':new,'image':image,'compose_project':'','status':'Up 1 second'}],'volumes':[]}}
            item=b.env_standalone_items(root,inv,[],set())[0];self.assertEqual(item['state'],'ready',item)
            result=b.env_container_restore(root,item,inv,[],Path('/'));self.assertTrue(result['running']);self.assertEqual(run('inspect','--format','{{.Image}}',new),row['Image']);self.assertEqual(run('inspect','--format','{{.State.Running}}',new),'true')

if __name__=='__main__':unittest.main()
