"""W4.16B+C: staged overlay layer archive, application settings and opt-in jobs.
Live Docker test is required separately by CI; no production server is used.
"""
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
import uuid
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import backup as b
import test_recovery_completion as previous


def arch():return {'x86_64':'amd64','aarch64':'arm64','armv7l':'arm','i686':'386','ppc64le':'ppc64le','s390x':'s390x'}[platform.machine()]


def fake_image_config():
    return {'os':'linux','architecture':arch(),'config':{'Cmd':['/bin/sh']},'rootfs':{'type':'layers','diff_ids':['sha256:'+'1'*64]},'history':[{'created_by':'fixture'}]}


def whiteout(path):
    # Native 0:0 nodes require CAP_MKNOD. Test the regular overlay xattr
    # representation in an unprivileged container and the actual node in CI.
    path.touch();os.setxattr(path,'user.overlay.whiteout',b'y')


class LayersAndSettings(unittest.TestCase):
    def setUp(self):previous.Completion.setUp(self)
    def plan(self):return b.deploy_plan(self.e,self.stage,self.target)
    def item(self,kind):return next(x for x in self.plan()['items'] if x['kind']==kind)
    def staged_image(self,host=None):
        ident=previous.Completion.container(self,host=host)
        config=fake_image_config();raw=json.dumps(config,separators=(',',':')).encode();digest=hashlib.sha256(raw).hexdigest()
        base=self.root/'var/lib/docker/image/overlay2';meta=base/'imagedb/content/sha256';meta.mkdir(parents=True,exist_ok=True);(meta/digest).write_bytes(raw)
        chain=base/'layerdb/sha256'/('1'*64);chain.mkdir(parents=True,exist_ok=True);(chain/'diff').write_text('sha256:'+'1'*64);(chain/'cache-id').write_text('2'*64)
        (base/'layerdb/mounts'/ident/'parent').write_text('sha256:'+'1'*64)
        p=self.root/'var/lib/docker/containers'/ident/'config.v2.json';cfg=json.loads(p.read_text());cfg['Image']='sha256:'+digest;p.write_text(json.dumps(cfg))
        lower=self.root/'var/lib/docker/overlay2'/('2'*64)/'diff';lower.mkdir(parents=True,exist_ok=True)
        upper=self.root/'var/lib/docker/overlay2'/ident/'diff';(lower/'removed').write_text('lower');(upper/'new').write_text('upper')
        return ident,'sha256:'+digest,lower,upper
    def test_plan_changed_overlay_and_no_duplicate_notes(self):
        ident,image,lower,upper=self.staged_image();item=self.item('container')
        self.assertEqual(item['state'],'ready',item);self.assertEqual(item['image_mode'],'overlay-rebuild');self.assertNotIn('Docker: standalone',self.plan()['not_migrated'])
        self.assertNotIn('fixture-secret',json.dumps(self.plan()))
        cfg,layers=b.env_overlay_recipe(self.root,ident,image);self.assertEqual(layers,[lower,upper]);self.assertEqual(cfg['architecture'],arch())
    def test_chain_mismatch_blocks_before_create(self):
        ident,image,lower,upper=self.staged_image();(self.root/'var/lib/docker/image/overlay2/layerdb/mounts'/ident/'parent').write_text('sha256:'+'3'*64)
        self.assertEqual(self.item('container')['state'],'DEPLOY_CONTAINER_LAYER_CHAIN_INVALID')
    def test_tar_whiteout_opaque_links_permissions_and_xattrs(self):
        ident,image,lower,upper=self.staged_image();whiteout(upper/'removed');opaque=upper/'opaque';opaque.mkdir();os.setxattr(opaque,'user.overlay.opaque',b'y');(opaque/'new').write_text('new')
        (upper/'new').chmod(0o640);os.link(upper/'new',upper/'hard');(upper/'link').symlink_to('/bin/sh');os.setxattr(upper/'new','user.rfs-fixture',b'\x00\xff')
        archive=self.base/'layer.tar';report=b.env_layer_tar(upper,archive)
        self.assertEqual(report['whiteouts'],2);self.assertEqual(report['opaque_dirs'],1)
        with tarfile.open(archive) as t:
            entries={m.name:m for m in t}
            self.assertIn('.wh.removed',entries);self.assertTrue(entries['.wh.removed'].isreg());self.assertNotIn('removed',entries)
            self.assertIn('opaque/.wh..wh..opq',entries);self.assertTrue(entries['link'].issym());self.assertEqual(entries['link'].linkname,'/bin/sh')
            regular=next(m for n,m in entries.items() if n in ('hard','new') and m.isreg());hard=next(m for n,m in entries.items() if n in ('hard','new') and m.islnk())
            self.assertEqual(regular.mode,0o640);self.assertEqual(hard.linkname,regular.name);self.assertEqual(regular.pax_headers['SCHILY.xattr.user.rfs-fixture'].encode('utf-8','surrogateescape'),b'\x00\xff')
    def test_unsupported_overlay_redirect_never_silently_discarded(self):
        _,_,_,upper=self.staged_image();os.setxattr(upper,'user.overlay.redirect',b'/old')
        with self.assertRaisesRegex(b.Failure,'DEPLOY_CONTAINER_OVERLAY_METADATA_UNSUPPORTED'):b.env_layer_tar(upper,self.base/'bad.tar')
    def test_archive_config_and_diffids_match_generated_tar_bytes(self):
        ident,image,lower,upper=self.staged_image();path=self.base/'image.tar';tag='routerforge-recovery:'+'a'*32;rebuilt,report=b.env_image_archive(b.env_overlay_recipe(self.root,ident,image),path,tag)
        self.assertNotEqual(rebuilt,image);self.assertGreater(report['entries'],0)
        with tarfile.open(path) as t:
            manifest=json.load(t.extractfile('manifest.json'))[0];raw=t.extractfile(manifest['Config']).read();cfg=json.loads(raw)
            self.assertEqual('sha256:'+hashlib.sha256(raw).hexdigest(),rebuilt);self.assertEqual(len(cfg['rootfs']['diff_ids']),2);self.assertEqual(manifest['RepoTags'],[tag]);self.assertEqual(report['diff_ids'],cfg['rootfs']['diff_ids'])
            for digest,name in zip(cfg['rootfs']['diff_ids'],manifest['Layers']):self.assertEqual(digest,'sha256:'+hashlib.sha256(t.extractfile(name).read()).hexdigest())
    def test_load_identity_classic_and_containerd(self):
        ident,image,lower,upper=self.staged_image();recipe=b.env_overlay_recipe(self.root,ident,image)
        for containerd in (False,True):
            record={}
            def docker(*a,**kw):
                if a[:2]==('image','ls'):return ''
                if a[:2]==('image','load'):
                    with tarfile.open(a[3]) as t:
                        m=json.load(t.extractfile('manifest.json'))[0];raw=t.extractfile(m['Config']).read();cfg=json.loads(raw)
                        record.update(tag=m['RepoTags'][0],digest='sha256:'+hashlib.sha256(raw).hexdigest(),layers=cfg['rootfs']['diff_ids'])
                    return 'Loaded image'
                if a[:2]==('image','inspect'):
                    self.assertEqual(a[-1],record['tag']);actual='sha256:'+'9'*64 if containerd else record['digest']
                    return json.dumps({'Id':actual,'RootFS':{'Type':'layers','Layers':record['layers']},'RepoTags':[record['tag']],'Os':'linux','Architecture':arch()})
                self.fail(str(a))
            actual,report=b.env_load_rebuilt_image(recipe,self.base/'identity.tar',docker)
            self.assertEqual(actual,'sha256:'+'9'*64 if containerd else record['digest']);self.assertEqual(report['config_digest'],record['digest']);self.assertEqual(report['image_tag'],record['tag'])
    def test_load_rejects_mismatched_layers_and_existing_tag(self):
        ident,image,lower,upper=self.staged_image();recipe=b.env_overlay_recipe(self.root,ident,image)
        tag='routerforge-recovery:'+'a'*32
        def collision(*a,**kw):self.assertEqual(a[:2],('image','ls'));return tag+'\n'
        with patch.object(b.uuid,'uuid4',return_value=uuid.UUID(hex='a'*32)):
            with self.assertRaisesRegex(b.Failure,'REBUILT_TAG_EXISTS'):b.env_load_rebuilt_image(recipe,self.base/'identity.tar',collision)
        def docker(*a,**kw):
            if a[:2]==('image','ls'):return ''
            if a[:2]==('image','load'):return 'Loaded image'
            if a[:2]==('image','inspect'):return json.dumps({'Id':'sha256:'+'9'*64,'RootFS':{'Type':'layers','Layers':['sha256:'+'0'*64]},'RepoTags':[a[-1]],'Os':'linux','Architecture':arch()})
            self.fail(str(a))
        with self.assertRaisesRegex(b.Failure,'REBUILT_LAYER_DIGEST_MISMATCH'):b.env_load_rebuilt_image(recipe,self.base/'identity.tar',docker)
    def test_rebuilt_image_selected_before_container_create(self):
        ident,image,lower,upper=self.staged_image();item=self.item('container');calls=[]
        def call(a,**kw):
            calls.append(a)
            if a[3:5] in (['ps','-a'],['volume','ls']):return ''
            if a[3]=='start':return ''
            if a[3]=='inspect':return 'running healthy'
            self.fail(str(a))
        def create(name,body):self.assertEqual(body['Image'],'sha256:'+'9'*64);return 'a'*64
        with patch.object(b,'env_restore_overlay_image',return_value=('sha256:'+'9'*64,{'whiteouts':1})):report=b.env_container_restore(self.root,item,self.inv,[],self.target,call,create)
        self.assertTrue(report['image_rebuilt']);self.assertEqual(report['source_image_id'],image);self.assertEqual(report['layer_report']['whiteouts'],1);self.assertFalse(any('pull' in a for a in calls))
    def test_scoped_network_capabilities_require_explicit_selection(self):
        self.staged_image({'NetworkMode':'bridge','CapAdd':['NET_ADMIN'],'Devices':[{'PathOnHost':'/dev/net/tun','PathInContainer':'/dev/net/tun','CgroupPermissions':'rwm'}]});item=self.item('container')
        self.assertEqual(item['state'],'ready');self.assertFalse(item['default_select']);self.assertTrue(item['host_access_review'])
    def nginx(self):
        for tree in (self.root,self.target):
            for name in ('sites-available','sites-enabled','snippets','conf.d'):(tree/'etc/nginx'/name).mkdir(parents=True,exist_ok=True)
        src=self.root/'etc/nginx';dst=self.target/'etc/nginx';(src/'sites-available/default').write_text('server { listen 8080; }\n');(dst/'sites-available/default').write_text('stock\n')
        (src/'sites-enabled/default').symlink_to('../sites-available/default');(dst/'sites-enabled/default').symlink_to('../sites-available/default')
        (src/'conf.d/routerforge-api.conf').write_text('old RFS');(dst/'conf.d/routerforge-api.conf').write_text('target RFS')
        p=self.target/'var/lib/dpkg';p.mkdir(parents=True,exist_ok=True);digest=hashlib.md5((dst/'sites-available/default').read_bytes(),usedforsecurity=False).hexdigest();(p/'status').write_text('Package: nginx-common\nStatus: install ok installed\nConffiles:\n /etc/nginx/sites-available/default '+digest+'\n')
        return src,dst
    def test_nginx_pristine_replacement_and_managed_rfs_preserved(self):
        src,dst=self.nginx();item=self.item('nginx');self.assertEqual(item['state'],'ready',item);calls=[]
        def call(a,**kw):calls.append(a);return 'active\n' if 'is-active' in a else ''
        result=b.env_nginx_restore(self.root,self.target,call);self.assertEqual(result['replaced_pristine'],1);self.assertEqual((dst/'sites-available/default').read_bytes(),(src/'sites-available/default').read_bytes());self.assertEqual((dst/'conf.d/routerforge-api.conf').read_text(),'target RFS');self.assertIn(['systemctl','reload','nginx.service'],calls)
    def test_nginx_nonpristine_conflict_and_rollback_on_validation_failure(self):
        src,dst=self.nginx();p=dst/'sites-available/default';p.write_text('user changes');self.assertEqual(self.item('nginx')['state'],'NGINX_CONFIG_CONFLICT');p.write_text('stock\n');calls=[]
        def call(a,**kw):
            calls.append(a)
            if a==['nginx','-t'] and calls.count(a)==2:raise b.Failure('fixture invalid')
            return 'active\n' if 'is-active' in a else ''
        with self.assertRaisesRegex(b.Failure,'fixture invalid'):b.env_nginx_restore(self.root,self.target,call)
        self.assertEqual(p.read_text(),'stock\n');self.assertEqual((dst/'conf.d/routerforge-api.conf').read_text(),'target RFS')
    @unittest.skipUnless(shutil.which('nginx'),'nginx parser required')
    def test_real_nginx_parser_with_isolated_config(self):
        src,dst=self.nginx()
        (dst/'nginx.conf').write_text('error_log stderr; pid '+str(self.base/'nginx.pid')+'; events {} http { access_log off; include '+str(dst/'sites-enabled/*')+'; }\n')
        # Both the package-original target config and recovered config must parse.
        (dst/'sites-available/default').write_text('server { listen 18080; }\n')
        status=self.target/'var/lib/dpkg/status';digest=hashlib.md5((dst/'sites-available/default').read_bytes(),usedforsecurity=False).hexdigest();status.write_text('Package: nginx-common\nStatus: install ok installed\nConffiles:\n /etc/nginx/sites-available/default '+digest+'\n')
        def call(a,**kw):
            if a==['nginx','-t']:return b.deploy_command(['nginx','-t','-c',str(dst/'nginx.conf'),'-p',str(self.base)],**kw)
            if 'is-active' in a:return 'inactive\n'
            self.fail(str(a))
        result=b.env_nginx_restore(self.root,self.target,call);self.assertTrue(result['nginx_validated']);self.assertFalse(result['reloaded'])
        self.assertEqual((dst/'sites-available/default').read_bytes(),(src/'sites-available/default').read_bytes())
    @unittest.skipUnless(shutil.which('openssl') and shutil.which('rsync'),'openssl and rsync required')
    def test_real_certificate_pair_restore_and_conflicting_target_preserved(self):
        src=self.root/'etc/letsencrypt';archive=src/'archive/example';live=src/'live/example';archive.mkdir(parents=True);live.mkdir(parents=True);(self.target/'etc').mkdir(exist_ok=True)
        subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-subj','/CN=fixture.test','-days','1','-keyout',str(archive/'privkey1.pem'),'-out',str(archive/'cert1.pem')],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        for name in ('cert','privkey'):(live/(name+'.pem')).symlink_to('../../archive/example/'+name+'1.pem')
        self.assertEqual(self.item('certificates')['state'],'ready');report=b.env_cert_restore(self.root,self.target);self.assertEqual(report['certificate_pairs_verified'],1);self.assertFalse(report['renewal_verified'])
        dst=self.target/'etc/letsencrypt';self.assertEqual((dst/'live/example/privkey.pem').read_bytes(),(archive/'privkey1.pem').read_bytes());(dst/'archive/example/cert1.pem').write_text('target change')
        self.assertEqual(self.item('certificates')['state'],'CERTIFICATE_TARGET_CONFLICT')
        with self.assertRaisesRegex(b.Failure,'DEPLOY_CERTIFICATE_TARGET_CONFLICT'):b.env_cert_restore(self.root,self.target)
        self.assertEqual((dst/'archive/example/cert1.pem').read_text(),'target change')
    def test_unit_definition_assets_and_activation_explicit(self):
        name='complex.service';src=self.root/'etc/systemd/system';dst=self.target/'etc/systemd/system';dst.mkdir(parents=True)
        for tree in (self.root,self.target):
            (tree/'usr/local/bin').mkdir(parents=True,exist_ok=True);(tree/'etc/default').mkdir(parents=True,exist_ok=True)
        (self.root/'usr/local/bin/fixture-app').write_text('#!/bin/sh\nexit 0\n');(self.root/'usr/local/bin/fixture-app').chmod(0o755);(self.root/'etc/default/fixture').write_text('VALUE=fixture\n')
        (src/name).write_text('[Service]\nType=oneshot\nEnvironmentFile=/etc/default/fixture\nExecStart=/usr/local/bin/fixture-app\n[Install]\nWantedBy=multi-user.target\n');(src/(name+'.d')).mkdir();(src/(name+'.d')/'override.conf').write_text('[Service]\nTimeoutStartSec=30\n')
        self.inv['commands']={'units':{'ok':True,'output':name+' enabled enabled\n'}};self.invfile.write_text(json.dumps(self.inv));definition=self.item('unit-definition');activate=self.item('unit-activate')
        self.assertFalse(definition['default_select']);self.assertFalse(activate['default_select']);self.assertIn(definition['id'],activate['depends']);self.assertEqual(set(definition['assets']),{'/usr/local/bin/fixture-app','/etc/default/fixture'})
        calls=[]
        def call(a,**kw):
            calls.append(a)
            if 'LoadState' in ' '.join(a):return 'not-found\n'
            if 'ActiveState,SubState,Result,Type' in ' '.join(a):return 'oneshot\ninactive\ndead\nsuccess\n'
            if 'is-enabled' in a:return 'enabled\n'
            return 'active\n' if 'is-active' in a else ''
        report=b.env_unit_definition_restore(self.root,definition,self.target,call);self.assertTrue(report['activation_pending']);self.assertFalse(any('start' in a or 'enable' in a for a in calls));self.assertTrue((dst/(name+'.d')/'override.conf').is_file());self.assertTrue((self.target/'usr/local/bin/fixture-app').is_file())
        report=b.env_unit_activate(self.root,activate,self.target,call);self.assertTrue(report['enabled']);self.assertFalse(report['activation_pending'])
    def test_cron_is_opt_in_and_does_not_replace_existing_file(self):
        src=self.root/'etc/cron.d';dst=self.target/'etc/cron.d';src.mkdir(parents=True);dst.mkdir(parents=True);(src/'fixture').write_text('0 * * * * root /usr/bin/true\n')
        row=self.item('schedule');self.assertFalse(row['default_select']);self.assertEqual(row['state'],'ready');report=b.env_cron_restore(self.root,row,self.target);self.assertTrue(report['schedule_installed']);self.assertFalse(report['execution_verified']);self.assertEqual((dst/'fixture').read_bytes(),(src/'fixture').read_bytes())
        (dst/'fixture').write_text('target');self.assertEqual(self.item('schedule')['state'],'TARGET_EXISTS')
        with self.assertRaisesRegex(b.Failure,'DEPLOY_CRON_TARGET_CHANGED'):b.env_cron_restore(self.root,row,self.target)
        self.assertEqual((dst/'fixture').read_text(),'target')


    def test_worker_new_schedule_item_persists_actual_result(self):
        src=self.root/'etc/cron.d';dst=self.target/'etc/cron.d';src.mkdir(parents=True);dst.mkdir(parents=True);(src/'fixture').write_text('0 * * * * root /usr/bin/true\n')
        plan=self.plan();item=next(x for x in plan['items'] if x['kind']=='schedule');ident='e'*32
        data={'id':ident,'operation':'recovery-deploy','profile':'deployment','state':'running','snapshot':self.stage,'deploy_digest':plan['digest'],'deploy_items':[item['id']],'created_epoch':2}
        b.atomic_json(b.run_path(self.e,ident),data)
        def call(a,**kw):return 'active\n' if a[0]=='systemctl' else b.deploy_command(a,**kw)
        with contextlib.redirect_stdout(io.StringIO()),patch.object(b,'deploy_dependencies',return_value=None):b.deploy_execute(self.e,data,self.target,call)
        row=b.run_get(self.e,ident)['deployment'];self.assertEqual(row['selected_items_verified'],1);self.assertTrue(row['items'][0]['schedule_installed']);self.assertFalse(row['items'][0]['execution_verified']);self.assertTrue((dst/'fixture').is_file())


@unittest.skipUnless(os.environ.get('RFS_REQUIRE_DOCKER')=='1','live Docker fixture runs in Linux CI')
class RealDocker(unittest.TestCase):
    def test_real_load_with_deleted_and_opaque_entries(self):
        def run(*a):return subprocess.check_output(['docker','--host','unix:///var/run/docker.sock',*a],text=True).strip()
        run('info','--format','{{.ServerVersion}}');run('pull','busybox:1.36.1');ident=run('create','busybox:1.36.1','true')
        self.addCleanup(lambda:subprocess.run(['docker','rm','-f',ident],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=False))
        with tempfile.TemporaryDirectory() as d:
            p=Path(d).resolve();lower=p/'lower';upper=p/'upper';lower.mkdir();upper.mkdir();tar=p/'base.tar';run('export','-o',str(tar),ident)
            subprocess.run(['tar','-xf',str(tar),'-C',str(lower)],check=True);tar.unlink()
            (lower/'rfs-remove').write_text('gone');(lower/'rfs-opaque').mkdir();(lower/'rfs-opaque/old').write_text('gone')
            (upper/'rfs-new').write_text('recovered');os.mknod(upper/'rfs-remove',stat.S_IFCHR,os.makedev(0,0));(upper/'rfs-opaque').mkdir();os.setxattr(upper/'rfs-opaque','user.overlay.opaque',b'y');(upper/'rfs-opaque/new').write_text('new')
            path=p/'rebuilt.tar'
            rebuilt,report=b.env_load_rebuilt_image((fake_image_config(),[lower,upper]),path,lambda *a,**kw:run(*a));self.assertEqual(report['whiteouts'],2)
            self.addCleanup(lambda:subprocess.run(['docker','--host','unix:///var/run/docker.sock','image','rm',report['image_tag']],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=False))
            self.assertEqual(run('image','inspect','--format','{{.Id}}',report['image_tag']),rebuilt)
            self.assertRegex(report['config_digest'],r'^sha256:[a-f0-9]{64}$')
            run('run','--rm','--entrypoint','/bin/sh',rebuilt,'-ec','test ! -e /rfs-remove; test ! -e /rfs-opaque/old; test "$(cat /rfs-new)" = recovered; test "$(cat /rfs-opaque/new)" = new')

if __name__=='__main__':unittest.main()
