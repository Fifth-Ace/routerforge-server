"""W4.16D: endpoint recovery, target network conflicts and real Engine fixture."""
import hashlib
import json
import os
import subprocess
import sys
import unittest
import uuid
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import backup as b


def endpoint(name='appnet', address='172.29.51.6', gateway='172.29.51.1', prefix=24):
    return {'NetworkSettings':{'Networks':{name:{'NetworkID':'f'*64,'IPAddress':address,'IPPrefixLen':prefix,'Gateway':gateway,'Aliases':['app','db']}}}}


class Networks(unittest.TestCase):
    def test_asset_replace_then_verify_rollback(self):
        import tempfile
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp).resolve()/'root';target=root.parent/'target'
            for p in (root,target):
                (p/'etc/systemd/system').mkdir(parents=True)
                (p/'usr/local/bin').mkdir(parents=True)
            name='mtproxyl.service'
            (root/'etc/systemd/system'/name).write_text('[Service]\nExecStart=/usr/local/bin/mtproxyl')
            (root/'usr/local/bin/mtproxyl').write_text('new')
            dst=target/'usr/local/bin/mtproxyl';dst.write_text('old')
            item=b.env_unit_definitions(root,target,[],set(),['systemd: '+name])[0]
            self.assertTrue(item['replace_assets']);self.assertFalse(item['default_select'])
            def call(a,**kw):
                if a[0]=='systemd-analyze':raise b.Failure('bad config')
                return 'not-found'
            with self.assertRaisesRegex(b.Failure,'bad config'):b.env_unit_definition_restore(root,item,target,call)
            self.assertEqual(dst.read_text(),'old')
            self.assertFalse((target/'etc/systemd/system'/name).exists())
            result=b.env_unit_definition_restore(root,item,target,lambda *a,**kw:'not-found')
            self.assertEqual(dst.read_text(),'new')
            self.assertEqual(Path(result['previous_assets'][0]).read_text(),'old')


    def test_stale_bridge_mode(self):
        c=endpoint()
        self.assertEqual(b.env_network_recipe(c,{'NetworkMode':'bridge'}, {})[0],'appnet')
        c['NetworkSettings']['Networks']['bridge']={}
        mode,eps,profiles=b.env_network_recipe(c,{'NetworkMode':'bridge'}, {})
        self.assertEqual((mode,set(eps),len(profiles)),('bridge',{'bridge','appnet'},1))
        c['NetworkSettings']['Networks']['bridge']['Links']=['a']
        with self.assertRaises(b.Failure):b.env_network_recipe(c,{'NetworkMode':'bridge'}, {})

    def test_apt_codename_and_failure_cleanup(self):
        import tempfile
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp).resolve()/'root';target=root.parent/'target'
            for p in (root,target):(p/'etc/apt/sources.list.d').mkdir(parents=True)
            key=target/'etc/apt/keyrings/vendor.gpg';key.parent.mkdir();key.write_text('fixture')
            src=root/'etc/apt/sources.list.d/test.list'
            src.write_text('deb [signed-by=/etc/apt/keyrings/vendor.gpg] https://vendor.example/linux noble stable')
            meta={k:{'ID':'ubuntu','VERSION_CODENAME':v} for k,v in [('source_os','noble'),('target_os','resolute')]}
            rows,notes=b.env_apt_items(root,target,meta)
            self.assertIn('Suites: resolute',rows[0]['body']);self.assertFalse(rows[0]['default_select'])
            def failed(*a,**kw):raise b.Failure('update')
            with self.assertRaises(b.Failure):b.env_apt_install(rows[0],target,failed)
            self.assertFalse(list((target/'etc/apt/sources.list.d').iterdir()))
            key.unlink();self.assertFalse(b.env_apt_items(root,target,meta)[0])

    def test_scoped_grants(self):
        for kind,priv in [('postgresql','CONNECT'),('mysql','SELECT')]:
            grants=b.env_grant_filter(kind,[['app',priv],['root',priv],['app','SUPER'],['bad;',priv]])
            self.assertEqual(grants,[['app',priv]])
            cmds=[]
            result=b.env_grant_restore(dict(name='my_db',engine=kind,grants=grants),lambda a,**kw:cmds.append(a[-1]))
            self.assertFalse(result['login_enabled'])
            self.assertIn('NOLOGIN' if kind=='postgresql' else 'ACCOUNT LOCK',cmds[0])

    def test_replacement_rollback(self):
        import tempfile
        with tempfile.TemporaryDirectory() as temp:
            path=Path(temp).resolve()/'fixture';path.write_text('old')
            row={'replace_hash':hashlib.sha256(b'old').hexdigest()}
            with self.assertRaises(ValueError):
                with b.env_replace_file(row,path):raise ValueError()
            self.assertEqual(path.read_text(),'old')
            path.write_text('changed')
            with self.assertRaises(b.Failure):
                with b.env_replace_file(row,path):pass

    def test_file_mount_dependency(self):
        import tempfile
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp).resolve()/'root';target=root.parent/'target'
            for p in (root,target):(p/'opt').mkdir(parents=True)
            (root/'opt/app.conf').write_text('fixture')
            ident='a'*64;src=root/'var/lib/docker/containers'/ident;src.mkdir(parents=True)
            (src/'config.v2.json').write_text(json.dumps({'ID':ident,'MountPoints':{'/cfg':{'Type':'bind','Source':'/opt/app.conf'}}}))
            (src/'hostconfig.json').write_text('{}')
            items=[];b.env_bind_items(root,target,items,set())
            self.assertFalse(items[0]['default_select'])
            b.deploy_copy_item(root,items[0],target)
            self.assertEqual((target/'opt/app.conf').read_text(),'fixture')

    def test_network_opt_in(self):
        import tempfile
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp).resolve();name='fixture.service'
            p=root/'etc/systemd/system'/name;p.parent.mkdir(parents=True)
            p.write_text('[Service]\nExecStart=/usr/bin/nft list ruleset')
            inv={'commands':{'units':{'output':name+' enabled'}}}
            row=b.env_unit_activation_items(root,root,inv,[dict(id='x',state='ready',name=name,files=[name])],set())[0]
            self.assertTrue(row['network_review']);self.assertFalse(row['default_select']);self.assertEqual(row['state'],'ready')


    def test_host_none(self):
        for mode in ('host','none'):
            self.assertEqual(b.env_network_recipe({'NetworkSettings':{'Networks':{mode:{}}}},{'NetworkMode':mode},{}),(mode,{},[]))
        with self.assertRaisesRegex(b.Failure,'MODE_CONFLICT'):b.env_network_recipe(endpoint(),{'NetworkMode':'host'}, {})
        with self.assertRaisesRegex(b.Failure,'PORT_BINDINGS'):b.env_network_recipe({}, {'NetworkMode':'host','PortBindings':{'80/tcp':[{'HostPort':'80'}]}},{})
    def test_legacy_reconstruction(self):
        mode,eps,profiles=b.env_network_recipe(endpoint(),{'NetworkMode':'appnet'}, {})
        self.assertEqual(mode,'appnet');self.assertEqual(eps,{'appnet':{'Aliases':['app','db'],'IPAMConfig':{'IPv4Address':'172.29.51.6'}}})
        self.assertEqual(profiles,[{'name':'appnet','subnet':'172.29.51.0/24','gateway':'172.29.51.1','legacy':True}])
    def test_network_id_normalized(self):
        mode,eps,profiles=b.env_network_recipe(endpoint(),{'NetworkMode':'f'*12},{})
        self.assertEqual(mode,'appnet');self.assertIn('appnet',eps)
    def test_exact_definition_and_dynamic_ip(self):
        inv={'docker':{'networks':[{'Name':'appnet','Id':'f'*64,'Driver':'bridge','Scope':'local','IPAM':{'Driver':'default','Config':[{'Subnet':'172.29.51.0/24','Gateway':'172.29.51.1'}]}}]}}
        mode,eps,profiles=b.env_network_recipe(endpoint(),{'NetworkMode':'appnet'},inv)
        self.assertFalse(profiles[0]['legacy']);self.assertNotIn('IPAMConfig',eps['appnet'])
        inv['docker']['networks'][0]['Driver']='macvlan'
        with self.assertRaisesRegex(b.Failure,'DRIVER_UNSUPPORTED'):b.env_network_recipe(endpoint(),{'NetworkMode':'appnet'},inv)
    def test_invalid_ipam_and_mode(self):
        for mode in ('container:foo','other'):
            with self.assertRaises(b.Failure):b.env_network_recipe(endpoint(),{'NetworkMode':mode},{})
        with self.assertRaises(b.Failure):b.env_network_recipe(endpoint(gateway='172.30.0.1'),{'NetworkMode':'appnet'}, {})
    def test_conflict_prevents_create(self):
        _,_,profiles=b.env_network_recipe(endpoint(),{'NetworkMode':'appnet'}, {})
        cmds=[]
        def docker(*a,**kw):cmds.append(a);return ''
        with self.assertRaisesRegex(b.Failure,'SUBNET_CONFLICT'):b.env_network_ensure(profiles,docker,lambda *a,**kw:json.dumps([{'dst':'172.29.0.0/16'}]))
        self.assertFalse(any('create' in a for a in cmds))
    def test_unrelated_network_preserved(self):
        _,_,profiles=b.env_network_recipe(endpoint(),{'NetworkMode':'appnet'}, {})
        cmds=[]
        def docker(*a,**kw):
            cmds.append(a)
            if a[:2]==('network','ls'):return 'appnet\n'
            return json.dumps([{'Name':'appnet','Driver':'bridge','Scope':'local','IPAM':{'Config':[{'Subnet':'172.29.51.0/24','Gateway':'172.29.51.1'}]}}])
        with self.assertRaisesRegex(b.Failure,'TARGET_NETWORK_CONFLICT'):b.env_network_ensure(profiles,docker)
        self.assertFalse(any('rm' in a or 'create' in a for a in cmds))
    def test_create_reuse_and_verify(self):
        mode,eps,profiles=b.env_network_recipe(endpoint(),{'NetworkMode':'appnet'}, {})
        names=[];label=hashlib.sha256(b'appnet\x00172.29.51.0/24\x00172.29.51.1').hexdigest();cmds=[]
        def docker(*a,**kw):
            cmds.append(a)
            if a[:2]==('network','ls'):return '\n'.join(names)
            if a[:2]==('network','create'):names.append('appnet');return 'a'*64
            if a[:2]==('network','inspect'):return json.dumps([{'Name':'appnet','Driver':'bridge','Scope':'local','Labels':{'com.routerforge.recovery.network':label},'IPAM':{'Config':[{'Subnet':'172.29.51.0/24','Gateway':'172.29.51.1'}]}}])
            if a[0]=='inspect':return json.dumps([{'HostConfig':{'NetworkMode':mode},'NetworkSettings':{'Networks':eps}}])
            self.fail(a)
        self.assertEqual(b.env_network_ensure(profiles,docker,lambda *a,**kw:'[]'),['a'*64]);self.assertEqual(b.env_network_ensure(profiles,docker),[])
        b.env_network_verify('b'*64,mode,eps,docker)
        self.assertEqual(sum(a[:2]==('network','create') for a in cmds),1)


@unittest.skipUnless(os.environ.get('RFS_REQUIRE_DOCKER')=='1','live Docker fixture runs in Linux CI')
class RealNetwork(unittest.TestCase):
    def test_host_and_private_bridge(self):
        # Unique names; no production host changes. Host mode runs only sleep.
        suffix=uuid.uuid4().hex[:12];net='rfs-net-'+suffix;host='rfs-host-'+suffix;app='rfs-app-'+suffix
        def docker(*a,**kw):return subprocess.check_output(['docker','--host','unix:///var/run/docker.sock',*a],text=True).strip()
        # Reserve a daemon-selected subnet, record it, then recreate through the helper.
        seed=docker('network','create',net);row=json.loads(docker('network','inspect',seed))[0];docker('network','rm',seed)
        self.addCleanup(lambda:subprocess.run(['docker','network','rm',net],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=False))
        for name in (host,app):self.addCleanup(lambda n=name:subprocess.run(['docker','rm','-f',n],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=False))
        pool=row['IPAM']['Config'][0];profiles=[{'name':net,'subnet':pool['Subnet'],'gateway':pool['Gateway'],'legacy':False}]
        docker('pull','busybox:1.36.1')
        b.env_network_ensure(profiles,docker)
        eps={net:{'Aliases':['recovered-app']}}
        ident=b.env_docker_create(app,{'Image':'busybox:1.36.1','Cmd':['sleep','60'],'HostConfig':{'NetworkMode':net},'NetworkingConfig':{'EndpointsConfig':eps}})
        docker('start',ident);b.env_network_verify(ident,net,eps,docker)
        ident=b.env_docker_create(host,{'Image':'busybox:1.36.1','Cmd':['sleep','60'],'HostConfig':{'NetworkMode':'host'}})
        docker('start',ident);b.env_network_verify(ident,'host',{},docker)
        docker('rm','-f',app,host);docker('network','rm',net)

if __name__=='__main__':unittest.main()
