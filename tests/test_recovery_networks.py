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
        for mode in ('container:foo','bridge','other'):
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
