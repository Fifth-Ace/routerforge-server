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



class AutonomousRecovery(unittest.TestCase):
    def setUp(self):
        import tempfile
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.src=b.archive_runtime(self.probe)
        self.dst=b.recovery_host(self.probe)
        self.dst.update(live_ssh=[2222],public_ipv4=['1.1.1.1'],route='default dev ens3 src 1.1.1.1')
        self.inv=dict(recovery_runtime=json.loads(json.dumps(self.src)),_destination=self.dst,machine=os.uname().machine)

    def probe(self,*args):
        if args[0]=='ip' and 'address' in args:return json.dumps([dict(ifname='eth0',addr_info=[dict(local='8.8.8.8')])])
        if args[0]=='ip' and 'link' in args:return json.dumps([dict(ifname='wg0',flags=['UP'])])
        if args[0]=='sh' and 'route get' in args[-1]:return 'default dev eth0 src 8.8.8.8'
        if args[0]=='sh' and 'sshd -T' in args[-1]:return '2222'
        if args[0]=='ss' and '-4' in args:
            auto='udp UNCONN 0 0 0.0.0.0:41234 *:* users:(("bot",pid=10,fd=7))'
            if 'autobound' in args:return auto
            return auto+'\ntcp LISTEN 0 1 0.0.0.0:2222 *:* users:(("sshd",pid=22,fd=3))\ntcp LISTEN 0 1 0.0.0.0:8443 *:* users:(("bot",pid=2,fd=9))'
        if args[:3]==('ip','-4','route'):return 'default dev wg0 table 111'
        if args[:3]==('ip','-4','rule'):return '1: from all fwmark 0x1 lookup 111'
        return ''

    def test_offline_endpoints_and_ssh(self):
        src=b.runtime_source(self.inv)
        self.assertEqual(len(src['runtime']['ports']),1)
        self.assertEqual(src['runtime']['tables'],[[4,'111','wg0',True]])
        def target(*args):
            return self.probe(*args).replace('eth0','ens3').replace('8.8.8.8','1.1.1.1').replace('pid=2','pid=99')
        self.assertTrue(b.verify_archive_runtime(src,self.dst,target)['runtime_verified'])
        for before,after in [('2222','2223'),('8443','8442'),('lookup 111','lookup 112'),('wg0','wg1')]:
            with self.assertRaises(b.Failure):
                b.verify_archive_runtime(src,self.dst,lambda *a:target(*a).replace(before,after))

    def test_adapt_private_copy(self):
        cfg=self.root/'app.conf'
        cfg.write_text('bind=8.8.8.8\ninterface=eth0\npeer=8.8.8.8\n')
        external=self.root/'external.txt';external.write_text('bind=8.8.8.8')
        (self.root/'link.conf').symlink_to(external)
        b.prepare_application(self.root,self.inv)
        self.assertEqual(cfg.read_text(),'bind=1.1.1.1\ninterface=ens3\npeer=8.8.8.8\n')
        self.assertEqual(external.read_text(),'bind=8.8.8.8')
        self.assertTrue(self.inv['_ip_review'])

    def test_venv_abi(self):
        (self.root/'bin').mkdir()
        (self.root/'bin/python').symlink_to(sys.executable)
        cfg=self.root/'pyvenv.cfg'
        cfg.write_text('version = '+sys.version.split()[0])
        b.prepare_application(self.root,self.inv)
        cfg.write_text('version = 2.7.18')
        with self.assertRaisesRegex(b.Failure,'VENV_REBUILD_REQUIRED'):b.prepare_application(self.root,self.inv)

    def test_deferred_and_legacy(self):
        user=dict(name='bot',home='/home/bot',uid=1100)
        base=self.root/'home/bot/.config/systemd/user'
        wants=base/'default.target.wants';wants.mkdir(parents=True)
        (base/'bot.service').write_text('[Service]\nExecStart=/bin/true\n')
        (wants/'bot.service').symlink_to('../bot.service')
        rows=[dict(kind='data',id='a'*24,account=user,state='ready'),dict(kind='unit',id='b'*24,name='app.service',state='ready',enabled=True)]
        self.inv['linger']=['bot']
        b.recovery_options(self.root,self.inv,rows,set(),[])
        self.assertFalse(rows[1]['enabled'])
        self.assertEqual(next(x for x in rows if x['kind']=='service-start')['depends'],['b'*24])
        user_item=next(x for x in rows if x['kind']=='user-services')
        self.assertFalse(user_item['default_select'])
        self.assertEqual(user_item['units'],['bot.service'])
        notes=[];legacy=[]
        b.recovery_options(self.root,{},legacy,set(),notes)
        self.assertFalse(legacy);self.assertIn('unavailable',notes[0])

    def test_network_rollback(self):
        from unittest.mock import patch
        import migration as m
        with patch.object(m,'network') as network,patch.object(m,'firewall_restore') as undo,patch.object(m,'firewall_snapshot',return_value=self.src['runtime']['firewall']),patch.object(b,'verify_destination',side_effect=b.Failure('SSH')):
            with self.assertRaisesRegex(b.Failure,'SSH'):b.recover_network(self.root,self.src,self.dst,self.root)
            undo.assert_called_once_with(self.root)
            self.assertTrue(network.call_args.kwargs['undo'])

    def test_resume_failed_retry(self):
        from unittest.mock import patch
        def row(state):return dict(operation='recovery-deploy',snapshot='x',state='success',deployment=dict(items=[dict(id='n',state=state)]))
        with patch.object(b,'runs',return_value=[row('failed'),row('success')]):
            self.assertFalse(b.deploy_completed(None,'x'))

class Networks(unittest.TestCase):
    def test_restart_after_activation_is_incomplete(self):
        from unittest.mock import patch
        item=dict(id='a',kind='container',name='bot',start=True)
        report=dict(items=[dict(id='a',state='success')])
        incomplete={}
        counts=iter(['3','4'])
        with patch.object(b.time,'sleep'):
            b.final_health([item],report,incomplete,lambda *a,**kw:next(counts),observe=True)
        self.assertEqual(incomplete,{'a':'bot'})
        self.assertEqual(report['items'][0]['error'],'DEPLOY_RUNTIME_RESTARTING')

    def test_shared_runtime(self):
        for line,expected in [('running none','ready'),('running healthy','ready'),
                              ('paused healthy','failed'),('running unhealthy','failed'),
                              ('restarting none','waiting'),('running starting','waiting'),('','failed')]:
            self.assertEqual(b.docker_health_line(line),expected)
        self.assertIsNone(b.source_running({}))
        self.assertIsNone(b.source_running({'commands':{'running_services':{'ok':False,'names':[]}}}))
        self.assertEqual(b.source_running({'commands':{'running_services':{'ok':True,'names':[]}}}),set())

    def test_offline_runtime_inventory(self):
        from unittest.mock import patch
        def run(argv,**kw):
            out=''
            if 'list-units' in argv and '--state=running' in argv:
                out='bot.service loaded active running private description'
            if 'address' in argv:
                out=json.dumps([dict(ifname=n,addr_info=[dict(local=a)]) for n,a in [('eth0','8.8.8.8'),('wg0','1.1.1.1')]])
            return subprocess.CompletedProcess(argv,0,out)
        with patch.object(b.subprocess,'run',run),patch.object(b,'docker_inventory',return_value={}):
            inv=json.loads(json.dumps(b.system_inventory()))
        self.assertEqual(b.source_running(inv),{'bot.service'})
        self.assertEqual(inv['public_addresses']['4'],['8.8.8.8'])
        self.assertNotIn('private description',str(inv))


    def test_service_baselines_are_scoped_and_unknown_is_not_healthy(self):
        output='lucx.service loaded failed failed Reapply\nother.service loaded failed failed Other\n'
        src=b.service_failures(output)
        self.assertEqual(src,{'lucx.service','other.service'})
        self.assertIsNone(b.service_failures('unrecognized format'))
        self.assertEqual(b.service_snapshot(lambda *a,**kw:''),set())
        def offline(*a,**kw):raise b.Failure('offline')
        self.assertIsNone(b.service_snapshot(offline))
        items=[dict(kind='unit-definition',name='lucx.service'),dict(kind='schedule',timer=True,service='worker.service')]
        inv={'commands':{'failed_services':dict(ok=True,names=sorted(src))}}
        row=b.service_comparison(items,inv,src|{'worker.service'},src)
        self.assertEqual(row,dict(source=['lucx.service'],before=['lucx.service'],current=['lucx.service','worker.service'],monitored=2))
        self.assertIsNone(b.service_comparison(items,{},set())['source'])
        self.assertIsNone(b.service_comparison(items,inv,None)['current'])

    def test_inventory_failed_unit_names_only(self):
        from unittest.mock import patch
        def run(argv,**kw):
            return subprocess.CompletedProcess(argv,0,'foo.service loaded failed failed private description\n' if argv==b.FAILED_SERVICES else '')
        with patch.object(b.subprocess,'run',run),patch.object(b,'docker_inventory',return_value={}):
            record=b.system_inventory()['commands']['failed_services']
        self.assertEqual(record['names'],['foo.service'])
        self.assertNotIn('private description',str(record))

    def test_existing_content_without_mutation(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            src=Path(tmp)/'src';dst=Path(tmp)/'dst'
            for folder in (src,dst):
                (folder/'etc/app').mkdir(parents=True)
                (folder/'etc/app/config').write_bytes(b'abc')
            item=dict(id='data',kind='data',state='TARGET_EXISTS',name='/etc/app')
            same=lambda:b.existing_content_matches(src,dst,[item])
            self.assertEqual(same(),{'data'})
            self.assertEqual(item['state'],'TARGET_EXISTS')
            f=dst/'etc/app/config'
            f.write_bytes(b'xyz')
            self.assertEqual(same(),set())
            f.write_bytes(b'abc')
            f.chmod(0o700)
            self.assertEqual(same(),set())
            f.unlink();f.symlink_to(src/'etc/app/config')
            self.assertEqual(same(),set())
            self.assertTrue(f.is_symlink())

    @unittest.skipUnless(__import__('shutil').which('zstd') and __import__('shutil').which('tar'),'requires zstd and tar')
    def test_live_state_pinned_before_tar_and_verified(self):
        import io,tempfile
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as tmp:
            base=Path(tmp).resolve();work=base/'work';work.mkdir()
            src=base/'app';src.mkdir();p=src/'attack-stats.json';p.write_bytes(b'{"rows":{}}')
            meta=dict(type='server-direct-backup-v1',snapshot='a'*64,time='now',paths=[str(src)])
            (work/b.MARKER).write_text(json.dumps(meta))
            wire=io.BytesIO()
            original=b.rff_pack_command
            def changing(cmd,*args):
                p.write_bytes(b'{"updated":true}')
                return original(cmd,*args)
            with patch.object(b,'STATE_PREFIXES',(str(src)+'/',)),patch.object(b,'rff_pack_command',changing):
                b.direct_pack(dict(sources=[str(src)],excludes=[]),work,wire,'fast',None)
            self.assertEqual(b.rff_verify(io.BytesIO(wire.getvalue()),io.BytesIO(),work,None)['live_changes'],0)
            record=json.loads((work/'source-hashes').read_text())
            self.assertEqual(record[:3],[str(p),None,hashlib.sha256(b'{"rows":{}}').hexdigest()])
            record[2]='0'*64
            (work/'source-hashes').write_text(json.dumps(record)+'\n')
            with self.assertRaisesRegex(b.RFFError,'FROZEN_CHECKSUM'):
                b.rff_verify(io.BytesIO(wire.getvalue()),io.BytesIO(),work,None)

    def test_freeze_limits_and_links(self):
        import tempfile
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as tmp,patch.object(b,'STATE_PREFIXES',(tmp,)):
            root=Path(tmp);p=root/'a.json';p.write_bytes(b'{}')
            quota=[2,1]
            self.assertIsNone(b.freeze_state_file(p,root/'copies',quota))
            quota[1]=100
            link=root/'b.json';link.symlink_to(p)
            self.assertIsNone(b.freeze_state_file(link,root/'copies',quota))
            os.link(p,root/'hard')
            self.assertIsNone(b.freeze_state_file(p,root/'copies',quota))
            self.assertEqual(quota,[2,100])

    def test_existing_match_does_not_hide_unverified_services(self):
        import tempfile,contextlib,io
        from unittest.mock import patch
        items=[dict(id='a'*24,kind='schedule',name='demo',state='ready'),
               dict(id='b'*24,kind='data',name='/opt/app',state='TARGET_EXISTS'),
               dict(id='c'*24,kind='unit-definition',name='app.service',state='TARGET_EXISTS',conflicts=['/etc/default/app'])]
        plan=dict(items=items,digest='c'*64,not_migrated=[],not_migrated_count=0)
        data=dict(id='d'*32,snapshot='e'*32,deploy_digest=plan['digest'],deploy_items=['a'*24])
        with tempfile.TemporaryDirectory() as tmp,contextlib.ExitStack() as stack:
            src=Path(tmp)/'src';dst=Path(tmp)/'dst'
            for folder in (src,dst):
                (folder/'opt/app').mkdir(parents=True)
                (folder/'opt/app/state').write_bytes(b'abc')
                (folder/'etc/systemd/system').mkdir(parents=True)
                (folder/'etc/systemd/system/app.service').write_bytes(b'[Unit]')
            for fn,value in [('deploy_stage',(src,{},{})),('deploy_plan',plan),('deploy_dependencies',None),('deploy_control_state',[]),('env_cron_restore',{}),('run_path',Path(tmp)/'run.json')]:
                stack.enter_context(patch.object(b,fn,return_value=value))
            stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            b.deploy_execute(None,data,dst,lambda *a,**kw:'')
            report=json.loads((Path(tmp)/'run.json').read_text())['deployment']
            self.assertEqual(report['matching_content'],['/opt/app'])
            self.assertEqual(report['unavailable_count'],1)
            self.assertEqual(report['unavailable'][0]['name'],'app.service')
            self.assertEqual(report['selected_items_verified'],1)

    def test_awg2_portable_host_and_running_tunnel(self):
        import tempfile
        from unittest.mock import patch
        name='amnezia-awg2';ident='e'*64;image='sha256:'+'1'*64
        host=dict(NetworkMode='bridge',CapAdd=['CAP_NET_ADMIN','CAP_SYS_MODULE'],
                  Sysctls={'net.ipv4.conf.all.src_valid_mark':'1'},Privileged=True,Runtime='runc',IpcMode='private',
                  CgroupnsMode='private',SecurityOpt=['label=disable'],ConsoleSize=[0,0],
                  Binds=['/lib/modules:/lib/modules'],ShmSize=67108864,LogConfig={'Type':'json-file','Config':{}},
                  PortBindings={'55555/udp':[dict(HostIp='',HostPort='55555')]},RestartPolicy={'Name':'unless-stopped'})
        cfg=dict(ID=ident,Name='/'+name,Config={'Image':name},Image=image,NetworkSettings={'Networks':{'bridge':{}}},
                 MountPoints={'/lib/modules':dict(Source='/lib/modules',Type='bind',Mode=None,RW=True)})
        inv={'docker':{'containers':[dict(name=name,status='Up 5 minutes')]}}
        with tempfile.TemporaryDirectory() as d:
            root=Path(d).resolve();folder=root/'var/lib/docker/containers'/ident;folder.mkdir(parents=True)
            (folder/'config.v2.json').write_text(json.dumps(cfg))
            (folder/'hostconfig.json').write_text(json.dumps(host))
            mount=root/'var/lib/docker/image/overlay2/layerdb/mounts'/ident
            mount.mkdir(parents=True);(mount/'mount-id').write_text(ident)
            (root/'var/lib/docker/overlay2'/ident/'diff').mkdir(parents=True)
            created=[]
            def create(n,body):
                self.assertEqual(n,name)
                sent=body['HostConfig']
                self.assertIs(sent['Privileged'],False)
                self.assertNotIn('SecurityOpt',sent)
                self.assertEqual(sent['CapAdd'],['NET_ADMIN'])
                self.assertNotIn('Binds',sent)
                self.assertEqual(sent['Mounts'],[dict(Type='bind',Source='/usr/lib/modules',Target='/lib/modules',ReadOnly=True)])
                for key in ('PortBindings','RestartPolicy','Sysctls','NetworkMode'):self.assertEqual(host[key],sent[key])
                created.append(n)
                return 'c'*64
            def call(a,**kw):
                if a[0]=='nsenter':
                    self.assertEqual(a[1:5],['--target','4567','--net','--'])
                    return json.dumps([dict(flags=['UP'],linkinfo=dict(info_kind='amneziawg'))])
                if a[3] in ('ps','volume','start'):return ''
                if a[3]=='image':return image
                if a[3]=='inspect':return 'running 4567 false' if '.State.Pid' in a[5] else 'running none'
                self.fail(a)
            with patch.object(b,'env_host_modules',return_value='/usr/lib/modules'),patch.object(b,'awg_loaded',return_value=True):
                item=b.env_standalone_items(root,inv,[],set())[0]
                self.assertEqual(item['state'],'ready',item)
                self.assertTrue(item['awg_adapted'])
                self.assertFalse(item['default_select'])
                row=b.env_container_restore(root,item,inv,[],root,call,create)
                self.assertEqual(created,[name]);self.assertEqual(row['awg_interface'],'up')
                host['SecurityOpt'].append('other=private-value')
                (folder/'hostconfig.json').write_text(json.dumps(host))
                rejected=b.env_standalone_items(root,inv,[],set())[0]
                self.assertEqual(rejected['host_option'],'SecurityOpt')
                self.assertNotIn('private-value',str(rejected))
                host['CapAdd']=['NET_ADMIN']
                (folder/'hostconfig.json').write_text(json.dumps(host))
                self.assertEqual(b.env_standalone_items(root,inv,[],set())[0]['host_option'],'Privileged, SecurityOpt')
                host['CapAdd']=['NET_ADMIN','SYS_MODULE']
                host['SecurityOpt']=['label=disable']
                self.assertFalse(b.awg_portable_profile('generic',host,cfg['MountPoints'],'bridge'))
                self.assertFalse(b.awg_portable_profile(name,host,cfg['MountPoints'],'host'))
                self.assertFalse(b.awg_portable_profile(name,host,{},'bridge'))

    def test_awg_interface_not_just_a_running_container(self):
        from unittest.mock import patch
        def docker(*a,**kw):return 'running 125 false'
        def unavailable(*a,**kw):raise b.Failure('nsenter unavailable')
        self.assertEqual(b.awg_interface_status('container',docker,unavailable),'unverified')
        with self.assertRaisesRegex(b.Failure,'AWG_RUNTIME_FAILED'):
            b.awg_interface_status('container',lambda *a,**kw:'running 125 true',unavailable)
        with patch.object(b.time,'monotonic',side_effect=[0,31]):
            status=b.awg_interface_status('container',docker,lambda *a,**kw:'[{"flags":["UP"],"linkinfo":{"info_kind":"veth"}}]')
        self.assertEqual(status,'not-up')
        item=dict(kind='container',id='a',start=True,name='amnezia-awg2')
        for status in ('not-up','unverified','up'):
            row=dict(id='a',state='success',awg_interface=status)
            failed={}
            b.final_health([item],dict(items=[row]),failed,lambda *a,**kw:'running none')
            self.assertEqual(bool(failed),status=='not-up')
            self.assertEqual(bool(row.get('health_verified')),status=='up')

    def test_docker_options_are_visible_before_existing_targets(self):
        import tempfile,contextlib,io
        from unittest.mock import patch
        items=[dict(id='a'*24,kind='schedule',name='demo',state='ready')]
        items.extend(dict(id=str(i),kind='data',name='/opt/old'+str(i),state='TARGET_EXISTS') for i in range(50))
        items.append(dict(id='b'*24,kind='container',name='extra',state='DEPLOY_CONTAINER_HOST_OPTION_UNSUPPORTED',host_option='Privileged, SecurityOpt'))
        plan=dict(items=items,digest='c'*64,not_migrated=[],not_migrated_count=0)
        data=dict(id='d'*32,snapshot='e'*32,deploy_digest=plan['digest'],deploy_items=['a'*24])
        with tempfile.TemporaryDirectory() as tmp,contextlib.ExitStack() as stack:
            for fn,value in [('deploy_stage',(Path(tmp),{},{})),('deploy_plan',plan),('deploy_dependencies',None),('deploy_control_state',[]),('env_cron_restore',{}),('run_path',Path(tmp)/'run.json')]:
                stack.enter_context(patch.object(b,fn,return_value=value))
            log=stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            b.deploy_execute(None,data,Path(tmp),lambda *a,**kw:'')
            self.assertEqual(data['deployment']['unavailable'][0]['host_option'],'Privileged, SecurityOpt')
            self.assertEqual(data['deployment']['unavailable_count'],51)
            self.assertIn('DEPLOY_CONTAINER_HOST_OPTION_UNSUPPORTED / Privileged, SecurityOpt',log.getvalue())

    def test_inventory_preserves_bridge_options(self):
        from unittest.mock import patch
        opts={'com.docker.network.driver.mtu':'1420','com.docker.network.bridge.name':'amn0'}
        row=dict(Name='appnet',Id='f'*64,Driver='bridge',Scope='local',Options=opts,
                 IPAM=dict(Driver='default',Config=[dict(Subnet='172.29.51.0/24',Gateway='172.29.51.1')]))
        def capture():
            replies=[subprocess.CompletedProcess([],0,s) for s in ('','','net1\n',json.dumps(row))]
            with patch.object(b.Path,'exists',return_value=True),patch.object(b.shutil,'which',return_value='/usr/bin/docker'),patch.object(b.subprocess,'run',side_effect=replies):
                return {'docker':b.docker_inventory()}
        inv=capture()
        profile=b.env_network_recipe(endpoint(),{'NetworkMode':'appnet'},inv)[2][0]
        self.assertEqual(profile['options'],opts)
        self.assertFalse(profile['legacy'])
        opts['unknown']='private-value'
        inv=capture()
        self.assertNotIn('private-value',json.dumps(inv))
        with self.assertRaisesRegex(b.Failure,'BRIDGE_OPTIONS_UNSUPPORTED'):
            b.env_network_recipe(endpoint(),{'NetworkMode':'appnet'},inv)

    def test_old_awg_bridge(self):
        import tempfile
        from unittest.mock import patch
        net='amnezia-dns-net'
        row=dict(Name=net,Id='f'*64,Driver='bridge',Scope='local',EnableIPv6=False,Internal=False,Options=True,
                 IPAM=dict(Driver='default',Options=False,Config=[dict(Subnet='172.29.172.0/24',Gateway='172.29.172.1',UnsupportedOptions=False)]))
        name='amnezia-awg2';ident='e'*64
        inv=dict(docker=dict(networks=[row],containers=[dict(name=name,status='Up 5 minutes')]))
        cfg=endpoint(net,'172.29.172.2','172.29.172.1')
        cfg.update(Name='/'+name,Config={'Image':name},Image='sha256:'+ident,MountPoints={'/lib/modules':dict(Source='/lib/modules',Type='bind',RW=True)})
        host=dict(NetworkMode=net,CapAdd=['NET_ADMIN','SYS_MODULE'])
        mode,eps,profiles=b.env_network_recipe(cfg,host,inv)
        self.assertEqual(profiles,[dict(name=net,legacy=True,options_missing=True,subnet='172.29.172.0/24',gateway='172.29.172.1')])
        self.assertNotIn('IPAMConfig',eps[net])
        with tempfile.TemporaryDirectory() as d:
            root=Path(d).resolve()
            (root/'var/lib/docker/containers'/ident).mkdir(parents=True)
            diff=root/'diff';diff.mkdir()
            with patch.object(b,'env_container_config',return_value=(cfg,host)),patch.object(b,'env_overlay_diff',return_value=diff),patch.object(b,'env_host_modules',return_value='/usr/lib/modules'),patch.object(b,'awg_action',return_value='loaded'):
                item=b.env_standalone_items(root,inv,[],set())[0]
                self.assertEqual(item['state'],'ready')
                self.assertTrue(item['network_defaults'] and item['network_review'])
                self.assertFalse(item['default_select'])
                spec=b.env_container_spec(root,ident,name,inv,[],planned=True)[0]
                self.assertEqual(spec['HostConfig']['CapAdd'],['NET_ADMIN'])
                self.assertTrue(spec['HostConfig']['Mounts'][0]['ReadOnly'])
        row['Internal']=True
        with self.assertRaisesRegex(b.Failure,'DRIVER_UNSUPPORTED'):b.env_network_recipe(cfg,host,inv)
        row.update(Internal=False,Options=False)
        self.assertFalse(b.env_network_recipe(cfg,host,inv)[2][0]['legacy'])

    def stats_fixture(self):
        import tempfile
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup)
        base=Path(temp.name).resolve()
        root=base/'stage';target=base/'target'
        src=root/b.ANTISCAN_STATE[1:];dst=target/b.ANTISCAN_STATE[1:]
        (target/'run').mkdir(parents=True)
        script=target/'usr/local/bin/antiscan-aggregate-logs.sh'
        script.parent.mkdir(parents=True)
        script.write_text('state = json.loads(state_path.read_text(encoding="utf-8"))\n# '+b.ANTISCAN_STATE)
        for f in (src,dst):f.parent.mkdir(parents=True)
        src.write_text('{"version":1,"rows":{"v4":{}}}')
        dst.write_bytes(bytes.fromhex('0fff89040102ff8a')+b'old');dst.chmod(0o600)
        return root,target,src,dst

    def test_stats_selected_timer_backup_verify_retry(self):
        root,target,src,dst=self.stats_fixture()
        original=dst.read_bytes()
        timer='antiscan-aggregate.timer';service='antiscan-aggregate.service'
        for folder in (root,target):
            u=folder/'etc/systemd/system';(u/'timers.target.wants').mkdir(parents=True)
            (u/service).write_text('[Service]\nExecStart=/usr/local/bin/antiscan-aggregate-logs.sh\n')
            (u/'timers.target.wants'/timer).symlink_to('../'+timer)
            (u/timer).write_text('[Timer]\nOnBootSec=1min\n[Install]\nWantedBy=timers.target\n')
        items=[dict(kind='unit-definition',name=service,state='restored',id='s')]
        completed={b.deploy_item_id('schedule','/etc/systemd/system/'+timer)}
        b.recovery_timers(root,target,items,completed,[])
        item=items[-1]
        self.assertEqual(item['state'],'ready')
        self.assertTrue(item['stats_repair'])
        self.assertFalse(item['default_select'])
        self.assertEqual(dst.read_bytes(),original)
        calls=[]
        def run(args,**kw):
            calls.append(args)
            if args[1]=='start':self.assertEqual(src.read_bytes(),dst.read_bytes())
            return {'is-active':'active','is-enabled':'enabled','show':'loaded\ninactive\nsuccess'}.get(args[1])
        result=b.restore_timer(root,item,target,run)
        self.assertTrue(result['execution_verified'])
        self.assertEqual(Path(result['stats_backup']).read_bytes(),original)
        self.assertEqual(dst.stat().st_mode&0o777,0o600)
        self.assertIn(['systemctl','start',service],calls)
        b.recovery_timers(root,target,items,completed,[])
        self.assertEqual(items[-1]['state'],'restored')
        self.assertNotIn('stats_repair',items[-1])

    def test_stats_failed_replace_keeps_original_and_allows_retry(self):
        from unittest.mock import patch
        root,target,src,dst=self.stats_fixture()
        item=b.stats_repair_plan(root,target);original=dst.read_bytes()
        with patch.object(b.os,'replace',side_effect=OSError('no space')):
            with self.assertRaises(OSError):b.restore_stats(root,target,item)
        self.assertEqual(list(dst.parent.iterdir()),[dst])
        self.assertEqual(dst.read_bytes(),original)
        self.assertEqual(b.stats_repair_plan(root,target),item)
        self.assertEqual(b.restore_stats(root,target,item).read_bytes(),original)

    def test_stats_refuse_changed_or_unknown(self):
        root,target,src,dst=self.stats_fixture()
        item=b.stats_repair_plan(root,target);self.assertTrue(item)
        original=dst.read_bytes()
        for bad in (b'\xff',b'{}',b'{"version":1,"rows":[]}',b'{"version":1,"rows":{},"rows":{}}'):
            src.write_bytes(bad)
            self.assertFalse(b.stats_repair_plan(root,target))
        src.write_text('{"version":1,"rows":{}}')
        with self.assertRaisesRegex(b.Failure,'STATS_CHANGED'):b.restore_stats(root,target,item)
        self.assertEqual(dst.read_bytes(),original)
        item=b.stats_repair_plan(root,target)
        dst.write_bytes(original+b'changed')
        with self.assertRaisesRegex(b.Failure,'STATS_CHANGED'):b.restore_stats(root,target,item)
        dst.write_bytes(src.read_bytes())
        self.assertFalse(b.stats_repair_plan(root,target))
        dst.write_bytes(b'unknown')
        self.assertFalse(b.stats_repair_plan(root,target))
        self.assertEqual(list(dst.parent.iterdir()),[dst])

    def test_preflight_has_size_and_accepts_legacy(self):
        import tempfile
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as tmp,patch.object(b.shutil,'disk_usage') as usage:
            usage.return_value.free=120
            b.recovery_precheck(Path(tmp),Path(tmp),dict(bytes=70))
            with self.assertRaisesRegex(b.RFFError,'RECOVERY_INSUFFICIENT_SPACE / 140 / 120'):
                b.recovery_precheck(Path(tmp),Path(tmp),dict(bytes=70,required_stage_bytes=70))

    def test_worker_step_times(self):
        from unittest.mock import patch
        with patch.object(b.time,'monotonic',side_effect=[1,8,11]):
            b.RFFProgress.reset_worker()
            b.RFFProgress.tick('recovery-extract')
            b.RFFProgress.tick('recovery-check-files')
            self.assertEqual(b.RFFProgress.finish_worker(),{'recovery-extract':7,'recovery-check-files':3})

    def test_existing_container_excluded_and_late_conflict(self):
        item=dict(name='mtproxyl',state='ready',source_id='a'*64,awg_action='archive-dkms')
        calls=[]
        def docker(argv,**kw):
            calls.append(argv)
            return 'mtproxyl\n'
        b.env_existing_containers([item],docker)
        self.assertEqual(item['state'],'TARGET_EXISTS')
        with self.assertRaisesRegex(b.Failure,'DEPLOY_CONTAINER_EXISTS'):
            b.env_container_restore(None,item,{},[],None,docker)
        self.assertEqual([x[3] for x in calls],['ps','ps'])

    def test_bridge_option_roundtrip(self):
        opts={'com.docker.network.driver.mtu':'1420','com.docker.network.bridge.enable_icc':'false'}
        row=dict(Name='appnet',Id='f'*64,Driver='bridge',Scope='local',Options=opts,
                 IPAM=dict(Config=[dict(Subnet='172.29.51.0/24',Gateway='172.29.51.1')]))
        inv={'docker':{'networks':[row]}}
        profiles=b.env_network_recipe(endpoint(),{'NetworkMode':'appnet'},inv)[2]
        def docker(*args,**kwargs):
            if args[1]=='ls':return ''
            if args[1]=='create':
                for k,v in opts.items():self.assertIn(k+'='+v,args)
                row['Labels']=dict([args[args.index('--label')+1].split('=',1)])
                return 'c'*64
            self.assertEqual(args[1],'inspect')
            return json.dumps([row])
        self.assertEqual(b.env_network_ensure(profiles,docker,lambda *a,**kw:'[]'),['c'*64])
        opts['unknown']='foo'
        with self.assertRaisesRegex(b.Failure,'DRIVER_UNSUPPORTED'):
            b.env_network_recipe(endpoint(),{'NetworkMode':'appnet'},inv)

    def test_merge_existing_link_preserved(self):
        import tempfile,shutil
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as d:
            root=Path(d).resolve();target=root/'dst'
            for base in (root,target):
                folder=base/'opt/demo';folder.mkdir(parents=True)
                (folder/'current').symlink_to('app')
            (root/'opt/demo/app').write_text('ok')
            def copy_fixture(source,dest,call,excludes=()):
                self.assertFalse(excludes)
                shutil.copytree(source,dest,symlinks=True,dirs_exist_ok=True)
            with patch.object(b,'deploy_rsync',copy_fixture),patch.object(b,'deploy_sqlite',return_value=0):
                item=dict(name='/opt/demo',policy='missing-only')
                b.env_merge_restore(root,item,target,{})
                self.assertEqual(os.readlink(folder/'current'),'app')
                self.assertEqual((folder/'app').read_text(),'ok')
                (root/'opt/demo/other').symlink_to('/etc/shadow')
                with self.assertRaisesRegex(b.Failure,'SYMLINK_REQUIRES_REVIEW'):
                    b.env_merge_restore(root,item,target,{})
                self.assertFalse((folder/'other').is_symlink())

    def test_timer_retry_latest_failure(self):
        from unittest.mock import patch
        def row(state):
            item=dict(id='timer',timer=True,schedule_installed=True,state=state,error='DEPLOY_TIMER_SERVICE_FAILED / demo.service')
            return dict(operation='recovery-deploy',snapshot='stage',state='success',deployment=dict(items=[item]))
        with patch.object(b,'runs',return_value=[row('failed'),row('success')]):
            self.assertNotIn('timer',b.deploy_completed(None,'stage'))
        with patch.object(b,'runs',return_value=[row('success'),row('failed')]):
            self.assertIn('timer',b.deploy_completed(None,'stage'))

    def test_schedule_created_after_plan(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve();target=root/'target'
            name='/etc/cron.d/atop'
            for folder in (root,target):(folder/'etc/cron.d').mkdir(parents=True)
            src=root/name[1:];dst=target/name[1:]
            src.write_bytes(b'0 * * * * root /bin/true\n')
            item=b.env_cron_items(root,target,set(),[])[0][0]
            dst.write_bytes(b'# packaged\n'+src.read_bytes())
            self.assertTrue(b.env_cron_restore(root,item,target)['reused'])
            self.assertEqual(b.env_cron_items(root,target,set(),[])[0][0]['state'],'restored')
            dst.write_bytes(src.read_bytes()*2)
            with self.assertRaisesRegex(b.Failure,'TARGET_CHANGED'):b.env_cron_restore(root,item,target)

    def test_timer_created_after_plan(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve();target=root/'target'
            for folder in (root,target):
                u=folder/'etc/systemd/system';(u/'timers.target.wants').mkdir(parents=True)
                (u/'demo.service').write_text('[Service]\nExecStart=/bin/true\n')
                (u/'timers.target.wants/demo.timer').symlink_to('../demo.timer')
                (u/'demo.timer').write_text('[Timer]\nOnBootSec=1min\n[Install]\nWantedBy=timers.target\n')
            items=[dict(kind='unit',name='demo.service',state='restored',id='s')]
            b.recovery_timers(root,target,items,set(),[])
            item=items[-1];self.assertEqual(item['state'],'ready')
            calls=[]
            def run(args,**kw):
                calls.append(args[1])
                return {'is-active':'active','is-enabled':'enabled'}.get(args[1])
            self.assertTrue(b.restore_timer(root,item,target,run)['enabled'])
            def fail(args,**kw):
                if args[1]=='enable':raise b.Failure('ENABLE_FAILED')
                calls.append(args[1])
            with self.assertRaisesRegex(b.Failure,'ENABLE_FAILED'):b.restore_timer(root,item,target,fail)
            self.assertNotIn('disable',calls)
            dst=u/'demo.timer';self.assertTrue(dst.exists())
            dst.write_text('other')
            with self.assertRaisesRegex(b.Failure,'TIMER_CHANGED'):b.restore_timer(root,item,target,run)

    def test_dkms_kernel_link(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve()
            for v in ('abc','def'):
                src=root/('usr/src/amneziawg-'+v);src.mkdir(parents=True)
                for name in ('Makefile','dkms.conf'):(src/name).write_text('fixture')
            d=root/'var/lib/dkms/amneziawg';d.mkdir(parents=True)
            arch=os.uname().machine
            (d/('kernel-6.8-old-'+arch)).symlink_to('abc/6.8-old/'+arch)
            inv=dict(os_release=Path('/etc/os-release').read_text(),kernel='6.8-old')
            self.assertEqual(b.archived_awg(root,inv)['version'],'abc')
            inv['kernel']='other'
            with self.assertRaisesRegex(b.Failure,'AMBIGUOUS'):b.archived_awg(root,inv)

    def test_rff_recovery_plan_contains_selected_dkms_source(self):
        import tempfile
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve();source=root/'usr/src/demo-1';source.mkdir(parents=True)
            (source/'Makefile').write_text('fixture');(source/'dkms.conf').write_text('fixture')
            inventory={'dkms_required':[dict(name='demo',version='1',source='/usr/src/demo-1',
                                              built_modules=['demo'],autoinstall=True,required=True)]}
            items=[];omitted=[]
            with patch.object(b,'dkms_tree_hash',return_value='digest'):
                b.recovery_options(root,inventory,items,set(),omitted)
            row=next(x for x in items if x['kind']=='dkms')
            self.assertEqual((row['name'],row['version'],row['source'],row['sha256']),
                             ('demo','1','/usr/src/demo-1','digest'))
            self.assertTrue(row['default_select'])

    def test_capture_diagnostics(self):
        import io
        for a,bcode,msg,expected in [(2,0,b'tar: gone: Cannot stat: No such file or directory\n','Cannot stat'),(1,0,b'tar: file shrank\n','shrank'),(1,0,b'','tar rc=1'),(-13,1,b'','zstd rc=1'),(1,0,b'tar: a: file changed as we read it\ntar: unknown\n','unknown')]:
            with self.assertRaisesRegex(b.RFFError,expected):
                b.pack_status(a,bcode,io.BytesIO(msg),io.BytesIO(b'compress failed'),[])

    @unittest.skipUnless(__import__('shutil').which('zstd') and __import__('shutil').which('tar'),'needs GNU tar and zstd')
    def test_live_archive_growth_and_corruption(self):
        import tempfile,io
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve();work=root/'job';work.mkdir()
            src=root/'app';src.mkdir();log=src/'access.log';log.write_bytes(b'log\n'*300000)
            meta=dict(type='server-direct-backup-v1',snapshot='a'*64,time='now',paths=[str(src)])
            (work/b.MARKER).write_text(json.dumps(meta))
            wire=io.BytesIO()
            original=b.rff_pack_command
            def changing(cmd,*args):
                with log.open('ab') as extra:extra.write(b'between scan and pack\n')
                # GNU tar's checkpoint runs after the first records have been read.
                cmd=cmd[:1]+['--checkpoint=10','--checkpoint-action=exec=if [ "$TAR_CHECKPOINT" = 10 ]; then echo more >> "$RFF_TEST_LOG"; fi']+cmd[1:]
                return original(cmd,*args)
            with patch.dict(os.environ,RFF_TEST_LOG=str(log)),patch.object(b,'rff_pack_command',changing):
                b.direct_pack(dict(sources=[str(src)],excludes=[]),work,wire,'fast',None)
            self.assertTrue((work/'live-tar').exists())
            self.assertEqual(b.rff_verify(io.BytesIO(wire.getvalue()),io.BytesIO(),work,None)['snapshot'],meta)
            record=json.loads((work/'source-hashes').read_text())
            record[2]='0'*64
            (work/'source-hashes').write_text(json.dumps(record)+'\n')
            with self.assertRaisesRegex(b.RFFError,'RFF_SCAN_UNSTABLE_FILE'):
                b.rff_verify(io.BytesIO(wire.getvalue()),io.BytesIO(),work,None)

    @unittest.skipUnless(__import__('shutil').which('zstd') and __import__('shutil').which('tar'),'requires zstd and tar')
    def test_application_rff_fresh_target_then_resume(self):
        import tempfile,io
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as tmp:
            base=Path(tmp).resolve();engine=b.Engine(base/'engine')
            work=base/'work';tree=work/'payload';target=base/'new'
            (work/'entry').mkdir(parents=True)
            for x in (tree,target):
                for sub in ('etc/systemd/system','usr/local/bin','opt','root','var/lib'):(x/sub).mkdir(parents=True,exist_ok=True)
            (tree/'etc/passwd').write_text('root:x:0:0:root:/root:/bin/bash\n')
            (tree/'etc/group').write_text('root:x:0:\n')
            cmd='usr/local/bin/fixture'
            (tree/cmd).write_bytes(b'#!/bin/sh\nexit 0\n');(tree/cmd).chmod(0o755)
            app=tree/'opt/example';app.mkdir();(app/'state').write_bytes(b'\x00\xffpersistent')
            cap=tree/'var/lib/routerforge-server/backup-engine-capture'/('a'*32);cap.mkdir(parents=True)
            (cap/'manifest.json').write_text(json.dumps({'scope':{'mode':'full','sources':['/']},'databases':[]}))
            release=Path('/etc/os-release').read_text()
            (cap/'system-inventory.json').write_text(json.dumps({'os_release':release,'host':'source'}))
            meta=dict(type='server-direct-backup-v1',snapshot='b'*64,time='now',paths=['/'])
            (work/b.MARKER).write_text(json.dumps(meta))
            with (work/'entry/archive.rff').open('wb') as f:
                out=b.RFFArchiveWriter(f);b.rff_pack(work,out,'fast',None,False)
            with (work/'entry/archive.rff').open('rb') as f:details=b.rff_verify(f,io.BytesIO(),work,None)
            info=b.rff_commit(b.rff_catalog(engine),work,details,out)
            rec=b.recovery_prepare(engine,info['id'],'server',None,True)
            self.assertGreaterEqual(rec['verified_files'],6)
            stage='e'*32
            b.atomic_json(b.run_path(engine,stage),dict(id=stage,operation='recovery-stage',state='success',profile='server',snapshot=info['id'],created_epoch=1,recovery=rec))
            plan=b.deploy_plan(engine,stage,target)
            names=['/'+cmd]
            if __import__('shutil').which('rsync'):names.append('/opt/example')
            chosen=[x['id'] for x in plan['items'] if x['name'] in names and x['state']=='ready']
            self.assertEqual(len(chosen),len(names))
            job=dict(id='f'*32,operation='recovery-deploy',state='running',snapshot=stage,created_epoch=2,deploy_digest=plan['digest'],deploy_items=chosen)
            def call(a,**kw):
                if a[0]=='systemctl':return 'active'
                self.assertIn(a[0],('find','du','rsync'))
                return b.deploy_command(a,**kw)
            with patch.object(b,'deploy_dependencies',return_value=None):b.deploy_execute(engine,job,target,call)
            job['state']='success';b.atomic_json(b.run_path(engine,job['id']),job)
            self.assertEqual((target/cmd).read_bytes(),(tree/cmd).read_bytes())
            if len(names)>1:self.assertEqual((target/'opt/example/state').read_bytes(),(app/'state').read_bytes())
            repeat=b.deploy_plan(engine,stage,target)
            self.assertFalse(any(x['name'] in names and x['state']=='ready' for x in repeat['items']))
            self.assertEqual(info['required_stage_bytes'],rec['required_stage_bytes'])
            with self.assertRaises(b.Failure):b.rpc(engine,dict(action='recovery-cleanup-start',stage='../bad'))
            with patch.object(b.subprocess,'run'):
                cleanup=b.rpc(engine,dict(action='recovery-cleanup-start',stage=stage))
            b.execute(engine,cleanup['id'])
            self.assertFalse(Path(rec['stage']).exists())
            self.assertIsNone(b.run_get(engine,stage)['recovery']['stage'])
            self.assertEqual(b.run_get(engine,cleanup['id'])['state'],'success')
            self.assertEqual((target/cmd).read_bytes(),(tree/cmd).read_bytes())
            self.assertTrue((b.rff_catalog(engine)/info['id']/'archive.rff').is_file())

    def test_select_dkms_for_source_kernel_and_build_for_target(self):
        import tempfile
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve()/'src';target=root.parent/'target'
            for v in ('abc','def'):
                src=root/('usr/src/amneziawg-'+v);src.mkdir(parents=True)
                (src/'Makefile').write_text('fixture')
                (src/'dkms.conf').write_text('fixture')
            inv=dict(os_release=Path('/etc/os-release').read_text())
            with self.assertRaisesRegex(b.Failure,'AMBIGUOUS'):b.archived_awg(root,inv)
            inv.update(kernel='6.8-old',commands={'dkms':{'output':'amneziawg/abc, 6.8-old, x86_64: built\namneziawg/def, 6.8-old, x86_64: installed\n'}})
            recipe=b.archived_awg(root,inv);self.assertEqual(recipe['version'],'def')
            (target/'usr/src').mkdir(parents=True)
            head=target/'lib/modules'/os.uname().release/'build'
            head.mkdir(parents=True);(head/'Makefile').touch()
            calls=[]
            def run(args,**kw):calls.append(args)
            with patch.object(b,'awg_loaded',return_value=True),patch.object(b.shutil,'which',return_value='installed'):
                b.build_archived_awg(root,inv,recipe,run,target)
                self.assertIn(['dkms','install','-m','amneziawg','-v','def','-k',os.uname().release],calls)
                self.assertEqual(calls[-1],['modprobe','amneziawg'])
                (src/'Makefile').write_text('changed')
                with self.assertRaisesRegex(b.Failure,'SOURCE_CHANGED'):b.build_archived_awg(root,inv,recipe,run,target)

    def test_staged_bytes_and_capture_corruption(self):
        import io,tempfile,tarfile
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve();p=root/'config';p.write_bytes(b'old')
            index=io.StringIO();b.capture_hash(p,index)
            data=io.BytesIO()
            with tarfile.open(fileobj=data,mode='w') as t:
                m=tarfile.TarInfo('payload'+str(p));m.size=3;t.addfile(m,io.BytesIO(b'bad'))
            data.seek(0)
            with tarfile.open(fileobj=data,mode='r|') as t:
                with self.assertRaisesRegex(b.RFFError,'CHECKSUM_MISMATCH'):
                    b.check_capture_member(t,t.next(),io.BytesIO(index.getvalue().encode()),[0,0,0])
            rows=io.StringIO(json.dumps(['config',3,hashlib.sha256(b'old').hexdigest()])+'\n')
            self.assertEqual(b.verify_stage_hashes(root,rows),1)
            p.write_bytes(b'bad')
            with self.assertRaisesRegex(b.RFFError,'EXTRACT_HASH'):b.verify_stage_hashes(root,rows)
    def test_cron_header_and_dangling_cli(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve()/'src';target=root.parent/'dst'
            for base in (root,target):
                (base/'usr/local/bin').mkdir(parents=True)
                (base/'var/spool/cron/crontabs').mkdir(parents=True)
            rel='var/spool/cron/crontabs/root'
            job=b'MAILTO=root\n* * * * * /bin/true\n'
            (root/rel).write_bytes(job)
            dst=target/rel;dst.write_bytes(b'# generated\n\n'+job)
            self.assertEqual(b.env_cron_items(root,target,set(),[])[0][0]['state'],'restored')
            for other in (job+job,job.rstrip(),job.replace(b'root',b'user'),b'\n'.join(reversed(job.splitlines()))+b'\n'):
                dst.write_bytes(other)
                self.assertFalse(b.cron_jobs_match(root/rel,dst))
            (root/'usr/local/bin/tool').symlink_to('/opt/gone/main.sh')
            notes=[]
            self.assertFalse(b.cli_items(root,target,[],notes,{'tool'}))
            self.assertIn('DEPLOY_CLI_SOURCE_MISSING',notes[0])

    def test_native_cli_and_home_link(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve()/'src';target=root.parent/'dst'
            for base in (root,target):
                (base/'usr/local/bin').mkdir(parents=True)
                (base/'root/App').mkdir(parents=True)
                menu=base/'root/App/menu.sh';menu.write_text('#!/bin/sh\n');menu.chmod(0o755)
            (root/'usr/local/bin/menu').symlink_to('/root/App/menu.sh')
            exe=root/'usr/local/bin/tool'
            with open('/proc/self/exe','rb') as f:header=f.read(64)
            with exe.open('wb') as f:f.write(header);f.truncate(10799474)
            exe.chmod(0o755)
            rows=b.cli_items(root,target,[],[],{'tool','menu'})
            self.assertEqual(len(rows),2)
            for x in rows:b.cli_copy(root,x,target)
            self.assertEqual(b.cli_digest(target/'usr/local/bin/tool'),b.cli_digest(exe))
            self.assertEqual(os.readlink(target/'usr/local/bin/menu'),'/root/App/menu.sh')
            exe.write_bytes(header[:18]+bytes(2)+header[20:])
            with self.assertRaisesRegex(b.Failure,'ARCH_MISMATCH'):b.cli_digest(exe)

    def test_boot_links_resume_active(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve()/'src';target=root.parent/'dst'
            name='antiscan-ipset-restore.service';base='etc/systemd/system'
            for p in (root,target):
                folder=p/base;folder.mkdir(parents=True)
                (folder/name).write_text('[Service]\nExecStart=/bin/true\n[Install]\nWantedBy=multi-user.target\nRequiredBy=netfilter-persistent.service\n')
            for d in ('multi-user.target.wants','netfilter-persistent.service.requires'):
                folder=root/base/d;folder.mkdir();(folder/name).symlink_to('/'+base+'/'+name)
            done={b.deploy_item_id('unit-activate',name)}
            def plan():return b.env_unit_activation_items(root,target,{},[dict(id='x',name=name,files=[name],state='restored')],done)[0]
            item=plan();self.assertEqual(item['state'],'ready');self.assertEqual(len(item['boot_links']),2)
            def call(a,**kw):
                self.assertNotIn(a[1],('start','stop','disable'))
                if a[1]=='is-enabled':return 'enabled'
                if 'UnitFileState' in str(a):return 'disabled'
                if 'SubState' in str(a):return 'success\nactive\noneshot'
                return 'active'
            b.env_unit_activate(root,item,target,call)
            self.assertEqual(plan()['state'],'restored')

    def test_timer_failed_worker(self):
        t=dict(name='/etc/systemd/system/demo.timer',kind='schedule',timer=True,service='demo.service',id='x')
        r=dict(items=[dict(id='x',enabled=True,state='success')]);bad={}
        b.final_health([t],r,bad,lambda a,**kw:'active' if a[-1]=='demo.timer' else 'loaded\nfailed\nexit-code')
        self.assertIn('demo.service',r['items'][0]['error'])
        self.assertIn('x',bad)

    def test_service_after_cli_and_resume(self):
        import tempfile
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp).resolve()/'root';target=root.parent/'target'
            name='mtproxyl.service';path='/usr/local/bin/mtproxyl'
            script='/opt/mtproxyl/menu.sh'
            for p in (root,target):
                for folder in ('etc/systemd/system','usr/local/bin','opt/mtproxyl'):
                    (p/folder).mkdir(parents=True)
                f=p/script[1:];f.write_text('#!/bin/sh\nexit 0\n');f.chmod(0o755)
            (root/path[1:]).symlink_to('../../../opt/mtproxyl/menu.sh')
            (root/'etc/systemd/system'/name).write_text('[Service]\nExecStart='+path+'\n')
            def plan():return b.env_unit_definitions(root,target,[],set(),['systemd: '+name])[0]
            item=plan()
            self.assertEqual(item['assets'],[path])
            b.cli_copy(root,dict(name=path,cli_source=script,cli_sha=b.cli_digest(root/script[1:])),target)
            link=target/path[1:]
            self.assertEqual(plan()['state'],'ready')
            b.env_unit_definition_restore(root,item,target,lambda *a,**kw:'not-found')
            self.assertEqual(os.readlink(link),script)
            self.assertEqual(plan()['state'],'restored')
            (target/'etc/systemd/system'/name).unlink()
            for bad in ('/etc/shadow',path,script):
                link.unlink();link.symlink_to(bad)
                if bad==script:f.write_text('#!/bin/sh\nexit 1\n')
                self.assertEqual(plan()['state'],'UNIT_ASSET_CONFLICT')
                with self.assertRaises(b.Failure):
                    b.env_unit_definition_restore(root,item,target,lambda *a,**kw:'not-found')
                self.assertEqual(os.readlink(link),bad)
                self.assertFalse((target/'etc/systemd/system'/name).exists())
            self.assertIn('exit 1',f.read_text())

    @unittest.skipUnless(__import__('shutil').which('zstd') and __import__('shutil').which('tar'),'requires zstd and tar')
    def test_exact_capture_paths_and_missing_entry(self):
        import tempfile,io
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve();work=root/'work';work.mkdir()
            source=root/'test';source.mkdir()
            (source/'example').write_text('first')
            (source/'sym').symlink_to('example')
            os.link(source/'example',source/'hard')
            meta=dict(type='server-direct-backup-v1',snapshot='a'*64,time='now',paths=[str(source)])
            (work/b.MARKER).write_text(json.dumps(meta))
            wire=io.BytesIO()
            b.direct_pack(dict(sources=[str(source)],excludes=[]),work,wire,'balanced',None)
            self.assertEqual(b.rff_verify(io.BytesIO(wire.getvalue()),io.BytesIO(),work,None)['snapshot'],meta)
            with (work/'names').open('ab') as names:names.write(b'expected-but-missing\0')
            with self.assertRaisesRegex(b.RFFError,'RFF_SCAN_CONTENT_MISMATCH'):
                b.rff_verify(io.BytesIO(wire.getvalue()),io.BytesIO(),work,None)

    def test_timer_failed_enable_cleanup(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve();target=root/'target'
            for folder in (root,target):
                u=folder/'etc/systemd/system';u.mkdir(parents=True)
                (u/'demo.service').write_text('[Service]\nExecStart=/bin/true\n')
            name='/etc/systemd/system/demo.timer'
            src=root/name[1:];src.write_text('[Timer]\nOnBootSec=1min\n[Install]\nWantedBy=timers.target\n')
            item=dict(service='demo.service',name=name,enabled=True,digest=b.file_digest(src)[1])
            def fail(argv,**kw):
                if argv[1]=='enable':raise b.Failure('ENABLE_FAILED')
            with self.assertRaisesRegex(b.Failure,'ENABLE_FAILED'):b.restore_timer(root,item,target,fail)
            self.assertFalse((target/name[1:]).exists())

    def test_auto_sqlite_wal_and_old_archive(self):
        import tempfile,sqlite3
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve();stage=root/'capture';stage.mkdir()
            source=root/'live.db';dest=root/'opt/app.db';dest.parent.mkdir()
            db=sqlite3.connect(source)
            try:
                db.execute('pragma journal_mode=WAL')
                db.execute('create table sample(value text)')
                db.execute("insert into sample values ('snapshot')");db.commit()
                task=dict(sqlite=[],mysql=[],postgresql=[])
                manifest=dict(databases=[]);plan=dict(excludes=[])
                with patch.object(b,'sqlite_candidates',return_value=[str(source)]),patch.object(b,'local_sql',return_value=[]):
                    b.auto_databases(task,plan,stage,manifest)
                self.assertIn(str(source)+'-wal',plan['excludes'])
                db.execute('delete from sample');db.commit()
                manifest['databases'][0]['source']='/opt/app.db'
                (stage/'manifest.json').write_text(json.dumps(manifest))
                b.materialize_sqlite(root,'capture/manifest.json')
                check=sqlite3.connect(dest)
                try:self.assertEqual(check.execute('select * from sample').fetchall(),[('snapshot',)])
                finally:check.close()
                (stage/'manifest.json').write_text('{"databases":[]}')
                b.materialize_sqlite(root,'capture/manifest.json')
            finally:db.close()

    def test_discovery_sql(self):
        from unittest.mock import patch
        notes=set()
        with patch.object(Path,'is_dir',return_value=True),patch.object(b.subprocess,'run') as run:
            run.return_value=subprocess.CompletedProcess([],0,'postgres\ntemplate0\napp\n')
            self.assertEqual(b.local_sql('postgresql',notes),['app'])
            run.return_value=subprocess.CompletedProcess([],0,'mysql\nperformance_schema\napp2\n')
            self.assertEqual(b.local_sql('mysql',notes),['app2'])
            run.return_value=subprocess.CompletedProcess([],1,'')
            self.assertFalse(b.local_sql('mysql',notes));self.assertTrue(notes)

    def test_missing_dump_retains_raw(self):
        import tempfile
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as tmp:
            manifest=dict(databases=[]);plan=dict(excludes=[])
            with patch.object(b,'sqlite_candidates',return_value=['/missing-test.db']),patch.object(b,'local_sql',return_value=[]):
                b.auto_databases(dict(sqlite=[],mysql=[],postgresql=[]),plan,Path(tmp),manifest)
                with patch.object(b,'sqlite_open_paths',return_value=['/missing-test.db']):
                    with self.assertRaisesRegex(b.Failure,'SQLITE_ACTIVE_CAPTURE_FAILED'):
                        b.auto_databases(dict(sqlite=[],mysql=[],postgresql=[]),plan,Path(tmp),manifest)
            self.assertFalse(plan['excludes']);self.assertTrue(manifest['capture_warnings'])

    def test_files_and_timer(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve();target=root/'target';base='etc/systemd/system'
            for folder in (root,target):
                for sub in ('opt','root',base):(folder/sub).mkdir(parents=True)
                (folder/base/'demo.service').write_text('[Service]\nExecStart=/bin/true\n')
            (root/'opt/demo.sh').write_text('demo')
            (root/'root/example.txt').write_text('test')
            (target/'root/example.txt').write_text('keep')
            (root/'etc/demo.conf').write_text('demo')
            items=[];b.loose_files(root,target,items,{'demo'},set(),[])
            self.assertEqual({x['name'] for x in items},{'/opt/demo.sh','/etc/demo.conf'})
            for x in items:b.deploy_copy_item(root,x,target)
            self.assertEqual((target/'root/example.txt').read_text(),'keep')
            timer=root/base/'demo.timer';timer.write_text('[Timer]\nOnBootSec=2min\n[Install]\nWantedBy=timers.target\n')
            wants=timer.parent/'timers.target.wants';wants.mkdir();(wants/timer.name).symlink_to('../demo.timer')
            items.append(dict(kind='unit-definition',name='demo.service',state='restored',id='service'))
            b.recovery_timers(root,target,items,set(),[])
            item=items[-1];self.assertTrue(item['timer']);self.assertTrue(item['enabled'])
            calls=[]
            def call(argv,**kw):
                calls.append(argv)
                if argv[1]=='is-active':return 'active'
                if argv[1]=='is-enabled':return 'enabled'
            b.restore_timer(root,item,target,call)
            self.assertIn(['systemctl','enable','--now','demo.timer'],calls)
            self.assertEqual(timer.read_bytes(),(target/base/timer.name).read_bytes())

    def test_late_container_failure(self):
        items=[dict(id='app',kind='container',name='app',start=True)]
        report=dict(items=[dict(id='app',state='success')]);bad={}
        b.final_health(items,report,bad,lambda *a,**kw:'exited unhealthy')
        self.assertEqual(bad,{'app':'app'})
        self.assertEqual(report['items'][0]['state'],'failed')

    def test_unknown_application_inventory(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve();target=root/'target'
            for d in ('usr/bin','usr/local/bin','opt/asterdemo','etc/asterdemo','var/lib/asterstate','etc/systemd/system','var/lib/dpkg/info'):
                (root/d).mkdir(parents=True)
            for d in ('usr/bin','usr/local/bin','etc','var/lib','opt/asterdemo'):
                (target/d).mkdir(parents=True)
            (root/'var/lib/dpkg/info/base.list').write_text('/bin/syscmd\n/etc/syscmd\n')
            for n in ('usr/bin/syscmd','usr/local/bin/othercli','opt/asterdemo/start.sh'):
                f=root/n;f.write_text('#!/bin/sh\nexit 0\n');f.chmod(0o755)
            (root/'usr/bin/asterctl').symlink_to('/opt/asterdemo/start.sh')
            (root/'etc/systemd/system/asterdemo.service').write_text('[Service]\nExecStart=/opt/asterdemo/start.sh\nStateDirectory=asterstate\n')
            commands,owned=b.local_inventory(root,[])
            self.assertEqual(commands,{'asterctl','othercli'})
            items=[dict(id='app',name='/opt/asterdemo',kind='data',state='ready')]
            self.assertEqual(b.application_roots(root,items,commands,owned),['/etc/asterdemo','/var/lib/asterstate'])
            rows=b.cli_items(root,target,items,[],commands,owned)
            self.assertEqual(len(rows),2);self.assertEqual(rows[0]['depends'],['app'])
            (target/'opt/asterdemo/start.sh').write_bytes((root/'opt/asterdemo/start.sh').read_bytes())
            (target/'opt/asterdemo/start.sh').chmod(0o755)
            for row in rows:b.deploy_copy_item(root,row,target)
            self.assertEqual(os.readlink(target/'usr/bin/asterctl'),'/opt/asterdemo/start.sh')
            self.assertTrue(b.env_merge_allowed('/opt/asterdemo'))
            self.assertFalse(b.env_merge_allowed('/opt/routerforge-server'))

    def test_cli_recovery(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve();target=root/'target'
            for base in (root,target):
                for sub in ('usr/bin','usr/local/bin','usr/local/x-ui'):(base/sub).mkdir(parents=True)
                f=base/'usr/local/x-ui/x-ui.sh';f.write_text('#!/bin/sh\nexit 0\n');f.chmod(0o755)
            (root/'usr/bin/x-ui').symlink_to('/usr/local/x-ui/x-ui.sh')
            rkn=root/'usr/local/bin/rkn';rkn.write_text('#!/bin/bash\nexit 0\n');rkn.chmod(0o755)
            rows=b.cli_items(root,target,[],[])
            self.assertEqual(len(rows),2)
            for x in rows:b.deploy_copy_item(root,x,target)
            self.assertEqual(os.readlink(target/'usr/bin/x-ui'),'/usr/local/x-ui/x-ui.sh')
            self.assertEqual((target/'usr/local/bin/rkn').read_bytes(),rkn.read_bytes())
            self.assertFalse(b.cli_items(root,target,[],[]))
            (target/'usr/local/bin/rkn').unlink();rkn.chmod(0o777)
            self.assertFalse(b.cli_items(root,target,[],[]))
            rkn.unlink();rkn.symlink_to('/usr/local/x-ui/x-ui.sh')
            self.assertFalse(b.cli_items(root,target,[],[]))

    def test_module_plan_and_install(self):
        from unittest.mock import patch,Mock
        call=Mock(return_value='/lib/modules/awg.ko')
        with patch.object(b,'awg_loaded',return_value=False):
            self.assertEqual(b.awg_action(call),'amneziawg')
            with self.assertRaisesRegex(b.Failure,'AWG_SETUP_FAILED'):b.prepare_awg('awg',call)
        with patch.object(b,'awg_loaded',side_effect=[False,False,True]),patch.object(b,'env_apt_apply') as apt:
            b.prepare_awg('amneziawg-dkms',call)
            apt.assert_called_once_with(['amneziawg-dkms'],call)
            call.assert_called_with(['modprobe','amneziawg'],timeout=45)

    def test_config_move_and_plan_scope(self):
        import tempfile
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve();old='/opt/mtproxymax/mtproxyl/config.toml'
            dest=root/'srv/mtproxymax/mtproxyl/conf/config.toml'
            dest.parent.mkdir(parents=True);dest.write_text('a')
            self.assertEqual(b.recovery_bind(root,old),'/srv/mtproxymax/mtproxyl/conf/config.toml')
            (root/'srv/mtproxymax/config.toml').write_text('b')
            self.assertEqual(b.recovery_bind(root,old),old)
        calls=[]
        @b.plan_read
        def read(x):calls.append(x)
        with patch.object(b,'_build_deploy_plan',side_effect=lambda *a:(read(1),read(1))):
            b.deploy_plan(None,None);b.deploy_plan(None,None)
        self.assertEqual(calls,[1,1])

    def test_ipset_input(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve();target=root/'dest'
            for d in (root,target):(d/'etc').mkdir(parents=True)
            cmd=['[Service]\nExecStart=/usr/sbin/ipset restore -exist -f /etc/ipset.conf\n']
            check=lambda apply=False:b.env_ipset_input(root,target,cmd,apply)
            src=root/'etc/ipset.conf';dst=target/'etc/ipset.conf'
            self.assertEqual(check(),'IPSET_INPUT_MISSING')
            src.write_text('create test hash:ip\n');src.chmod(0o600)
            self.assertEqual(check(),'backup');self.assertFalse(dst.exists())
            self.assertEqual(check(True),'backup');self.assertEqual(src.read_bytes(),dst.read_bytes())
            dst.write_text('local');self.assertEqual(check(True),'target');self.assertEqual(dst.read_text(),'local')
            dst.unlink();dst.symlink_to(src);self.assertEqual(check(True),'IPSET_INPUT_INVALID')
            self.assertEqual(b.env_ipset_input(root,target,['ExecStart=/bin/true'],True),'')

    def test_lan_recovery_choices(self):
        import tempfile
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve();name='antiscan-ipset-restore.service'
            f=root/'etc/systemd/system'/name;f.parent.mkdir(parents=True)
            f.write_text('[Service]\nExecStart=/bin/true\n[Install]\nRequiredBy=multi-user.target')
            inv={'commands':{'units':{'output':name+' enabled'}}}
            row=b.env_unit_activation_items(root,root,inv,[dict(id='x',name=name,state='ready',files=[name])],set())[0]
            self.assertTrue(row['start_only']);self.assertEqual(row['state'],'ready')
            self.assertFalse(row['default_select'])
            src='/opt/example/old/config.toml';new=root/'opt/example/conf/config.toml'
            new.parent.mkdir(parents=True);new.write_text('a')
            self.assertEqual(b.recovery_bind(root,src),'/opt/example/conf/config.toml')
            (root/'opt/example/config.toml').write_text('b')
            self.assertEqual(b.recovery_bind(root,src),src)
            self.assertTrue(b.optional_env(['EnvironmentFile=-/etc/default/x-ui'],'/etc/default/x-ui'))
            self.assertFalse(b.optional_env(['EnvironmentFile=/etc/default/x-ui'],'/etc/default/x-ui'))
            points={'/lib/modules':{'Source':'/lib/modules'}}
            with patch.object(Path,'is_dir',return_value=True):
                self.assertEqual(b.portable_caps(['NET_ADMIN','SYS_MODULE'],'bridge',points,awg=True),['NET_ADMIN'])
            with patch.object(Path,'is_dir',return_value=False):
                with self.assertRaisesRegex(b.Failure,'AWG_MODULE_REQUIRED'):b.portable_caps(['SYS_MODULE'],'bridge',points,awg=True)
            with self.assertRaises(b.Failure):b.portable_caps(['SYS_MODULE'],'host',points)

    def test_build_dependencies_resolute(self):
        packages='build-essential dpkg-dev libdpkg-perl gcc g++ make dkms libmnl-dev docker.io containerd runc python3-pip python3-venv'.split()
        preview=['Inst '+n+' (1 Ubuntu)' for n in packages]+['Inst python3-setuptools [1] (2 Ubuntu)','Inst python3-pkg-resources [1] (2 Ubuntu)']
        commands=[]
        def call(cmd,**kw):
            commands.append(cmd)
            if '-s' in cmd:return '\n'.join(preview)
            if cmd[0]=='dpkg-query':return 'install ok installed'
        b.env_apt_apply(['build-essential','dkms','docker.io','python3-pip'],call)
        self.assertEqual(len([c for c in commands if '-y' in c and '--no-remove' in c]),1)
        for n in b.APT_BUILD_TOOLS:self.assertFalse(b.protected_package(n+':amd64'))
        for n in ['dpkg','dpkg:amd64','apt','systemd','linux-image-generic','libc6','openssh-server']:
            with self.assertRaisesRegex(b.Failure,'WOULD_INSTALL_SYSTEM_PACKAGE'):
                b.apt_preview(['build-essential'],lambda *a,**kw:'Inst '+n+' (1 Ubuntu)')
        with self.assertRaisesRegex(b.Failure,'WOULD_CHANGE_INSTALLED_PACKAGE'):
            b.apt_preview(['build-essential'],lambda *a,**kw:'Inst dpkg-dev [1] (2 Ubuntu)')

    def test_apt_resolute(self):
        from unittest.mock import patch
        status=[{'mtr':{'Version':'1'},'docker.io':{'Version':'1'}},{'mtr-tiny':{}}]
        with patch.object(b,'env_status',side_effect=status):
            rows,notes=b.env_packages(Path('/src'),Path('/dst'),{'commands':{'manual_packages':{'ok':True,'output':'mtr\ndocker.io'}}},set())
        self.assertEqual([x['name'] for x in rows],['docker.io','mtr'])
        self.assertEqual(notes,[])
        def call(argv,**kw):
            self.assertIn('--no-remove',argv)
            if 'ncdu' in argv:raise b.Failure('DEPLOY_APT_PREVIEW / rc=100 / conflict')
            return 'Inst python3-setuptools [1] (2 Ubuntu)\nInst python3-pkg-resources [1] (2 Ubuntu)'
        packages=[dict(name=x,state='ready') for x in ['ncdu','whois','docker.io']]
        self.assertEqual([x['name'] for x in b.apt_filter_tools(packages,[],call)],['whois','docker.io'])
        for output in ['Remv mtr-tiny','Inst openssh-server [1] (2 Ubuntu)','Inst libc6 (2 Ubuntu)']:
            with self.assertRaises(b.Failure):b.apt_preview(['docker.io'],lambda *a,**kw:output)
        with patch.object(b.subprocess,'run',return_value=subprocess.CompletedProcess([],100,'','E: conflict https://user:pass@example.org')):
            with self.assertRaisesRegex(b.Failure,'E: conflict') as ctx:b.deploy_command(['apt-get','-s','install','ncdu'],capture=True)
            self.assertNotIn('pass@',str(ctx.exception))

    def test_partial_resume(self):
        import tempfile,contextlib,io
        from unittest.mock import patch
        self.assertIn('/opt/containerd',b.DEPLOY_PROTECTED)
        items=[dict(id=str(i)*24,kind=k,name=n,state='ready') for i,(k,n) in enumerate([('data','/opt/newdir'),('unit-activate','broken.service'),('unit-activate','next.service'),('schedule','cron')])]
        items[3]['depends']=[items[0]['id']]
        data=dict(id='a'*32,snapshot='b'*32,deploy_digest='c'*64,deploy_items=[x['id'] for x in items])
        plan=dict(items=items,digest=data['deploy_digest'],not_migrated=[],not_migrated_count=0)
        def activate(root,item,*args):
            if item['name']=='broken.service':raise b.Failure('DEPLOY_UNIT_START_FAILED / broken.service')
            return {}
        with tempfile.TemporaryDirectory() as tmp,contextlib.ExitStack() as stack:
            for fn,value in [('deploy_stage',(Path(tmp),{},{})),('deploy_plan',plan),('deploy_dependencies',None),('deploy_control_state',['ssh.service']),('run_path',Path(tmp)/'run.json')]:
                stack.enter_context(patch.object(b,fn,return_value=value))
            stack.enter_context(patch.object(b,'deploy_copy_item',side_effect=b.Failure('DEPLOY_TARGET_CHANGED')))
            stack.enter_context(patch.object(b,'env_unit_activate',side_effect=activate))
            stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            with self.assertRaisesRegex(b.Failure,'DEPLOY_PARTIAL / 1/4'):b.deploy_execute(None,data,Path(tmp))
            rows=data['deployment']['items']
            self.assertEqual(rows[2]['state'],'success')
            self.assertIn('DEPENDENCY_INCOMPLETE',rows[3]['error'])

    def test_long_crontab_stdin(self):
        import tempfile
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as tmp:
            src=Path(tmp)/('a'*120)/'var/spool/cron/crontabs/root'
            src.parent.mkdir(parents=True)
            src.write_bytes(b'# schedule\n0 4 * * * /bin/true\n')
            def fake(argv,**kw):
                self.assertEqual(argv,['crontab','-u','root','-'])
                self.assertEqual(kw['stdin'].read(),src.read_bytes())
                return subprocess.CompletedProcess(argv,0)
            with patch.object(b.subprocess,'run',side_effect=fake) as run:
                b.install_user_crontab(src,'root',b.deploy_command)
                self.assertEqual(run.call_count,1)
                self.assertTrue(run.call_args.kwargs['stdin'].closed)

    def test_setup_one_action(self):
        from unittest.mock import patch
        with patch.object(b.subprocess,'run') as run,patch.object(b,'dependency_status',return_value={'suite':True}):
            b.install_dependency('suite')
            self.assertEqual(run.call_args.args[0],['/bin/bash','/opt/routerforge-server/manager.sh','backup-install'])
            self.assertEqual(run.call_args.kwargs['stdin'],subprocess.DEVNULL)

    def test_progress_stream_and_failure(self):
        import contextlib,io
        p=b.RFFProgress();output=io.StringIO()
        with contextlib.redirect_stdout(output):
            p.begin('deploy-data')
            for _ in range(2):
                b.deploy_stream_copy(['/bin/printf',r'\r1,024  50%%\r2,048 100%% 1MB/s (xfr#2, to-chk=0/3)\r'],{},5,p)
            with self.assertRaises(b.Failure):b.deploy_stream_copy(['/bin/false'],{},5,p)
        last=json.loads(output.getvalue().splitlines()[-1])
        self.assertEqual((last['bytes_done'],last['copy_files']),(4096,4))

    def test_dynamic_bridge_and_metadata(self):
        c={'NetworkSettings':{'Networks':{'appnet':{'EndpointSettings':{'Aliases':['app']}}}}}
        mode,eps,profiles=b.env_network_recipe(c,{'NetworkMode':'bridge'}, {})
        self.assertEqual(mode,'appnet');self.assertTrue(profiles[0]['dynamic'])
        self.assertEqual(eps['appnet']['Aliases'],['app'])
        cmds=[]
        def docker(*a,**kw):
            cmds.append(a)
            if a[1]=='ls':return ''
            if a[1]=='create':return '1'*64
            return json.dumps([dict(Name='appnet',Driver='bridge',Scope='local',Labels={'com.routerforge.recovery.network':cmds[1][-2].split('=')[1]})])
        self.assertEqual(b.env_network_ensure(profiles,docker),['1'*64])
        self.assertNotIn('--subnet',cmds[1])

    def test_archived_links(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve()
            for app in ('mtproxyl','mtproxymax'):
                folder=root/'opt'/app;folder.mkdir(parents=True)
                (folder/'config.toml').write_text('app')
                (folder/'mtproxy').symlink_to('/opt/'+app)
                self.assertEqual(b.env_app_bind(root,'/opt/'+app+'/mtproxy/config.toml'),'/opt/'+app+'/config.toml')
            binary=root/'usr/local/bin/mtproxyl';binary.parent.mkdir(parents=True)
            binary.symlink_to('/opt/mtproxyl/run')
            self.assertEqual(b.env_service_asset(root,'/usr/local/bin/mtproxyl'),root/'opt/mtproxyl/run')
            binary.unlink();binary.symlink_to('/etc/shadow')
            with self.assertRaises(b.Failure):b.env_service_asset(root,'/usr/local/bin/mtproxyl')
            (root/'opt/mtproxymax/test').symlink_to('/etc/shadow')
            with self.assertRaises(b.Failure):b.env_app_bind(root,'/opt/mtproxymax/test')

    def test_systemd_shutdown_only(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve();name='antiscan-ipset-restore.service'
            f=root/'etc/systemd/system'/name;f.parent.mkdir(parents=True)
            for conflict,state in [('shutdown.target','ready'),('ssh.service','UNIT_ACTIVATION_REVIEW_REQUIRED')]:
                f.write_text('[Unit]\nConflicts='+conflict+'\n[Service]\nExecStart=/bin/true')
                inv={'commands':{'units':{'output':name+' enabled'}}}
                row=b.env_unit_activation_items(root,root,inv,[dict(id='x',name=name,state='ready',files=[name])],set())[0]
                self.assertEqual(row['state'],state);self.assertFalse(row['default_select']);self.assertTrue(row['network_review'])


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
