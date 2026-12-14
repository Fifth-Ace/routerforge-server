import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import software_inventory as s
class SoftwareTests(unittest.TestCase):
    def test_inventory(self):
        def mock(tool,args,deadline):
            if tool=='systemctl':return ('x-ui.service loaded active running\nunknown.service loaded active running\n' if 'list-units' in args else 'x-ui.service enabled enabled\n'),0
            if tool=='dpkg-query':return 'nginx\t1.2-1\tinstalled\n',1
            if tool=='apt-cache':return 'nginx:\n  Installed: 1.2-1\n  Candidate: 1.3-1\n',0
            if tool=='dpkg':return '',0
            if tool=='docker':return 'demo\tnginx:1.2\trunning\n',0
            raise AssertionError(tool)
        d=s.scan(mock);r={x['name']:x for x in d['rows']}
        self.assertEqual(r['3x-ui']['services'][0]['state'],'active');self.assertEqual(r['3x-ui']['services'][0]['enablement'],'enabled')
        self.assertEqual(r['Nginx']['packages'][0]['update'],'available_cache');self.assertIn('unknown.service',r);self.assertIn('Container: demo',r)
        self.assertFalse(d['mutationsSupported'])
    def test_grouped_components_and_substates(self):
        def mock(tool,args,deadline):
            if tool=='systemctl':
                if 'list-units' in args:return 'mtproxyl.service loaded active running\nmtproxyl-zapret2.service loaded active exited\nlucx-country-reapply.service loaded failed failed\nunknown.service loaded active exited\n',0
                return 'unknown.service enabled enabled\nawg-quick@.service disabled enabled\n',0
            if tool=='docker':return 'mtproxyl\tmtproxyl-telemt:3.5.17-66708d2\trunning\nmtproxymax\tmtproxymax-telemt:3.5.6-3693d1e\texited\namnezia-awg2\tamnezia-awg2\texited\nother\tmtproxyl-telemt:bad\trunning\n',0
            return '',0
        r={x['name']:x for x in s.scan(mock)['rows']}
        self.assertEqual(len(r['MTProxyL']['services']),2)
        self.assertEqual(r['MTProxyL']['containers'][0]['image'],'mtproxyl-telemt:3.5.17-66708d2')
        self.assertEqual(r['MTProxyMax']['containers'][0]['state'],'exited')
        self.assertEqual(r['AmneziaWG']['services'],[])
        self.assertIn('Container: other',r);self.assertNotIn('Container: mtproxyl',r)
        self.assertEqual(r['unknown.service']['services'][0]['substate'],'exited')
        self.assertEqual(r['unknown.service']['services'][0]['enablement'],'enabled')
        self.assertFalse(r['LucX-UI']['identityConfirmed'])
    def test_explicit_release_lookup(self):
        import json
        v={'revision':'a'*40,'channel':'dev'};calls=[]
        def mock(tool,args,deadline):
            calls.append(args[-1]);self.assertEqual(tool,'curl');self.assertIn('-q',args);self.assertNotIn('--location',args)
            if '/git/ref/heads/dev' in args[-1]:return json.dumps({'object':{'type':'commit','sha':'b'*40}}),0
            return json.dumps({'status':'ahead','behind_by':0,'ahead_by':1}),0
        d=s.check_rfs_release(v,mock);self.assertEqual(d['state'],'available');self.assertEqual(d['candidate'],'b'*40);self.assertEqual(len(calls),2)
        self.assertEqual(s.check_rfs_release({'revision':'a'*40,'channel':'other'},mock)['state'],'unknown');self.assertEqual(len(calls),2)
        self.assertEqual(s.check_rfs_release(v,lambda *a:(None,'timeout'))['state'],'unknown')
        self.assertEqual(s.check_rfs_release(v,lambda *a:(json.dumps({'object':{'type':'commit','sha':'a'*40}}),0))['state'],'current')
        def diverged(tool,args,deadline):return (json.dumps({'object':{'type':'commit','sha':'b'*40}}) if '/git/ref/' in args[-1] else json.dumps({'status':'diverged','behind_by':1,'ahead_by':1})),0
        self.assertEqual(s.check_rfs_release(v,diverged)['state'],'different')
    def test_unavailable(self):
        d=s.scan(lambda *a:(None,'timeout'));self.assertTrue(d['warnings']);self.assertFalse(d['mutationsSupported'])
    def test_bound(self):
        def mock(tool,args,deadline):return ('\n'.join('sample%d.service loaded active running'%i for i in range(150)),0) if tool=='systemctl' and 'list-units' in args else ('',0)
        d=s.scan(mock);self.assertTrue(d['truncated']);self.assertEqual(len(d['rows']),100)
    def test_actual_runner(self):
        if sys.platform.startswith('linux'):
            import time
            self.assertIn(s.run('dpkg',['--compare-versions','1','lt','2'],time.monotonic()+5)[1],(0,None))
    @unittest.skipUnless(sys.platform.startswith('linux'),'Linux RPC root contract')
    def test_rpc_guard(self):
        import proxy_rpc as r,json
        from unittest.mock import patch
        with patch.object(r.os,'geteuid',return_value=0),patch.object(r.software_inventory,'scan',return_value={'schemaVersion':1,'mode':'read_only'}):
            for req,expected in [({'op':'software-inventory'},True),({'op':'software-check-updates'},True),({'op':'software-check-updates','command':'id'},False),({'op':'software-check-updates','confirm':True},False),({'op':'software-inventory','command':'id'},False),({'op':'software-inventory','confirm':True},False),({'op':'exec'},False)]:
                self.assertEqual(json.loads(r.response(req))['ok'],expected)
        with patch.object(r.os,'geteuid',return_value=1000):
            self.assertEqual(json.loads(r.response({'op':'software-inventory'}))['error'],'ROOT_LINUX_REQUIRED')

class ManagementTests(unittest.TestCase):
    def test_exact_package_plan(self):
        calls=[]
        def mock(tool,args,deadline):
            calls.append((tool,args))
            return {'dpkg-query':('nginx\t1.2\tinstalled\n',0),'apt-cache':('nginx:\n Candidate: 1.3\n',0),'dpkg':('',0),'apt-get':('Inst nginx [1.2] (1.3 Ubuntu)\nConf nginx (1.3 Ubuntu)\n',0)}[tool]
        d=s.apt_plan('nginx',mock);self.assertEqual(d['candidate'],'1.3');self.assertTrue(d['simulationOnly']);self.assertEqual(calls[-1][1],['-s','-o','Debug::NoLocking=1','--only-upgrade','--no-remove','install','nginx=1.3'])
        with self.assertRaises(s.SoftwareError):s.apt_plan('nginx;id',mock)
        with self.assertRaises(s.SoftwareError):s.apt_plan('nginx',lambda tool,args,deadline:('Remv nginx\n',0) if tool=='apt-get' else mock(tool,args,deadline))
    def test_journal_guard_and_redaction(self):
        calls=[]
        def mock(tool,args,deadline):
            calls.append((tool,args));return ('Id=x-ui.service\nLoadState=loaded\n',0) if tool=='systemctl' else ('hello\npassword=secret-value\n',0)
        d=s.journal('x-ui.service',mock);self.assertNotIn('secret-value',d['text']);self.assertTrue(d['sensitive']);self.assertIn('--unit=x-ui.service',calls[-1][1]);self.assertIn('--lines=40',calls[-1][1])
        with self.assertRaises(s.SoftwareError):s.journal('ssh.service',mock)
    def test_nginx_snapshot_guards(self):
        unit={'Id':'nginx.service','LoadState':'loaded','ActiveState':'active','SubState':'running','UnitFileState':'enabled','FragmentPath':'/usr/lib/systemd/system/nginx.service','DropInPaths':'','CanStart':'yes','CanStop':'yes','RefuseManualStop':'no','Type':'forking','Job':'0','InvocationID':'a'*32}
        def mock(tool,args,deadline):return ('\n'.join(k+'='+v for k,v in unit.items()),0) if tool=='systemctl' else ('nginx-common: /lib/systemd/system/nginx.service',1)
        p=s.nginx_snapshot(mock,fingerprint=lambda p:'a'*64);self.assertEqual(p['ActiveState'],'active')
        unit['DropInPaths']='/etc/systemd/system/nginx.service.d/custom.conf'
        with self.assertRaises(s.SoftwareError):s.nginx_snapshot(mock,fingerprint=lambda p:'a'*64)
    def test_plan_binding(self):
        state={'ActiveState':'active','SubState':'running','InvocationID':'a'};snapshot=lambda:dict(state)
        p=s.service_plan('nginx.service','restart',clock=lambda:120,snapshot=snapshot);self.assertFalse(p['applied']);self.assertTrue(p['disruptive']);self.assertEqual(p['expiresAt'],240)
        self.assertNotEqual(p['token'],s.service_plan('nginx.service','stop',clock=lambda:120,snapshot=snapshot)['token'])
        self.assertNotEqual(p['token'],s.service_plan('nginx.service','restart',clock=lambda:240,snapshot=snapshot)['token'])
        state['InvocationID']='b';self.assertNotEqual(p['token'],s.service_plan('nginx.service','restart',clock=lambda:120,snapshot=snapshot)['token'])
        with self.assertRaises(s.SoftwareError):s.service_plan('ssh.service','stop',snapshot=snapshot)
        with self.assertRaises(s.SoftwareError):s.service_plan('nginx.service','start',snapshot=snapshot)
    def test_transaction_no_replay_and_unknown(self):
        import managed_proxy as mp,json
        from unittest.mock import patch
        from contextlib import contextmanager
        class FakeManager:
            root=Path('/fixture');journal=root/'pending.json'
            @contextmanager
            def lock(self):
                yield
        m=FakeManager();files={};calls=[];state={'ActiveState':'active','SubState':'running','InvocationID':'a'}
        snap=lambda:dict(state);clock=lambda:120
        def read(p,**kwargs):return files.get(p)
        def replace(p,data,mode,expected,private=False):
            self.assertEqual(files.get(p),expected);self.assertEqual(mode,0o600);self.assertTrue(private);files[p]=data
        def execute(action):
            self.assertEqual(json.loads(files[m.root/'software-last-operation.json'])['state'],'pending');calls.append(action);state['InvocationID']='b';return 'returned'
        def call(tool,args,deadline):
            self.assertEqual((tool,args),('nginx',['-t','-q']));return '',0
        token=s.service_plan('nginx.service','restart',clock=clock,snapshot=snap)['token']
        with patch.object(mp,'read_file',read),patch.object(mp,'replace_file',replace):
            with self.assertRaises(s.SoftwareError):s.service_apply('nginx.service','restart','0'*64,m,call,clock,snap,execute)
            self.assertEqual(calls,[]);self.assertEqual(files,{})
            with self.assertRaises(s.SoftwareError):s.service_apply('nginx.service','restart',token,m,lambda *a:('',1),clock,snap,execute)
            self.assertEqual(calls,[]);self.assertEqual(files,{})
            d=s.service_apply('nginx.service','restart',token,m,call,clock,snap,execute);self.assertEqual(d['state'],'applied');self.assertEqual(calls,['restart'])
            with self.assertRaises(s.SoftwareError):s.service_apply('nginx.service','restart',token,m,call,clock,snap,execute)
            next_token=s.service_plan('nginx.service','stop',clock=clock,snapshot=snap)['token']
            d=s.service_apply('nginx.service','stop',next_token,m,call,clock,snap,lambda _: 'outcome_unknown');self.assertEqual(d['state'],'outcome_unknown')
            with self.assertRaisesRegex(s.SoftwareError,'RECONCILIATION_REQUIRED'):s.service_apply('nginx.service','restart',s.service_plan('nginx.service','restart',clock=clock,snapshot=snap)['token'],m,call,clock,snap,execute)
            self.assertEqual(s.service_reconcile('nginx.service',True,m,lambda *a:('Id=nginx.service\nLoadState=loaded\nActiveState=active\nJob=0\n',0))['state'],'acknowledged')
    @unittest.skipUnless(sys.platform.startswith('linux'),'Linux RPC root contract')
    def test_management_rpc_contract(self):
        import proxy_rpc as r,json
        from unittest.mock import patch
        with patch.object(r.os,'geteuid',return_value=0),patch.object(r.software_inventory,'journal',return_value={'text':'safe'}) as j,patch.object(r.software_inventory,'service_apply',return_value={'state':'applied'}) as apply:
            for req in ({'op':'software-journal','name':'x-ui.service','command':'id'},{'op':'software-journal','name':'x-ui.service','confirm':True},{'op':'software-service-apply','name':'nginx.service','action':'restart','token':'a'*64,'confirm':False},{'op':'software-service-apply','name':'nginx.service','action':'restart','token':'a'*64,'confirm':True,'profile':{}}):
                self.assertFalse(json.loads(r.response(req))['ok'])
            j.assert_not_called();apply.assert_not_called()
            self.assertTrue(json.loads(r.response({'op':'software-journal','name':'x-ui.service'}))['ok']);j.assert_called_once_with('x-ui.service')
            self.assertTrue(json.loads(r.response({'op':'software-service-apply','name':'nginx.service','action':'restart','token':'a'*64,'confirm':True}))['ok']);apply.assert_called_once()


class UpdateContractTests(unittest.TestCase):
    def test_layout_and_scope_portable(self):
        tree={k:('blob','100644','a'*40) for k in (*s.UPDATE_RUNTIME,'install.sh')}
        newer=dict(tree);newer['proxy_rpc.py']=('blob','100644','b'*40);newer['docs/notes.md']=('blob','100644','c'*40)
        changed,old,new=s.update_layout(tree,newer);self.assertEqual(changed,['proxy_rpc.py']);self.assertEqual(old['proxy_rpc.py'],'a'*40);self.assertEqual(new['proxy_rpc.py'],'b'*40)
        for name,value in [('monitor.py',('blob','100644','b'*40)),('install.sh',('blob','100644','b'*40)),('new.py',('blob','100644','b'*40)),('proxy_rpc.py',('blob','120000','b'*40))]:
            bad=dict(newer);bad[name]=value
            with self.assertRaisesRegex(s.SoftwareError,'UPDATE_MANUAL_INSTALL_REQUIRED'):s.update_layout(tree,bad)
    def test_plan_and_status_contract_portable(self):
        from unittest.mock import patch
        v={'revision':'a'*40,'channel':'dev'};base='a'*40;target='b'*40
        tree={'truncated':False,'tree':[{'path':k,'type':'blob','mode':'100644','sha':'c'*40} for k in (*s.UPDATE_RUNTIME,'install.sh')]}
        def fetch(path):
            if path=='git/ref/heads/dev':return {'object':{'type':'commit','sha':target}}
            if path.startswith('compare/'):return {'status':'ahead','behind_by':0,'ahead_by':1}
            if path.startswith('actions/'):return {'workflow_runs':[{'id':42,'head_sha':target,'head_branch':'dev','event':'push','workflow_id':426009990,'status':'completed','conclusion':'success'}]}
            return tree
        with patch.object(s,'local_rfs_version',return_value=v),patch.object(s,'update_verify_installed'):
            p=s.update_plan(Path('/fixture'),fetch,clock=lambda:120);self.assertEqual(p['changed'],[]);self.assertNotEqual(p['token'],s.update_plan(Path('/fixture'),fetch,clock=lambda:600)['token']);self.assertNotIn('old',s.update_plan_public(p))
        with patch.object(s,'run',return_value=('LoadState=not-found\nActiveState=inactive\n',1)):
            self.assertTrue(s.update_unit_inactive('a'*32))
        with patch.object(s,'run',return_value=('LoadState=loaded\nActiveState=activating\n',0)):
            self.assertFalse(s.update_unit_inactive('a'*32))

@unittest.skipUnless(sys.platform.startswith('linux') and __import__('os').geteuid()==0,'Linux root filesystem fixture')
class UpdateTests(unittest.TestCase):
    def setUp(self):
        import tempfile,os
        # /tmp may be writable by other users, deliberately rejected by RFS.
        self.tmp=tempfile.TemporaryDirectory(prefix='rfs-update-fixture-',dir='/var/lib')
        self.root=Path(self.tmp.name);self.app=self.root/'app';self.app.mkdir();self.state=self.root/'state';self.state.mkdir(mode=0o700)
        self.base='a'*40;self.target='b'*40
        self.old={f:b'# old fixture\n' for f in s.UPDATE_RUNTIME}
        self.new=dict(self.old);self.new['software_inventory.py']=b'# new fixture\n';self.new['proxy_rpc.py']=b'# new rpc fixture\n'
        for f,b in self.old.items():(self.app/f).write_bytes(b)
        (self.app/'revision').write_text(self.base+'\n');(self.app/'channel').write_text('dev\n')
        self.plan={'base':self.base,'target':self.target,'changed':list(s.UPDATE_FILES),'old':{f:s.update_blob(b) for f,b in self.old.items()},'new':{f:s.update_blob(b) for f,b in self.new.items()},'ciRunId':42,'expiresAt':600,'token':'c'*64}
        self.calls=[]
    def tearDown(self):self.tmp.cleanup()
    def tree(self,values):
        return {'truncated':False,'tree':[{'path':f,'mode':'100644','type':'blob','sha':s.update_blob(b)} for f,b in dict(values,**{'install.sh':b'installer fixture'}).items()]}
    def fetch(self,path,raw=False):
        self.calls.append(path)
        if raw:return self.new[path.split('/',1)[1]]
        if path=='git/ref/heads/dev':return {'object':{'type':'commit','sha':self.target}}
        if path.startswith('compare/'):return {'status':'ahead','behind_by':0,'ahead_by':1}
        if path.startswith('actions/runs?'):return {'workflow_runs':[{'id':42,'head_sha':self.target,'head_branch':'dev','event':'push','workflow_id':426009990,'status':'completed','conclusion':'success'}]}
        if path=='git/trees/'+self.base+'?recursive=1':return self.tree(self.old)
        if path=='git/trees/'+self.target+'?recursive=1':return self.tree(self.new)
        raise AssertionError(path)
    def queued(self):
        from unittest.mock import patch
        with patch.object(s.time,'time',return_value=120):
            d=s.update_prepare_job(self.plan,self.state,self.app,launch=lambda a:self.calls.append(a))
        self.assertEqual(d['phase'],'queued');self.assertNotIn('planToken',d);self.assertNotIn('token',d)
        return s.update_state(self.state)
    def test_pinned_plan_and_scope(self):
        p=s.update_plan(self.app,self.fetch,clock=lambda:120)
        self.assertEqual(p['target'],self.target);self.assertEqual(p['ciRunId'],42);self.assertEqual(p['changed'],list(s.UPDATE_FILES));self.assertEqual(len(p['token']),64)
        self.assertEqual(len(self.calls),5);self.assertEqual(list(self.state.iterdir()),[])
        self.new['monitor.py']=b'# modified monitor\n'
        with self.assertRaisesRegex(s.SoftwareError,'UPDATE_MANUAL_INSTALL_REQUIRED'):s.update_plan(self.app,self.fetch,clock=lambda:120)
    def test_no_ci_or_drift_or_divergence(self):
        def fetch(path,raw=False):return {'workflow_runs':[]} if path.startswith('actions/') else self.fetch(path,raw)
        with self.assertRaisesRegex(s.SoftwareError,'UPDATE_EXACT_CI_NOT_ACCEPTED'):s.update_plan(self.app,fetch)
        (self.app/'proxy_rpc.py').write_bytes(b'drift')
        with self.assertRaisesRegex(s.SoftwareError,'UPDATE_INSTALLED_SOURCE_DRIFT'):s.update_plan(self.app,self.fetch)
        with self.assertRaisesRegex(s.SoftwareError,'UPDATE_NOT_FORWARD'):s.update_plan(self.app,lambda path:{'status':'diverged'} if path.startswith('compare/') else self.fetch(path))
    def test_detached_launch_and_no_replay(self):
        d=self.queued();cmd=self.calls[-1];self.assertEqual(cmd[0],'/usr/bin/systemd-run');self.assertIn('--no-block',cmd);self.assertEqual(cmd[-1],d['id']);self.assertEqual(cmd[-2],'--rfs-update-worker')
        with self.assertRaisesRegex(s.SoftwareError,'UPDATE_RECOVERY_OR_JOB_PENDING'):s.update_prepare_job(self.plan,self.state,self.app,launch=lambda a:None)
        d['phase']='failed';s.update_json(self.state/'state.json',d)
        with self.assertRaisesRegex(s.SoftwareError,'UPDATE_TOKEN_ALREADY_USED'):s.update_prepare_job(self.plan,self.state,self.app,launch=lambda a:None)
    def test_real_file_activation_and_backup(self):
        d=self.queued();verified=[]
        result=s.update_transaction(self.plan,d,self.state,self.app,self.fetch,lambda app,revision:verified.append(revision))
        self.assertEqual(result['phase'],'applied');self.assertEqual(verified,[self.target]);s.update_verify_installed(self.app,self.plan['new'],self.target)
        job=self.state/('job-'+d['id']);self.assertEqual((job/'backup'/'proxy_rpc.py').read_bytes(),self.old['proxy_rpc.py']);self.assertEqual(s.update_state(self.state)['phase'],'applied')
    def test_failed_verify_rolls_back(self):
        d=self.queued();verified=[]
        def verify(app,revision):
            verified.append(revision)
            if revision==self.target:raise s.SoftwareError('UPDATE_RPC_VERIFY_FAILED')
        result=s.update_transaction(self.plan,d,self.state,self.app,self.fetch,verify)
        self.assertEqual(result['phase'],'rolled_back');self.assertEqual(verified,[self.target,self.base]);s.update_verify_installed(self.app,self.plan['old'],self.base)
    def test_corrupt_download_no_mutation(self):
        d=self.queued();result=s.update_transaction(self.plan,d,self.state,self.app,lambda *a:b'wrong bytes',lambda *a:self.fail('verify called'))
        self.assertEqual(result['phase'],'failed');self.assertEqual(result['error'],'UPDATE_SOURCE_DIGEST_MISMATCH');s.update_verify_installed(self.app,self.plan['old'],self.base)
    def test_interrupted_restore_and_external_drift(self):
        d=self.queued();job=self.state/('job-'+d['id']);backup=job/'backup';backup.mkdir(mode=0o700)
        for f in (*self.plan['changed'],'revision'):(backup/f).write_bytes((self.app/f).read_bytes())
        (self.app/'software_inventory.py').write_bytes(self.new['software_inventory.py'])
        (self.app/'proxy_rpc.py').write_bytes(b'external drift')
        with self.assertRaisesRegex(s.SoftwareError,'UPDATE_EXTERNAL_DRIFT'):s.update_restore(self.app,job,self.plan)
        self.assertEqual((self.app/'software_inventory.py').read_bytes(),self.new['software_inventory.py'])
        (self.app/'proxy_rpc.py').write_bytes(self.new['proxy_rpc.py']);s.update_restore(self.app,job,self.plan);s.update_verify_installed(self.app,self.plan['old'],self.base)
    def test_rpc_update_guard(self):
        import proxy_rpc as r,json
        from unittest.mock import patch
        with patch.object(r.os,'geteuid',return_value=0),patch.object(r.software_inventory,'update_allowed'),patch.object(r.software_inventory,'update_plan',return_value=self.plan),patch.object(r.software_inventory,'update_start',return_value={'phase':'queued'}) as start,patch.object(r.software_inventory,'update_status',return_value=None):
            for req in ({'op':'software-update-plan','name':'foreign'},{'op':'software-update-status','command':'id'},{'op':'software-update-start','token':'c'*64,'confirm':False},{'op':'software-update-start','token':'c'*64,'confirm':True,'name':'foreign'}):self.assertFalse(json.loads(r.response(req))['ok'])
            start.assert_not_called();self.assertTrue(json.loads(r.response({'op':'software-update-plan'}))['ok']);self.assertTrue(json.loads(r.response({'op':'software-update-status'}))['ok']);self.assertTrue(json.loads(r.response({'op':'software-update-start','token':'c'*64,'confirm':True}))['ok']);start.assert_called_once_with('c'*64,True)

    def test_recorded_phase_timeline_and_verified_backup(self):
        d=self.queued();result=s.update_transaction(self.plan,d,self.state,self.app,self.fetch,lambda *a:None)
        self.assertEqual(result['verification'],'target_verified')
        self.assertTrue(result['backupPrepared'])
        self.assertEqual([x['phase'] for x in result['timeline']],['queued','download','backup','activating','verify','applied'])
        self.assertTrue(all(x['recordedSeconds'] is not None and x['recordedSeconds']>=0 for x in result['timeline']))
        self.assertEqual(s.update_history(self.state),[result])
        self.assertNotIn('planToken',result)
    def test_archive_legacy_and_resume_history(self):
        d=self.queued();d.pop('events');d.update(phase='applied',updatedAt=125)
        s.update_json(self.state/'state.json',d)
        old=s.update_status(self.state);self.assertEqual(old['timeline'],[]);self.assertEqual(old['recordedSeconds'],5);self.assertIsNone(old['backupPrepared'])
        self.assertEqual(old['verification'],'target_verified')
        plan=dict(self.plan,token='d'*64,target='e'*40)
        new=s.update_prepare_job(plan,self.state,self.app,launch=lambda a:None)
        self.assertNotEqual(old['id'],new['id'])
        self.assertEqual(s.update_history(self.state),[new,old])
        self.assertEqual(s.update_history(self.state),[new,old])
        self.assertNotIn('planToken',s.update_history(self.state)[1])
        self.assertTrue((self.state/('job-'+old['id'])/'result.json').is_file())
    def test_archive_drift_blocks_new_job(self):
        d=self.queued();d.update(phase='failed',updatedAt=125);s.update_json(self.state/'state.json',d)
        s.update_archive_previous(self.state,d)
        p=self.state/('job-'+d['id'])/'result.json';s.update_json(p,dict(d,error='unexpected'))
        with self.assertRaisesRegex(s.SoftwareError,'UPDATE_HISTORY_DRIFT'):
            s.update_prepare_job(dict(self.plan,token='d'*64),self.state,self.app,launch=lambda a:self.fail('launched'))
        self.assertEqual(s.update_state(self.state),d)
    def test_interrupted_status_is_read_only(self):
        from unittest.mock import patch
        d=self.queued();raw=(self.state/'state.json').read_bytes()
        with patch.object(s.time,'time',return_value=200),patch.object(s,'update_unit_inactive',return_value=True):
            v=s.update_status(self.state);self.assertEqual(v['phase'],'recovery_required');self.assertEqual(v['verification'],'unconfirmed');self.assertEqual(v['recordedSeconds'],0);self.assertEqual(s.update_history(self.state),[v])
        self.assertEqual((self.state/'state.json').read_bytes(),raw)

class PackageContractTests(unittest.TestCase):
    def mock(self,tool,args,deadline):
        if tool=='dpkg-query':
            if '${Architecture}' in args[1]:return 'nginx\t1.2\tamd64\tinstalled\n',0
            return 'nginx\t1.2\tinstalled\n',0
        if tool=='dpkg':return ('nginx\tinstall\n' if args[0]=='--get-selections' else ''),0
        if tool=='apt-cache':return 'nginx:\n Candidate: 1.3\n',0
        if tool=='apt-get':return 'Inst nginx [1.2] (1.3 Ubuntu)\nConf nginx (1.3 Ubuntu)\n',0
        if tool=='systemctl':return 'LoadState=loaded\nActiveState=active\nSubState=running\nJob=0\n',0
        raise AssertionError((tool,args))
    def test_exact_package_plan_and_no_implicit_dependencies(self):
        p=s.package_plan('nginx',self.mock,clock=lambda:120)
        self.assertEqual(p['installed'],'1.2');self.assertEqual(p['candidate'],'1.3');self.assertEqual(p['architecture'],'amd64');self.assertTrue(p['disruptive']);self.assertFalse(p['rollbackAutomatic']);self.assertEqual(len(p['token']),64)
        self.assertNotEqual(p['token'],s.package_plan('nginx',self.mock,clock=lambda:600)['token'])
        for name in ('openssh-server','docker.io','nginx;id','fail2ban'):
            with self.assertRaisesRegex(s.SoftwareError,'PACKAGE_UNSUPPORTED'):s.package_plan(name,self.mock)
        with self.assertRaisesRegex(s.SoftwareError,'PACKAGE_MULTI_CHANGE_UNSUPPORTED'):
            s.package_plan('nginx',lambda tool,args,deadline:('Inst nginx [1.2] (1.3 Ubuntu)\nInst dependency (2.0)\n',0) if tool=='apt-get' else self.mock(tool,args,deadline))
        with self.assertRaisesRegex(s.SoftwareError,'PACKAGE_HELD_OR_NOT_SELECTED'):
            s.package_plan('nginx',lambda tool,args,deadline:('nginx\thold\n',0) if tool=='dpkg' and args[0]=='--get-selections' else self.mock(tool,args,deadline))
        with self.assertRaisesRegex(s.SoftwareError,'PACKAGE_DPKG_NOT_CLEAN'):
            s.package_plan('nginx',lambda tool,args,deadline:('broken\n',0) if tool=='dpkg' and args==['--audit'] else self.mock(tool,args,deadline))
        with self.assertRaisesRegex(s.SoftwareError,'PACKAGE_SERVICE_UNSTABLE'):
            s.package_plan('nginx',lambda tool,args,deadline:('LoadState=loaded\nActiveState=activating\n',0) if tool=='systemctl' else self.mock(tool,args,deadline))
    def test_adapter_provenance(self):
        r={'name':'MTProxyL','packages':[],'containers':[{'name':'mtproxyl','image':'mtproxyl-telemt:3.5','state':'running'}]}
        def mock(tool,args,deadline):
            self.assertEqual(tool,'docker')
            if args[0]=='inspect':return 'sha256:'+'a'*64,0
            self.assertEqual(args[-1],'sha256:'+'a'*64);return '3.5.17\t'+'b'*40,0
        import time
        p=s.adapter_metadata(r,mock,time.monotonic()+5,True)
        self.assertEqual(p['method'],'docker');self.assertEqual(p['components'][0]['source'],'oci_label');self.assertEqual(p['components'][0]['version'],'3.5.17');self.assertEqual(p['components'][0]['imageId'],'sha256:'+'a'*64)
        self.assertEqual(s.adapter_metadata(r,mock,0,False)['components'],[])
    @unittest.skipUnless(sys.platform.startswith('linux'),'Linux RPC root contract')
    def test_package_rpc_guards(self):
        import proxy_rpc as r,json
        from unittest.mock import patch
        with patch.object(r.os,'geteuid',return_value=0),patch.object(s,'update_allowed'),patch.object(s,'package_plan',return_value={'name':'nginx'}) as plan,patch.object(s,'package_start',return_value={'phase':'queued'}) as start,patch.object(s,'package_reconcile',return_value={'phase':'acknowledged'}) as reconcile,patch.object(s,'package_status',return_value=None):
            for req in ({'op':'software-package-plan','name':'nginx','command':'id'},{'op':'software-package-status','name':'nginx'},{'op':'software-package-start','name':'nginx','token':'c'*64,'confirm':False},{'op':'software-package-start','name':'nginx','token':'c'*64,'confirm':True,'profile':{}},{'op':'software-package-reconcile','confirm':False,'command':'id'}):self.assertFalse(json.loads(r.response(req))['ok'])
            plan.assert_not_called();start.assert_not_called();reconcile.assert_not_called()
            self.assertTrue(json.loads(r.response({'op':'software-package-plan','name':'nginx'}))['ok']);plan.assert_called_once_with('nginx')
            self.assertTrue(json.loads(r.response({'op':'software-package-start','name':'nginx','token':'c'*64,'confirm':True}))['ok']);start.assert_called_once_with('nginx','c'*64,True)
            self.assertTrue(json.loads(r.response({'op':'software-package-status'}))['ok'])

@unittest.skipUnless(sys.platform.startswith('linux') and __import__('os').geteuid()==0,'Linux root filesystem fixture')
class PackageTransactionTests(unittest.TestCase):
    def setUp(self):
        import tempfile
        self.tmp=tempfile.TemporaryDirectory(prefix='rfs-package-fixture-',dir='/var/lib')
        self.root=Path(self.tmp.name);self.app=self.root/'app';self.app.mkdir();(self.app/'software_inventory.py').write_bytes(b'# worker fixture\n')
        self.plan=s.package_plan('nginx',PackageContractTests().mock,clock=lambda:120);self.calls=[]
    def tearDown(self):self.tmp.cleanup()
    def queued(self):
        from unittest.mock import patch
        with patch.object(s,'PACKAGE_INSTALL_ENABLED',True),patch.object(s,'update_bootstrap_lockdir'),patch.object(s.os.path,'isfile',return_value=True),patch.object(s.os.path,'isdir',return_value=True):
            d=s.package_start('nginx',self.plan['token'],True,self.root,self.app,lambda name:self.plan,lambda args:self.calls.append(args))
        self.assertEqual(d['phase'],'queued');self.assertNotIn('planToken',d);self.assertEqual(self.calls[-1][-2],'--rfs-package-worker');self.assertEqual(self.calls[-1][-1],d['id'])
        return s.package_state(self.root)
    def download(self,name,arch,version,directory):
        directory.mkdir(mode=0o700);p=directory/'fixture.deb';p.write_bytes(version.encode());return p
    def backup(self,name,job):
        (job/'config').mkdir(mode=0o700);(job/'config'/'manifest.json').write_text('[]')
    def test_package_success_and_backup(self):
        d=self.queued();installed=[]
        def install(p):
            self.assertEqual(s.package_state(self.root)['phase'],'installing');self.assertTrue(s.package_state(self.root)['backupPrepared']);installed.append(p.read_bytes())
        result=s.package_transaction(self.plan,d,self.root,self.download,self.backup,lambda name:self.plan,lambda plan,expected:expected,install)
        self.assertEqual(result['phase'],'applied');self.assertEqual(installed,[b'1.3']);self.assertEqual(result['observedVersion'],'1.3');self.assertTrue(result['backupPrepared']);self.assertEqual((self.root/'apt'/('job-'+d['id'])/'old'/'fixture.deb').read_bytes(),b'1.2')
        self.assertTrue((self.root/'apt'/('job-'+d['id'])/'archives.json').is_file());self.assertNotIn('planToken',result)
    def test_package_failed_backup_no_install(self):
        d=self.queued()
        result=s.package_transaction(self.plan,d,self.root,self.download,lambda *a:(_ for _ in ()).throw(s.SoftwareError('PACKAGE_BACKUP_INVALID')),lambda name:self.plan,lambda *a:self.fail('verify'),lambda p:self.fail('install'))
        self.assertEqual(result['phase'],'failed');self.assertFalse(result['backupPrepared'])
    def test_package_verify_failure_requires_reconciliation(self):
        d=self.queued();calls=[]
        result=s.package_transaction(self.plan,d,self.root,self.download,self.backup,lambda name:self.plan,lambda *a:(_ for _ in ()).throw(s.SoftwareError('PACKAGE_VERSION_VERIFY_FAILED')),lambda p:calls.append(p))
        self.assertEqual(len(calls),1);self.assertEqual(result['phase'],'recovery_required')
        with self.assertRaisesRegex(s.SoftwareError,'PACKAGE_JOB_OR_RECOVERY_PENDING'):s.update_allowed(self.root)
    def test_package_stale_plan_and_replay(self):
        d=self.queued()
        with self.assertRaisesRegex(s.SoftwareError,'PACKAGE_JOB_OR_RECOVERY_PENDING'):s.update_allowed(self.root)
        result=s.package_transaction(self.plan,d,self.root,self.download,self.backup,lambda name:dict(self.plan,candidate='1.4'),lambda *a:self.fail('verify'),lambda p:self.fail('install'))
        self.assertEqual(result['phase'],'failed');self.assertEqual(result['error'],'PACKAGE_PLAN_STALE')
        from unittest.mock import patch
        with patch.object(s,'PACKAGE_INSTALL_ENABLED',True),patch.object(s,'update_bootstrap_lockdir'),patch.object(s.os.path,'isfile',return_value=True),patch.object(s.os.path,'isdir',return_value=True):
            with self.assertRaisesRegex(s.SoftwareError,'PACKAGE_TOKEN_ALREADY_USED'):s.package_start('nginx',self.plan['token'],True,self.root,self.app,lambda name:self.plan,lambda args:self.fail('launch'))
    def test_package_interrupted_status_is_read_only(self):
        from unittest.mock import patch
        d=self.queued();d['updatedAt']=1;s.update_json(self.root/'apt'/'state.json',d);old=(self.root/'apt'/'state.json').read_bytes()
        with patch.object(s,'package_unit_inactive',return_value=True):self.assertEqual(s.package_status(self.root)['phase'],'recovery_required')
        self.assertEqual((self.root/'apt'/'state.json').read_bytes(),old)
    def test_real_dpkg_private_root_fixture(self):
        import shutil,subprocess
        if not shutil.which('dpkg-deb') or not shutil.which('dpkg'):self.skipTest('dpkg tools unavailable')
        private=self.root/'dpkg-root';(private/'var/lib/dpkg').mkdir(parents=True);(private/'var/lib/dpkg/status').write_text('');(private/'var/lib/dpkg/available').write_text('')
        def make(version,directory):
            directory.mkdir(mode=0o700);build=directory/'build';(build/'DEBIAN').mkdir(parents=True);(build/'usr/share/rf-fixture').mkdir(parents=True)
            (build/'DEBIAN/control').write_text('Package: rf-fixture\nVersion: '+version+'\nArchitecture: all\nMaintainer: Test <test@example.invalid>\nDescription: isolated test fixture\n')
            (build/'usr/share/rf-fixture/version').write_text(version);deb=directory/'fixture.deb'
            subprocess.run(['dpkg-deb','--build',str(build),str(deb)],stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,timeout=15,check=True);shutil.rmtree(build);return deb
        def install(deb):subprocess.run(['dpkg','--root='+str(private),'--refuse-downgrade','--force-confold','--install',str(deb)],stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,timeout=15,check=True)
        install(make('1.2',self.root/'initial'))
        d=self.queued()
        def verify(plan,expected):
            observed=subprocess.check_output(['dpkg-query','--admindir='+str(private/'var/lib/dpkg'),'-W','-f=${Version}','rf-fixture'],text=True,timeout=5);self.assertEqual(observed,expected);self.assertEqual((private/'usr/share/rf-fixture/version').read_text(),expected);return observed
        result=s.package_transaction(self.plan,d,self.root,lambda name,arch,version,directory:make(version,directory),self.backup,lambda name:self.plan,verify,install)
        self.assertEqual(result['phase'],'applied');self.assertEqual(result['observedVersion'],'1.3')
    def test_binary_metadata_without_execution(self):
        import time
        def field(b):
            assert len(b)<128;return bytes([len(b)])+b
        path=self.root/'binary';body=b'path\tgithub.com/MHSanaei/3x-ui\nmod\tgithub.com/MHSanaei/3x-ui\tv1.2.3\n'
        path.write_bytes(b'\xff Go buildinf:'+bytes([8,2])+b'\0'*16+field(b'go1.22.1')+field(body))
        m=s.go_binary_metadata(path,time.monotonic()+2);self.assertEqual(m['module'],'github.com/MHSanaei/3x-ui');self.assertEqual(m['version'],'v1.2.3')
        path.chmod(0o666)
        with self.assertRaisesRegex(s.SoftwareError,'ADAPTER_BINARY_UNTRUSTED'):s.go_binary_metadata(path,time.monotonic()+2)

class PreBetaSafetyTests(unittest.TestCase):
    def test_package_mutation_disabled(self):
        from unittest.mock import patch
        with patch.object(s,'update_root') as root,patch.object(s,'PACKAGE_INSTALL_ENABLED',False):
            with self.assertRaisesRegex(s.SoftwareError,'PACKAGE_INSTALL_DISABLED_PREBETA'):
                s.package_start('nginx','a'*64,True)
            root.assert_not_called()
    def test_queued_rfs_blocks_proxy_cli_before_plan(self):
        import managed_proxy as mp
        from unittest.mock import patch
        from contextlib import nullcontext
        m=mp.Manager()
        with patch.object(m,'lock',return_value=nullcontext()),patch.object(s,'update_allowed',side_effect=s.SoftwareError('UPDATE_RECOVERY_OR_JOB_PENDING')),patch.object(m,'plan') as plan:
            with self.assertRaisesRegex(mp.Invalid,'UPDATE_RECOVERY_OR_JOB_PENDING'):
                m.apply('remove','fixture',None,'a'*64)
            plan.assert_not_called()
    def test_unresolved_service_blocks_proxy(self):
        import managed_proxy as mp
        from unittest.mock import patch
        m=mp.Manager()
        with patch.object(s,'update_allowed'),patch.object(s,'last_operation',return_value={'state':'outcome_unknown'}):
            with self.assertRaisesRegex(mp.Invalid,'SOFTWARE_RECONCILIATION_REQUIRED'):m.require_mutation_ready()
    def test_terminal_jobs_allow_normal_gate(self):
        import managed_proxy as mp
        from unittest.mock import patch
        m=mp.Manager()
        with patch.object(s,'update_state',return_value={'phase':'applied'}),patch.object(s,'package_state',return_value={'phase':'acknowledged'}),patch.object(s,'last_operation',return_value={'state':'acknowledged'}):m.require_mutation_ready()
    def test_update_queue_checks_package_under_lock(self):
        import managed_proxy as mp
        from contextlib import nullcontext
        from unittest.mock import patch
        with patch.object(s.os.path,'isfile',return_value=True),patch.object(s.os.path,'isdir',return_value=True),patch.object(s,'update_bootstrap_lockdir',return_value=Path('/fixture')),patch.object(s,'update_root'),patch.object(s,'update_lock_file',return_value=nullcontext()),patch.object(mp.Manager,'lock',return_value=nullcontext()),patch.object(s,'update_state',return_value=None),patch.object(s,'package_state',return_value={'phase':'recovery_required'}),patch.object(s,'update_prepare_job') as launch:
            with self.assertRaisesRegex(s.SoftwareError,'PACKAGE_JOB_OR_RECOVERY_PENDING'):s.update_start('a'*64,True)
            launch.assert_not_called()

class StableUpdateContractTests(unittest.TestCase):
    def test_exact_channel_ci_and_token(self):
        from unittest.mock import patch
        base,target='a'*40,'b'*40
        tree={'truncated':False,'tree':[{'path':k,'type':'blob','mode':'100644','sha':'c'*40} for k in (*s.UPDATE_RUNTIME,'install.sh')]}
        def plan_for(channel,ci_channel):
            v={'revision':base,'channel':channel}
            paths=[]
            def fetch(path):
                paths.append(path)
                if path=='git/ref/heads/'+channel:return {'object':{'type':'commit','sha':target}}
                if path.startswith('compare/'):return {'status':'ahead','behind_by':0,'ahead_by':1}
                if path.startswith('actions/'):
                    self.assertIn('&branch='+channel+'&',path)
                    return {'workflow_runs':[{'id':42,'head_sha':target,'head_branch':ci_channel,'event':'push','workflow_id':426009990,'status':'completed','conclusion':'success'}]}
                if path.startswith('git/trees/'):return tree
                raise AssertionError(path)
            with patch.object(s,'local_rfs_version',return_value=v),patch.object(s,'update_verify_installed') as verify:
                p=s.update_plan(Path('/fixture'),fetch,clock=lambda:120)
                verify.assert_called_once_with(Path('/fixture'),p['old'],base,channel)
            self.assertEqual(p['channel'],channel)
            self.assertEqual(len(paths),5)
            return p
        main=plan_for('main','main');dev=plan_for('dev','dev')
        self.assertNotEqual(main['token'],dev['token'])
        self.assertEqual(set(s.update_plan_public(main)),set(s.update_plan_public(dev)))
        with self.assertRaisesRegex(s.SoftwareError,'UPDATE_EXACT_CI_NOT_ACCEPTED'):plan_for('main','dev')
        with patch.object(s,'local_rfs_version',return_value={'revision':base,'channel':'local'}):
            with self.assertRaisesRegex(s.SoftwareError,'UPDATE_CHANNEL_UNSUPPORTED'):
                s.update_plan(Path('/fixture'),lambda path:self.fail('unexpected fetch'))

@unittest.skipUnless(sys.platform.startswith('linux') and __import__('os').geteuid()==0,'Linux root filesystem fixture')
class StableUpdateFilesTests(unittest.TestCase):
    def setUp(self):
        import tempfile
        self.tmp=tempfile.TemporaryDirectory(prefix='rfs-main-fixture-',dir='/var/lib')
        self.root=Path(self.tmp.name);self.app=self.root/'app';self.app.mkdir();self.state=self.root/'state';self.state.mkdir(mode=0o700)
        self.base='a'*40;self.target='b'*40
        self.old={f:b'# old fixture\n' for f in s.UPDATE_RUNTIME}
        self.new=dict(self.old);self.new['software_inventory.py']=b'# stable fixture\n';self.new['proxy_rpc.py']=b'# stable rpc fixture\n'
        for f,b in self.old.items():(self.app/f).write_bytes(b)
        (self.app/'revision').write_text(self.base+'\n');(self.app/'channel').write_text('main\n')
        self.plan={'channel':'main','base':self.base,'target':self.target,'changed':list(s.UPDATE_FILES),'old':{f:s.update_blob(b) for f,b in self.old.items()},'new':{f:s.update_blob(b) for f,b in self.new.items()},'ciRunId':42,'expiresAt':600,'token':'c'*64}
    def tearDown(self):self.tmp.cleanup()
    def queued(self):
        s.update_prepare_job(self.plan,self.state,self.app,launch=lambda a:None)
        return s.update_state(self.state)
    def fetch(self,path,raw=False):
        self.assertTrue(raw);return self.new[path.split('/',1)[1]]
    def test_main_apply_preserves_channel(self):
        d=self.queued();verified=[]
        result=s.update_transaction(self.plan,d,self.state,self.app,self.fetch,lambda app,revision:verified.append(revision))
        self.assertEqual(result['phase'],'applied');self.assertEqual(verified,[self.target])
        s.update_verify_installed(self.app,self.plan['new'],self.target,'main')
        self.assertEqual((self.app/'channel').read_text(),'main\n')
    def test_main_rollback_preserves_channel(self):
        d=self.queued();verified=[]
        def verify(app,revision):
            verified.append(revision)
            if revision==self.target:raise s.SoftwareError('UPDATE_RPC_VERIFY_FAILED')
        result=s.update_transaction(self.plan,d,self.state,self.app,self.fetch,verify)
        self.assertEqual(result['phase'],'rolled_back');self.assertEqual(verified,[self.target,self.base])
        s.update_verify_installed(self.app,self.plan['old'],self.base,'main')
    def test_changed_channel_blocks_restore_before_write(self):
        d=self.queued();job=self.state/('job-'+d['id']);backup=job/'backup';backup.mkdir(mode=0o700)
        for f in (*self.plan['changed'],'revision'):(backup/f).write_bytes((self.app/f).read_bytes())
        (self.app/'software_inventory.py').write_bytes(self.new['software_inventory.py'])
        (self.app/'channel').write_text('dev\n')
        with self.assertRaisesRegex(s.SoftwareError,'UPDATE_BASE_CHANGED'):s.update_restore(self.app,job,self.plan)
        self.assertEqual((self.app/'software_inventory.py').read_bytes(),self.new['software_inventory.py'])
    def test_wrong_channel_blocks_transaction(self):
        d=self.queued();(self.app/'channel').write_text('dev\n')
        result=s.update_transaction(self.plan,d,self.state,self.app,lambda *a:self.fail('download called'),lambda *a:self.fail('verify called'))
        self.assertEqual(result['phase'],'failed');self.assertEqual(result['error'],'UPDATE_BASE_CHANGED')
        self.assertEqual((self.app/'revision').read_text(),self.base+'\n')

if __name__=='__main__':unittest.main()
