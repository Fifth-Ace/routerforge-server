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

if __name__=='__main__':unittest.main()
