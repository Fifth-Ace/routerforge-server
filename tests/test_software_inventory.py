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
if __name__=='__main__':unittest.main()
