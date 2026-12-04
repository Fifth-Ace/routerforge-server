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
            for req,expected in [({'op':'software-inventory'},True),({'op':'software-inventory','command':'id'},False),({'op':'software-inventory','confirm':True},False),({'op':'exec'},False)]:
                self.assertEqual(json.loads(r.response(req))['ok'],expected)
        with patch.object(r.os,'geteuid',return_value=1000):
            self.assertEqual(json.loads(r.response({'op':'software-inventory'}))['error'],'ROOT_LINUX_REQUIRED')
if __name__=='__main__':unittest.main()
