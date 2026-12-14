import sys,unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import software_inventory as s

class CatalogTests(unittest.TestCase):
    def fake(self,tool,args,deadline):
        if tool=='dpkg-query':
            return '\n'.join([f'pkg{i:03}\t1.0\tamd64\tinstalled' for i in range(83)]+['restic\t0.16.0\tamd64\tinstalled','libc6:i386\t2.1\ti386\tinstalled','removed\t1.0\tamd64\tconfig-files','broken']),0
        if tool=='apt-cache':return '\n'.join(f'{name}:\n  Candidate: 9.0' for name in args[1:]),0
        if tool=='dpkg':return '',0
        self.fail(tool)
    def test_pagination_all(self):
        first=s.apt_catalog('',0,self.fake);second=s.apt_catalog('',1,self.fake);last=s.apt_catalog('',2,self.fake)
        self.assertEqual([len(x['rows']) for x in (first,second,last)],[40,40,5]);self.assertEqual(first['total'],85)
        self.assertEqual(len({p['name'] for x in (first,second,last) for p in x['rows']}),85)
        self.assertEqual(first['skipped'],1)
    def test_search_and_capability(self):
        with patch.object(s,'PACKAGE_INSTALL_ENABLED',True):
            r=s.apt_catalog('restic',0,self.fake)['rows'][0];self.assertTrue(r['installSupported']);self.assertEqual(r['update'],'available_cache')
            r=s.apt_catalog('libc6:',0,self.fake)['rows'][0];self.assertFalse(r['installSupported']);self.assertTrue(r['preview']);self.assertEqual(r['name'],'libc6:i386')
        with patch.object(s,'PACKAGE_INSTALL_ENABLED',False):self.assertFalse(s.apt_catalog('restic',0,self.fake)['rows'][0]['installSupported'])
    def test_invalid_queries(self):
        for query,page in [('x;id',0),('x',-1),('x',True),('x',10000),('x'*65,0)]:
            with self.assertRaisesRegex(s.SoftwareError,'APT_CATALOG_REQUEST_INVALID'):s.apt_catalog(query,page,lambda *a:self.fail('command'))
    def test_cache_failure_is_unknown(self):
        r=s.apt_catalog('restic',0,lambda tool,args,deadline:(None,'timeout') if tool=='apt-cache' else self.fake(tool,args,deadline));self.assertFalse(r['cacheAvailable']);self.assertEqual(r['rows'][0]['update'],'unknown');self.assertFalse(r['rows'][0]['installSupported'])
    def test_cli_package_has_no_daemon(self):
        self.assertEqual(s.package_service('restic',lambda *a:self.fail('service command')),'inactive')
    def test_readonly_plan_generic(self):
        def fake(tool,args,deadline):
            if tool=='dpkg-query':return 'libc6\t2.1\tinstalled\n',0
            if tool=='apt-cache':return 'libc6:i386:\n  Candidate: 2.2\n',0
            if tool=='dpkg':return '',0
            if tool=='apt-get':return 'Inst libc6:i386 [2.1] (2.2 Ubuntu)\nConf libc6:i386 (2.2 Ubuntu)\n',0
            self.fail(tool)
        p=s.apt_plan('libc6:i386',fake);self.assertEqual(p['name'],'libc6:i386');self.assertTrue(p['simulationOnly'])
        with self.assertRaisesRegex(s.SoftwareError,'SOFTWARE_PACKAGE_UNSUPPORTED'):s.apt_plan('x;id',lambda *a:self.fail('command'))
        with self.assertRaisesRegex(s.SoftwareError,'PACKAGE_UNSUPPORTED'):s.package_plan('libc6',lambda *a:self.fail('command'))
if __name__=='__main__':unittest.main()
