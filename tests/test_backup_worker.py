"""Real transient systemd unit + Restic, isolated CI data. No installed RFS changes."""
import contextlib
import importlib.util
import os
import sqlite3
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
import shutil

class RealWorker(unittest.TestCase):
    def test_systemd_roundtrip(self):
        if not (os.geteuid()==0 and Path('/run/systemd/system').is_dir() and shutil.which('restic')):
            if os.environ.get('RFS_REQUIRE_SYSTEMD')=='1': self.fail('Root/systemd/Restic required in CI')
            self.skipTest('root/systemd/Restic fixture required')
        with tempfile.TemporaryDirectory(prefix='rfs-worker-fixture-',dir='/var/lib') as tmp:
            base=Path(tmp); module=base/'backup.py'; root=base/'engine'; source=base/'data'; source.mkdir(); repo=base/'repo';repo.mkdir()
            original=(Path(__file__).resolve().parents[1]/'backup.py').read_text(encoding='utf-8')
            # Substitute only fixed paths, run all production code unchanged otherwise.
            old="ROOT = Path('/var/lib/routerforge-server/backup-engine')";old_app="APP = '/opt/routerforge-server/backup.py'"
            self.assertEqual(original.count(old),1);self.assertEqual(original.count(old_app),1)
            module.write_text(original.replace(old,'ROOT = Path('+repr(str(root))+')').replace(old_app,'APP = '+repr(str(module))),encoding='utf-8')
            spec=importlib.util.spec_from_file_location('fixture_backup',module);b=importlib.util.module_from_spec(spec);spec.loader.exec_module(b)
            e=b.Engine(); created=[]
            def wait(r):
                ident=r['id'];created.append(ident);deadline=time.monotonic()+120
                while time.monotonic()<deadline:
                    result=b.run_status(e,ident,True)
                    if result['state'] in b.TERMINAL:
                        self.assertEqual(result['state'],'success',result);return result
                    time.sleep(.25)
                self.fail('Worker timed out: '+str(b.run_status(e,ident,True)))
            try:
                e.add('local',str(repo),None,'fixture-password-only',True)
                db=source/'live.db'
                with contextlib.closing(sqlite3.connect(db)) as conn:
                    conn.execute('PRAGMA journal_mode=WAL');conn.execute('CREATE TABLE t(v TEXT)');conn.execute("INSERT INTO t VALUES ('worker')");conn.commit()
                    task=b.task_save(e,{'id':'app','profile':'local','mode':'applications','paths':[str(source)],'sqlite':[str(db)],'schedule':'hourly'})
                    # Force this fixture's task to become due; tick uses actual systemd-run.
                    task['schedule_since']=time.time()-3601;b.atomic_json(b.task_path(e,'app'),task)
                    result=wait(b.tick(e));self.assertTrue(result['scheduled']);snapshot=result['result_snapshot']
                    # Wait for the worker unit to relinquish its lock, then start restore.
                    deadline=time.monotonic()+10
                    while e.busy() and time.monotonic()<deadline: time.sleep(.1)
                    restored=wait(b.start(e,'restore','local',snapshot));target=Path(restored['result_target'])
                    with contextlib.closing(sqlite3.connect(target/(e.capture/task['identity']).relative_to('/')/'sqlite-000.db')) as copy:
                        self.assertEqual(copy.execute('SELECT v FROM t').fetchall(),[('worker',)])
                    deadline=time.monotonic()+10
                    while e.busy() and time.monotonic()<deadline: time.sleep(.1)
                    key='ab'*32
                    queued=b.rpc(e,{'action':'portable-export-start','profile':'local','snapshot':snapshot,'compression':'fast','key':key,'storage':'server'})
                    self.assertNotIn(key,__import__('json').dumps(queued));self.assertNotIn(key,(e.runs/(queued['id']+'.json')).read_text())
                    exported=wait(queued)
                    self.assertFalse((e.runs/(queued['id']+'.rff-key')).exists())
                    catalog=b.rff_list(e);self.assertEqual(len(catalog),1);self.assertEqual(catalog[0]['id'],exported['result_archive'])
                    archive=b.rff_catalog(e)/catalog[0]['id']/'archive.rff'
                    with archive.open('rb') as f:
                        other=b.Engine(base/'fresh-engine'); imported=b.rff_import(other,f,key)
                    self.assertEqual(imported['sha256'],catalog[0]['sha256'])
                    deadline=time.monotonic()+10
                    while e.busy() and time.monotonic()<deadline: time.sleep(.1)
                    b.profile_add_rpc(e,{'id':'direct','repository':str(base/'direct'),'mount':None,'backend':'local','password':'','initialize':True,'credentials':None,'format':'rff'})
                    task=b.task_save(e,{'id':'direct-task','profile':'direct','mode':'applications','paths':[str(source)],'sqlite':[str(db)],'format':'rff','encrypted':True,'key':key,'retention':{'last':1},'schedule':'daily'})
                    task['schedule_since']=time.time()-86401;b.atomic_json(b.task_path(e,'direct-task'),task)
                    direct=wait(b.tick(e));self.assertTrue(direct['scheduled']);self.assertIn('result_archive',direct)
                    self.assertNotIn(key,__import__('json').dumps(direct));self.assertFalse((e.runs/(direct['id']+'.rff-key')).exists())
                    self.assertEqual(b.rff_list(e,'nas:direct')[0]['id'],direct['result_archive'])

            finally:
                for ident in created: subprocess.run(['/usr/bin/systemctl','stop',b.unit_name(ident)],capture_output=True,timeout=45)

if __name__=='__main__': unittest.main()
