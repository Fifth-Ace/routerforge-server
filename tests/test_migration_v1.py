"""Portable planner checks and Linux-only real rsync, ACL and Worker tests."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import nullcontext
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import migration as m




class MigrationPresentation(unittest.TestCase):
    def test_finalized_state_exposes_only_new_operation_actions(self):
        self.assertEqual(m.api_actions(dict(id='a'*32,phase='cancelled',finalized=True)),['check','prepare'])

    def test_finalize_records_report_history_and_is_idempotent(self):
        import backup
        with tempfile.TemporaryDirectory() as temp,patch.object(m,'ROOT',Path(temp)), \
             patch.object(m,'migration_lock',return_value=nullcontext()), \
             patch.object(m,'recovery_target_lock',return_value=nullcontext()):
            root=Path(temp);ident='a'*32;job=root/ident;job.mkdir()
            backup.atomic_json(root/'current.json',dict(id=ident,phase='done',host='source.example',jobStarted=10,jobEnded=30,source_live=True))
            backup.atomic_json(root/'api.json',{})
            backup.atomic_json(job/'presentation.json',dict(accepted=True,reportReady=True,planned=2048,transferred=1024,verification='passed'))
            (job/'report.txt').write_text('final report fixture')
            request=dict(id=ident,requestId='b'*32,applicationsConfirmed=True,sshConfirmed=True,dnsState='deferred',cleanupChoice='keep',sourceName='Source VPS',destinationName='Target VPS')
            with patch.object(m.time,'time',return_value=30):
                first=m.finalize_migration(request,dict(id=ident,active=False))
            self.assertTrue(first['finalized'])
            self.assertEqual(json.loads((root/'current.json').read_text())['phase'],'cancelled')
            self.assertTrue(json.loads((root/'current.json').read_text())['finalized'])
            history=m.migration_history();self.assertEqual(len(history),1)
            self.assertEqual(history[0]['report'],'final report fixture')
            self.assertEqual(history[0]['source'],'Source VPS')
            self.assertEqual(history[0]['destination'],'Target VPS')
            self.assertEqual(history[0]['technicalDuration'],20)
            self.assertEqual(history[0]['acceptanceWaitSeconds'],0)
            self.assertEqual(history[0]['plannedBytes'],2048)
            self.assertEqual(history[0]['dataBytes'],1024)
            second=m.finalize_migration(request,dict(id=ident,active=False))
            self.assertEqual(second['history']['id'],ident)

    def test_history_separates_technical_transfer_from_acceptance_wait(self):
        import backup
        with tempfile.TemporaryDirectory() as temp,patch.object(m,'ROOT',Path(temp)):
            root=Path(temp);ident='e'*32;job=root/ident;job.mkdir()
            state=dict(id=ident,host='source.example',sourceName='Source VPS',destinationName='Target VPS',jobStarted=100,jobEnded=200)
            view=dict(accepted=True,reportReady=True,planned=4096,transferred=2048,verification='passed')
            entry=m.record_migration_history(job,state,view,dict(applicationsConfirmed=True),500)
            self.assertEqual(entry['duration'],100)
            self.assertEqual(entry['technicalDuration'],100)
            self.assertEqual(entry['acceptanceWaitSeconds'],300)
            self.assertEqual(entry['plannedBytes'],4096)
            self.assertEqual(entry['dataBytes'],2048)

    def test_legacy_current_history_uses_durable_job_end(self):
        import backup
        with tempfile.TemporaryDirectory() as temp,patch.object(m,'ROOT',Path(temp)):
            root=Path(temp);ident='f'*32
            backup.atomic_json(root/'history.json',dict(items=[dict(id=ident,startedAt=100,endedAt=500,duration=400)]))
            backup.atomic_json(root/'current.json',dict(id=ident,finalized=True,jobStarted=100,jobEnded=200,finalizedAt=500))
            row=m.migration_history()[0]
            self.assertEqual(row['technicalDuration'],100)
            self.assertEqual(row['acceptanceWaitSeconds'],300)

    def test_finalize_requires_cleanup_when_selected(self):
        import backup
        with tempfile.TemporaryDirectory() as temp,patch.object(m,'ROOT',Path(temp)), \
             patch.object(m,'migration_lock',return_value=nullcontext()), \
             patch.object(m,'recovery_target_lock',return_value=nullcontext()):
            root=Path(temp);ident='c'*32;job=root/ident;job.mkdir()
            backup.atomic_json(root/'current.json',dict(id=ident,phase='done',host='source.example'))
            backup.atomic_json(job/'presentation.json',dict(accepted=True,reportReady=True))
            with self.assertRaisesRegex(ValueError,'MIGRATION_CLEANUP_NOT_READY'):
                m.finalize_migration(dict(id=ident,requestId='d'*32,applicationsConfirmed=True,sshConfirmed=True,
                                         dnsState='switched',cleanupChoice='cleaned'),dict(id=ident,active=False))

    def test_same_size_disk_accounting_is_streaming(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp)
            job=root/'job';job.mkdir()
            state=dict(spaceEfficient=True,diskBaseline=dict(used=30*2**30),plannedBytes=8*2**30,
                       phase='ready',published=False)
            with patch.object(m,'disk_snapshot',return_value=dict(total=40*2**30,used=30*2**30,free=10*2**30)), \
                 patch.object(m,'disk_path_bytes',side_effect=lambda path: 128 if str(path).endswith('direct-rollback') else 0), \
                 patch.object(m,'managed_swap_bytes',return_value=4*2**30):
                disk=m.disk_accounting(job,state,dict(planned=8*2**30))
            self.assertEqual(disk['staging'],0)
            self.assertEqual(disk['incoming'],8*2**30)
            self.assertGreaterEqual(disk['estimatedPeak'],38*2**30)
            self.assertEqual(disk['managedSwap'],4*2**30)

    def test_legacy_disk_accounting_uses_destination_free_space(self):
        with tempfile.TemporaryDirectory() as temp:
            job=Path(temp)/('a'*32);job.mkdir()
            state=dict(spaceEfficient=False,diskBaseline=dict(used=47*2**30),plannedBytes=22*2**30)
            with patch.object(m,'disk_snapshot',return_value=dict(total=58*2**30,used=47*2**30,free=11*2**30)), \
                 patch.object(m,'disk_path_bytes',side_effect=lambda path: 22*2**30 if Path(path).name=='stage' else 0), \
                 patch.object(m,'managed_swap_bytes',return_value=int(4.1*2**30)):
                disk=m.disk_accounting(job,state,dict(planned=22*2**30))
            self.assertEqual(disk['free'],11*2**30)
            self.assertEqual(disk['staging'],22*2**30)

    def test_completed_disk_accounting_drops_preflight_reservation(self):
        with tempfile.TemporaryDirectory() as temp:
            job=Path(temp)/('b'*32);job.mkdir()
            state=dict(spaceEfficient=False,diskBaseline=dict(used=47*2**30),plannedBytes=22*2**30,
                       phase='done',published=True)
            view=dict(accepted=True,reportReady=True,planned=22*2**30)
            with patch.object(m,'disk_snapshot',return_value=dict(total=58*2**30,used=47*2**30,free=11*2**30)), \
                 patch.object(m,'disk_path_bytes',side_effect=lambda path: 22*2**30 if Path(path).name=='stage' else 0), \
                 patch.object(m,'managed_swap_bytes',return_value=int(4.1*2**30)):
                disk=m.disk_accounting(job,state,view)
            self.assertEqual(disk['estimatedPeak'],47*2**30)
            self.assertEqual(disk['requiredFree'],0)
            self.assertEqual(disk['deficit'],0)
            self.assertEqual(disk['reclaimable'],22*2**30)


    def test_same_size_direct_capacity_uses_delta_and_rollback_overhead(self):
        with tempfile.TemporaryDirectory() as temp, patch.object(m,'ROOT',Path(temp)):
            root=Path(temp);job=root/('a'*32);job.mkdir();(job/'presentation.json').write_text('{}')
            state=dict(id=job.name,spaceEfficient=True,plannedBytes=2*2**30,
                       directRollbackEstimate=1*2**30,diskBaseline=dict(used=32*2**30),phase='ready')
            with patch.object(m,'disk_snapshot',return_value=dict(total=40*2**30,used=34*2**30,free=6*2**30)), \
                 patch.object(m,'disk_path_bytes',return_value=0),patch.object(m,'managed_swap_bytes',return_value=0):
                disk=m.direct_capacity_check(job,state)
            self.assertEqual(disk['requiredFree'],3*2**30)
            self.assertEqual(disk['staging'],0)
            state['directRollbackEstimate']=7*2**30
            with patch.object(m,'disk_snapshot',return_value=dict(total=40*2**30,used=39*2**30,free=1*2**30)), \
                 patch.object(m,'disk_path_bytes',return_value=0),patch.object(m,'managed_swap_bytes',return_value=0):
                with self.assertRaisesRegex(ValueError,'MIGRATION_INSUFFICIENT_SPACE'):
                    m.direct_capacity_check(job,state)

    def test_disk_exclusions_are_explicit_and_scoped(self):
        paths=['/opt/app','/var/log','/var/log/journal','/root/.cache']
        self.assertEqual(m.apply_disk_exclusions(paths,['/var/log']),['/opt/app','/root/.cache'])
        with self.assertRaisesRegex(ValueError,'MIGRATION_DISK_EXCLUSION'):
            m.validate_disk_exclusions(['/'])
        with self.assertRaisesRegex(ValueError,'NOT_ANALYZED'):
            m.validate_disk_exclusions(['/var/log'],[dict(path='/root/.cache',bytes=1)])

    def test_direct_manifest_has_no_full_root_requirement(self):
        with tempfile.TemporaryDirectory() as temp:
            job=Path(temp)
            manifest=m.direct_manifest(job,['/opt/app','/etc/systemd/system/app.service'])
            self.assertEqual(manifest.read_text().splitlines(),['etc/systemd/system/app.service','opt/app'])
            self.assertFalse((job/'stage').exists())

    @unittest.skipUnless(sys.platform=='linux','rsync argument planner')
    def test_direct_sync_uses_selective_rollback_not_delete(self):
        with tempfile.TemporaryDirectory() as temp,patch.object(m,'ROOT',Path(temp)):
            root=Path(temp);job=root/('a'*32);job.mkdir();(job/'presentation.json').write_text('{}')
            captured=[]
            result=subprocess.CompletedProcess([],0,stdout={'Total bytes received':3,'Total transferred file size':2},stderr='')
            with patch.object(m,'api_transfer',side_effect=lambda args,*rest:captured.append(args) or result), \
                 patch.object(m,'direct_exclusions',return_value=['/etc/ssh']),patch.object(m,'disk_path_bytes',return_value=0), \
                 patch.object(m,'refresh_disk_accounting'):
                m.direct_sync(['ssh'],'root@src',job,['/opt/app'],'remote')
            self.assertTrue(captured)
            self.assertIn('--backup',captured[0])
            self.assertNotIn('--delete',captured[0])

    def test_cleanup_action_only_after_acceptance(self):
        with tempfile.TemporaryDirectory() as temp,patch.object(m,'ROOT',Path(temp)):
            root=Path(temp);job=root/('a'*32);job.mkdir()
            (job/'stage').mkdir();(job/'stage'/'payload').write_text('x')
            state=dict(id=job.name,phase='done',cleanupAccepted=False)
            m.view_update(job,accepted=True,reportReady=True)
            with patch.object(m,'disk_snapshot',return_value=dict(total=1,used=1,free=0)), \
                 patch.object(m,'disk_path_bytes',return_value=0),patch.object(m,'managed_swap_bytes',return_value=0):
                removed=m.cleanup_migration_artifacts(job,state)
            self.assertIn('stage',removed)
            self.assertFalse((job/'stage').exists())
            self.assertTrue(state['cleanupAccepted'])

    def test_cleanup_is_idempotent_after_first_pass(self):
        with tempfile.TemporaryDirectory() as temp,patch.object(m,'ROOT',Path(temp)):
            root=Path(temp);job=root/('c'*32);job.mkdir()
            (job/'stage').mkdir();(job/'stage'/'payload').write_text('x')
            state=dict(id=job.name,phase='done',cleanupAccepted=False)
            m.view_update(job,accepted=True,reportReady=True)
            with patch.object(m,'disk_snapshot',return_value=dict(total=1,used=1,free=0)), \
                 patch.object(m,'disk_path_bytes',return_value=0),patch.object(m,'managed_swap_bytes',return_value=0):
                self.assertEqual(m.cleanup_migration_artifacts(job,state),['stage'])
                self.assertEqual(m.cleanup_migration_artifacts(job,state),[])
            self.assertTrue(m.api_read(job/'presentation.json')['cleanup']['verified'])

    def test_cleanup_rpc_is_idempotent_without_source_credentials(self):
        import backup
        with tempfile.TemporaryDirectory() as temp,patch.object(m,'ROOT',Path(temp)):
            root=Path(temp);ident='d'*32;job=root/ident;job.mkdir()
            (job/'stage').mkdir();(job/'stage'/'payload').write_text('x')
            backup.atomic_json(root/'current.json',dict(id=ident,phase='done',source_live=True,cleanupAccepted=False))
            backup.atomic_json(root/'api.json',dict(running=False,started=0,ended=0))
            backup.atomic_json(job/'presentation.json',dict(accepted=True,reportReady=True,planned=1))
            request=dict(action='migration-cleanup',id=ident,requestId='f'*32)
            with patch.object(m,'disk_snapshot',return_value=dict(total=10,used=5,free=5)), \
                 patch.object(m,'disk_path_bytes',return_value=0),patch.object(m,'managed_swap_bytes',return_value=0), \
                 patch.object(m,'call',return_value=''):
                first=m.api_rpc(request)
            self.assertEqual(first['op'],'cleanup')
            self.assertTrue(first['running'])
            self.assertTrue((root/'progress.json').is_file())
            duplicate=m.api_rpc(request)
            self.assertEqual(duplicate['run'],first['run'])
            m.api_run(first['run'])
            progress=json.loads((root/'progress.json').read_text())
            self.assertEqual(progress['stage'],'complete')
            self.assertEqual(progress['remainingArtifacts'],[])
            events=json.loads((job/'activity.json').read_text())['events']
            self.assertEqual([event['detail'] for event in events if event['operation']=='cleanup'],['started','complete'])
            second=m.api_rpc(dict(action='migration-cleanup',id=ident))
            self.assertTrue(second['cleaned'])
            self.assertEqual(second['removed'],[])
            self.assertEqual(second['disk']['reclaimable'],0)

    def test_cleanup_progress_retries_only_remaining_artifacts(self):
        with tempfile.TemporaryDirectory() as temp,patch.object(m,'ROOT',Path(temp)):
            root=Path(temp);job=root/('e'*32);job.mkdir()
            for name in ('stage','prior-stage'):
                (job/name).mkdir();(job/name/'payload').write_text(name)
            state=dict(id=job.name,phase='done',cleanupAccepted=False)
            m.view_update(job,accepted=True,reportReady=True)
            progress=[]
            import shutil as shutil_module
            original=shutil_module.rmtree
            calls={'count':0}
            def fail_second(path,*args,**kwargs):
                calls['count']+=1
                if calls['count']==2:raise OSError('busy')
                return original(path,*args,**kwargs)
            with patch.object(m,'disk_snapshot',return_value=dict(total=10,used=5,free=5)), \
                 patch.object(m,'disk_path_bytes',return_value=1),patch.object(m,'managed_swap_bytes',return_value=0), \
                 patch.object(shutil_module,'rmtree',side_effect=fail_second):
                with self.assertRaisesRegex(OSError,'busy'):
                    m.cleanup_migration_artifacts(job,state,progress.append)
            self.assertFalse(state.get('cleanupAccepted',False))
            self.assertFalse((job/'stage').exists())
            self.assertTrue((job/'prior-stage').exists())
            self.assertIn('failed',[row['stage'] for row in progress])
            with patch.object(m,'disk_snapshot',return_value=dict(total=10,used=4,free=6)), \
                 patch.object(m,'disk_path_bytes',return_value=1),patch.object(m,'managed_swap_bytes',return_value=0):
                m.cleanup_migration_artifacts(job,state,progress.append)
            self.assertTrue(state['cleanupAccepted'])
            self.assertFalse((job/'prior-stage').exists())
            self.assertEqual(progress[-1]['stage'],'complete')

    def test_provider_replacement(self):
        def command(*args):
            if args[0]=='apt-cache':return 'Provides: time-daemon\nConflicts: time-daemon\n'
            if 'Provides' in args[2]:return 'time-daemon'
            return 'ii  optional'
        with patch.object(m,'call',command):
            flags=m.replacement_flags('Remv systemd-timesyncd\nInst chrony',set())
            self.assertNotIn('--no-remove',flags)
            with self.assertRaises(ValueError):
                m.replacement_flags('Remv openssh-server\nInst chrony',set())

    @unittest.skipUnless(sys.platform=='linux','Linux kernel layout')
    def test_kernel_resume(self):
        import backup
        with tempfile.TemporaryDirectory() as temp,patch.object(m,'ROOT',Path(temp)):
            root=Path(temp)
            job=root/('a'*32)
            job.mkdir()
            (root/'boot').mkdir()
            (root/'run').mkdir()
            (root/'run/reboot-required').touch()
            (root/'boot/vmlinuz-9.1').touch()
            (root/'boot/vmlinuz').symlink_to('vmlinuz-9.1')
            (root/'boot/initrd.img-9.1').touch()
            (root/'lib/modules/9.1/build').mkdir(parents=True)
            (root/'lib/modules/9.1/build/Makefile').touch()
            src=dict(kernel='old',dkms='vpn/1, old, x86_64: installed')
            with patch.object(m,'call',return_value='Candidate: (none)'):
                self.assertEqual(m.pending_module_kernel(src,root),'9.1')
            with patch.object(m,'call',return_value='Candidate: 1.0'):
                self.assertEqual(m.pending_module_kernel(src,root),'')
            state=dict(id=job.name,phase='prepare',fullRoot=True,kernelResume=dict(
                boot='previous',run='a',machine='target',kernel=os.uname().release))
            backup.atomic_json(root/'api.json',dict(run='a'))
            backup.atomic_json(job/'source.json',src)
            with patch.object(m,'call',return_value='target'),patch.object(m,'clone_validate'),patch.object(m,'prepare_clone_modules') as prepare:
                self.assertTrue(m.resume_kernel_preparation(state,job))
                prepare.assert_called_once_with(job,src)
            self.assertEqual(state['phase'],'ready')
            self.assertNotIn('kernelResume',state)

    def test_document_alias_preserved(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp).resolve()
            stage=root/'stage'
            target=root/'target'
            alias=Path('usr/share/doc/grub2-common')
            (stage/alias/'examples').mkdir(parents=True)
            (target/alias).parent.mkdir(parents=True)
            outside=root/'outside'
            outside.mkdir()
            (target/alias).symlink_to(outside,target_is_directory=True)
            with patch.object(m,'clone_preserved',return_value=set()):
                plan=m.clone_plan(stage,target,root).read_bytes()
            self.assertNotIn(b'grub2-common',plan)
            self.assertTrue((target/alias).is_symlink())
            self.assertFalse(list(outside.iterdir()))

    def test_classify_applications(self):
        def status(*args):
            return 'LoadState=loaded\nActiveState=failed\nResult=exit-code\nExecMainStatus=1'
        with patch.object(m,'call',status):
            self.assertEqual(m.classify_applications(['demo.service']),['demo.service'])
            for name in ('ssh.service','docker.service','postgresql.service'):
                with self.assertRaises(ValueError):m.classify_applications([name])
        with patch.object(m,'call',return_value='LoadState=loaded\nActiveState=inactive\nConditionResult=no'):
            self.assertEqual(m.classify_applications(['upower.service']),[])

    def test_clone_replacements(self):
        record=b'Status: install ok installed\nProvides: time-daemon\nConflicts: time-daemon\n'
        tool=b'Status: install ok installed\n'
        source={'chrony':record,'mtr':tool}
        target={'systemd-timesyncd':record,'mtr-tiny':tool,'openssh-server':tool}
        self.assertEqual(m.clone_replacements(source,target),{'systemd-timesyncd':'chrony','mtr-tiny':'mtr'})
        self.assertEqual(m.clone_replacements(source,source),{})

    def test_repo_proof(self):
        with tempfile.TemporaryDirectory() as temp:
            job=Path(temp).resolve()
            stage=job/'stage'
            key=stage/'etc/apt/keyrings/vendor.gpg'
            key.parent.mkdir(parents=True)
            key.write_text('fixture')
            path=stage/'etc/apt/sources.list.d/vendor.list'
            path.parent.mkdir(parents=True)
            line='deb [signed-by=/etc/apt/keyrings/vendor.gpg] https://vendor.example/linux noble stable'
            path.write_text(line)
            with patch.object(m.subprocess,'run') as probe:
                m.refresh_clone_repositories(job,stage,'resolute')
                self.assertIn('resolute',path.read_text())
                path.write_text(line)
                m.refresh_clone_repositories(job,stage,'resolute',False)
                self.assertIn('resolute',path.read_text())
                key.write_text('changed')
                path.write_text(line)
                m.refresh_clone_repositories(job,stage,'resolute',False)
                self.assertEqual(line,path.read_text())
                probe.assert_called_once()

    def test_redact_technical_output(self):
        message='Authorization: Bearer abc123\nhttps://user:pass@example.org/\n-----BEGIN PRIVATE KEY-----\nsecretdata\n-----END PRIVATE KEY-----\nfailed unit'
        result=m.failure_info(subprocess.CalledProcessError(2,['systemctl','start','demo.service'],stderr=message),'start','activate','job')
        self.assertEqual(result['rc'],2)
        self.assertIn('failed unit',result['detail'])
        for value in ('abc123','secretdata','user:pass'):self.assertNotIn(value,result['detail'])

    def test_repeat_checks_only_after_deployment(self):
        for phase in ('initial','prepare','publish','deferred','retry'):
            self.assertFalse({'restart','verify'} & set(m.api_actions(dict(phase=phase))))
        state=dict(phase='done',cutover=True,sourceStopped=True)
        self.assertIn('verify',m.api_actions(state))
        self.assertNotIn('restart',m.api_actions(state))
        self.assertIn('restart',m.api_actions(dict(state,reviewUnits=['demo.service'])))

    def test_activity_window(self):
        with tempfile.TemporaryDirectory() as temp:
            path=Path(temp)
            for i in range(90):m.activity(path,'install',str(i))
            events=m.api_read(path/'activity.json')['events']
            self.assertEqual(len(events),80)
            self.assertEqual(events[0]['detail'],'10')
            self.assertEqual(events[-1]['detail'],'89')

    def test_working_dkms(self):
        src=dict(kernel='6.8',dkms='vpn/1, 6.7, x86_64: installed\nvpn/2, 6.8, x86_64: installed\nother/1, 6.8, x86_64: built')
        self.assertEqual(m.working_dkms(src),{'vpn':'2'})

    def test_dkms_sources_only_are_selected_without_status(self):
        src=dict(kernel='6.8.0-155-generic',dkms='',dkms_loaded=[],dkms_modules=[
            dict(name='amneziawg',version='63ed35de3d3f',source='/usr/src/amneziawg-63ed35de3d3f',
                 autoinstall=True,built_modules=['amneziawg'])])
        rows=m.dkms_requirements(src,'6.8.0-155-generic')
        self.assertEqual([(r['name'],r['version']) for r in rows], [('amneziawg','63ed35de3d3f')])
        self.assertTrue(rows[0]['required'])
        self.assertEqual(rows[0]['source_kernel'],'6.8.0-155-generic')
        self.assertEqual(rows[0]['target_kernel'],'6.8.0-155-generic')

    def test_dkms_multiple_unregistered_versions_fail_explicitly(self):
        src=dict(kernel='6.8',dkms='',dkms_loaded=[],dkms_modules=[
            dict(name='demo',version='old',source='/usr/src/demo-old'),
            dict(name='demo',version='new',source='/usr/src/demo-new')])
        with self.assertRaisesRegex(ValueError,'DEPLOY_DKMS_VERSION_AMBIGUOUS demo'):
            m.dkms_requirements(src,'6.8')

    def test_dkms_status_tracks_kernel_and_state(self):
        rows=m.parse_dkms_status('demo/1, 6.8.0, x86_64: installed\n demo/1, 6.9.0, x86_64: built')
        self.assertEqual([(x['kernel'],x['state']) for x in rows],[('6.8.0','installed'),('6.9.0','built')])
        source=dict(kernel='6.8.0',dkms='demo/1, 6.8.0, x86_64: installed',dkms_modules=[])
        self.assertEqual(m.dkms_requirements(source,'6.9.0')[0]['version'],'1')

    def test_stream_records_and_silent_cancel(self):
        import backup
        from concurrent.futures import ThreadPoolExecutor
        import time
        with tempfile.TemporaryDirectory() as tmp,ThreadPoolExecutor(1) as pool:
            job=Path(tmp)
            backup.atomic_json(job/'sync.json',dict(run='abc',actions=['stop']))
            script=r"""import os,time
os.write(1,b'\r  1,024  50% ')
os.write(1,b'1.75MB/s   0:00:02 (xfr#2, to-chk=4/10)\r')
time.sleep(1.5)
os.write(2,b'  1,536  75%  1.50MB/s  0:00:01\r')
time.sleep(12)"""
            work=pool.submit(m.api_transfer,[sys.executable,'-c',script],job,2048)
            values=set()
            for _ in range(60):
                row=m.api_read(job/'stream.json')
                values.add(row.get('bytes'))
                if 1536 in values:break
                time.sleep(.1)
            m.request_sync(job,'abc','stop')
            with self.assertRaises(m.TransferStopped):work.result(timeout=8)
            self.assertTrue({1024,1536}<=values)
            self.assertEqual((row['processed'],row['files']),(6,2))
            self.assertEqual(m.api_read(job/'stream.json')['mode'],'cancelled')
            with patch.object(m,'resume_timer'):
                (job/'stage').mkdir()
                (job/'stage/partial').touch()
                m.clear_initial(job)
                self.assertFalse((job/'stage').exists())

    def test_fast_plan(self):
        files={}
        for path in ('foo','../bad','/abs','a//b','a\\#012b','b','c','d'):
            m.record_payload(('RFS:>f+++++++++:1024:'+path).encode(),files)
        m.record_payload(b'RFS:hf+++++++++:1024:hard',files)
        self.assertEqual(set(files),{'foo','b','c','d'})
        self.assertEqual(m.transfer_groups(files,2),[['b','d'],['c','foo']])
        ssh=m.independent_ssh(['ssh','-o','ControlMaster=auto','-o','ControlPersist=60','-S','socket','-i','key'])
        self.assertNotIn('socket',ssh)
        self.assertIn('ControlPath=none',ssh)
        self.assertIn('key',ssh)
        for k in files:files[k]=32*1024**2
        for rates,expected in [([1,2,4],4),([1,2,2.1],2),([2,0],1)]:
            with patch.object(m,'probe_rate',side_effect=rates):
                self.assertEqual(m.choose_workers(None,[],None,files,'auto'),expected)
        for path in ('/etc/crontab','/var/spool/cron/crontabs/demo','/home/demo/.config/systemd/user/bot.service'):
            self.assertTrue(m.delayed_path(path))
        self.assertFalse(m.delayed_path('/home/demo/data'))

    def test_platform_pair_and_legacy_error(self):
        def host(os_id,version,arch):
            def cmd(*args):
                return {('cat','/etc/os-release'):f'ID={os_id}\nVERSION_ID="{version}"\n',
                        ('uname','-m'):arch+'\n',('uname','-r'):'6.8.0-88-generic\n'}[args]
            return cmd
        good=host('ubuntu','24.04','x86_64')
        for side in ('source','destination'):
            bad=host('debian','12','aarch64')
            pair=m.platform_pair(bad if side=='source' else good,bad if side=='destination' else good)
            self.assertEqual([k for k,v in pair.items() if not v['compatible']],[side])
            self.assertEqual(pair[side]['version'],'12')
            with self.assertRaisesRegex(ValueError,'Ubuntu 24.04'):m.inventory(bad)
            result,actions=m.view_result(dict(phase='inventory'),dict(error='MIGRATION_PLATFORM'),dict(hosts=pair),False,False)
            self.assertEqual((result,actions),('failed',['check','cancel']))
        self.assertNotIn('resume',m.view_result(dict(phase='inventory'),dict(error=m.PLATFORM_ERROR),{},False,False)[1])

    def test_status_survives_reload(self):
        with tempfile.TemporaryDirectory() as tmp,patch.object(m,'ROOT',Path(tmp)):
            job=Path(tmp)/('f'*32);job.mkdir()
            (m.ROOT/'current.json').write_text(json.dumps(dict(id=job.name,phase='inventory')))
            (m.ROOT/'api.json').write_text(json.dumps(dict(error=m.PLATFORM_ERROR,running=False,started=10,ended=13)))
            with patch.object(m.time,'time',return_value=10):m.view_step(job,'x','inventory')
            with patch.object(m.time,'time',return_value=13):m.view_step(job,'x',outcome='failed')
            for _ in range(2):
                status=m.api_status()
                self.assertEqual(status['outcome'],'failed')
                self.assertFalse(status['active'])
                self.assertEqual(status['steps'],[dict(phase='inventory',seconds=3,status='failed')])
                self.assertEqual(status['actions'],['check','cancel'])
            with self.assertRaisesRegex(ValueError,'STALE'):m.api_queue(dict(id=job.name),'resume')

    def test_lifecycle_and_partial(self):
        def result(phase,task=None,view=None,active=False):
            return m.view_result(dict(phase=phase,source_live=True),task or {},view or {},active,False)
        self.assertEqual(result(None)[0],'idle')
        self.assertEqual(result(None,dict(op='check',connected=True))[0],'connected')
        self.assertEqual(result('initial',active=True),('running',[]))
        self.assertEqual(result('initial',dict(error='MIGRATION_INTERRUPTED'))[0],'paused')
        self.assertEqual(result('ready'),('ready',['start','cancel']))
        self.assertEqual(result('cancelled')[0],'cancelled')
        self.assertEqual(result('done')[0],'partial')
        self.assertEqual(result('done',view=dict(accepted=True,reportReady=True))[0],'success')
        self.assertEqual(result('done',dict(cleanup='MIGRATION_CLEANUP_FAILED'))[0],'partial')
        self.assertEqual(result('publish',dict(error='worker'))[0],'partial')
        self.assertNotIn('start',result('inventory')[1])

    def test_stats_and_inventory_projection(self):
        with tempfile.TemporaryDirectory() as tmp,patch.object(m,'ROOT',Path(tmp)):
            folder=Path(tmp)
            self.assertEqual(m.api_transfer([sys.executable,'-c','print("Total transferred file size: 2,048\\nTotal bytes received: 801")'],folder,2048).returncode,0)
            view=m.api_read(folder/'presentation.json')
            self.assertEqual((view['transferred'],view['received']),(2048,801))
            data=dict(apps=['postgresql.service'],routes='default',rules='lookup',software={'rows':[dict(name='PostgreSQL',kind='application')]},definitions='PRIVATE',users='secret')
            def probe(*args):return 'MemTotal: 1024 kB\nSwapTotal: 0 kB' if 'meminfo' in args[-1] else ''
            with patch.object(m,'call',probe):
                hosts=m.api_hosts(data,data,probe,folder,dict(source={},destination={}))
            self.assertEqual(hosts['source']['memory']['MemTotal'],1048576)
            self.assertIn('PostgreSQL',hosts['source']['databases'])
            self.assertNotIn('PRIVATE',str(hosts))
            self.assertNotIn('secret',str(hosts))

class VpnPortRuntime(unittest.TestCase):
    def _port_probe(self,calls):
        def cmd(*args):
            calls.append(args)
            if args[:2]==('sh','-c'):
                return 'awg20\t55055\tfixed\nawg43\t55155\tfixed\n'
            if args==('awg','show','all','listen-port'):
                return 'awgo-1 39992\nawg20 55055\nawg43 55155\n'
            return ''
        return cmd

    def test_specialized_listen_port_maps_native_awg_without_dump(self):
        calls=[]
        metadata=m.vpn_port_metadata(self._port_probe(calls),{'awgo-1','awg20','awg43'})
        self.assertEqual(metadata['awgo-1'],dict(port=39992,kind='dynamic',current=39992))
        self.assertEqual(metadata['awg20'],dict(port=55055,kind='fixed',current=55055))
        self.assertEqual(metadata['awg43'],dict(port=55155,kind='fixed',current=55155))
        self.assertFalse(any('dump' in call for row in calls for call in row))

    def test_unknown_port_without_policy_is_not_dynamic(self):
        def cmd(*args):
            if args[:2]==('sh','-c'):return ''
            if args==('awg','show','all','listen-port'):return 'awg99 40123\n'
            return ''
        metadata=m.vpn_port_metadata(cmd,{'awg99'})
        self.assertEqual(metadata['awg99']['kind'],'unknown')

    def test_dynamic_rebind_passes_and_missing_fixed_listener_fails(self):
        expected_ports=[
            [4,'udp','0.0.0.0',39992,[]],[6,'udp','::',39992,[]],
            [4,'udp','0.0.0.0',55055,[]],[6,'udp','::',55055,[]],
            [4,'udp','0.0.0.0',55155,[]],[6,'udp','::',55155,[]]]
        bindings=m.classify_vpn_ports(self._port_probe([]),expected_ports,
                                      {'awgo-1','awg20','awg43'})
        runtime=dict(vpn=['awgo-1','awg20','awg43'],ports=expected_ports,
                     port_bindings=bindings,fixed_bindings=True,tables=[],
                     firewall=dict(active=False,families={}))
        current={
            4:[('udp','0.0.0.0',50125,[]),('udp','0.0.0.0',55055,[])],
            6:[('udp','::',50125,[]),('udp','::',55055,[])]}
        def live(_cmd,family,autobound=False):return current[family]
        def target_probe(*args):
            if args[:2]==('sh','-c'):
                return 'awg20\t55055\tfixed\nawg43\t55155\tfixed\n'
            if args==('awg','show','all','listen-port'):
                return 'awgo-1 50125\nawg20 55055\nawg43 55155\n'
            return ''
        with patch.object(m,'check_firewall',return_value=[]), \
             patch.object(m,'ssh_listeners',return_value=[]), \
             patch.object(m,'up_interfaces',return_value={'awgo-1','awg20','awg43'}), \
             patch.object(m,'live_ports',side_effect=live), \
             patch.object(m,'vpn_interfaces',return_value={'awgo-1','awg20','awg43'}):
            errors=m.runtime_errors(
                dict(machine='src',public_ipv4=[],public_ipv6=[],runtime=runtime),
                dict(machine='dst',public_ipv4=[],public_ipv6=[],live_ssh=[]),
                target_probe)
        self.assertNotIn('IPv4 udp/39992',errors)
        self.assertNotIn('IPv6 udp/39992',errors)
        self.assertNotIn('IPv4 udp/55055',errors)
        self.assertNotIn('IPv6 udp/55055',errors)
        self.assertIn('IPv4 udp/55155',errors)
        self.assertIn('IPv6 udp/55155',errors)

    def test_empty_target_vpn_baseline_is_valid_and_cleanup_is_scoped(self):
        with tempfile.TemporaryDirectory() as temp, patch.object(m,'ROOT',Path(temp)), \
             patch.object(m,'vpn_interfaces',return_value={'awgo-1'}), \
             patch.object(m,'call',return_value='') as call:
            ident='a'*32;job=Path(temp)/ident;job.mkdir()
            (job/'target.json').write_text(json.dumps({'vpn_baseline':[]}))
            m.cleanup_created_vpn(dict(id=ident),dict(runtime={'vpn':['awgo-1']}))
        call.assert_any_call('ip','link','del','dev','awgo-1')

    def test_missing_target_vpn_baseline_is_not_treated_as_empty(self):
        with tempfile.TemporaryDirectory() as temp, patch.object(m,'ROOT',Path(temp)), \
             patch.object(m,'vpn_interfaces',return_value={'awgo-1'}), \
             patch.object(m,'call',return_value='') as call:
            ident='a'*32;job=Path(temp)/ident;job.mkdir()
            (job/'target.json').write_text('{}')
            m.cleanup_created_vpn(dict(id=ident),dict(runtime={'vpn':['awgo-1']}))
        call.assert_not_called()


class MigrationAPI(unittest.TestCase):
    def test_access(self):
        import management as auth
        request=dict(action='migration-status')
        with patch.object(auth,'native_full_enabled',return_value=False):
            self.assertEqual(auth.backup_rpc(request)['error'],'RFS_FULL_ACCESS_DISABLED')
        with patch.object(auth,'backup_rpc') as rpc:
            status,_=auth.dispatch(dict(request=request,token='a'*64),auth.digest_token('b'*64),rpc)
            self.assertEqual(status,401)
            rpc.assert_not_called()

    def test_transport_errors(self):
        self.assertEqual(m.ssh_failure('connect: Connection refused'),'MIGRATION_SSH_REFUSED')
        self.assertEqual(m.ssh_failure('Connection timed out'),'MIGRATION_SSH_TIMEOUT')
        with self.assertRaisesRegex(ValueError,'DESTINATION_IP'):m.transport_peer('192.0.2.0/24')

    def test_phase_actions(self):
        for phase,action in [('initial','resume'),('prepare','cancel'),('ready','start'),('done','return'),
                             ('done','source'),('retry','retry'),('resume-source','resume'),('undo','cancel')]:
            self.assertIn(action,m.api_actions(dict(phase=phase)))
        self.assertNotIn('start',m.api_actions(dict(phase='inventory')))
        self.assertEqual(m.api_progress('  1,024  50%  1.75MB/s   0:00:02'),dict(bytes=1024,percent=50,speed='1.75MB/s'))
        self.assertEqual(m.api_progress('1,024B  50% 1.75MB/s   0:00:02')['bytes'],1024)
        self.assertIsNone(m.api_progress('not progress'))

    def test_status_and_ssh(self):
        import backup
        from contextlib import ExitStack
        with tempfile.TemporaryDirectory() as tmp,ExitStack() as stack:
            root=Path(tmp)
            stack.enter_context(patch.object(m,'ROOT',root))
            stack.enter_context(patch.object(m,'API_RUN',root/'run'))
            invoke=stack.enter_context(patch.object(m,'call',return_value=''))
            request=dict(action='migration-check',host='example.test',password='private-password',requestId='b'*32)
            result=backup.rpc(None,request)
            self.assertEqual(m.api_rpc({'action':'migration-status'})['task']['requestId'],request['requestId'])
            self.assertEqual(backup.rpc(None,request)['run'],result['run'])
            invoke.assert_called_once()
            self.assertNotIn('private-password',str(invoke.call_args_list))
            folder=root/'run'/result['run']
            self.assertEqual((folder/'password').stat().st_mode&0o077,0)
            self.assertNotIn('private-password',(root/'api.json').read_text())
            with patch.object(m.subprocess,'run',return_value=subprocess.CompletedProcess([],0,'','')),patch.dict(os.environ,{}):
                with self.assertRaisesRegex(ValueError,'ROOT_REQUIRED'):m.api_run(result['run'])
            self.assertFalse(folder.exists())
            self.assertEqual(m.api_rpc(dict(action='migration-status'))['task']['error'],'MIGRATION_ROOT_REQUIRED')
            with self.assertRaisesRegex(ValueError,'STALE'):m.api_queue(dict(host='x',id='old'),'prepare')

    @unittest.skipUnless(os.geteuid()==0 and Path('/run/systemd/system').exists(),'needs systemd')
    def test_direct_token_ssh_rsync(self):
        import time
        with tempfile.TemporaryDirectory() as tmp,patch.object(m,'API_RUN',Path(tmp)/'transport'):
            issue=m.api_issue()
            self.addCleanup(m.api_expire,issue['ticket'])
            self.assertRegex(issue['public'],m.API_KEY)
            grant=m.api_grant(issue['public'],'127.0.0.1',listen='127.0.0.1')
            unit='rfs-source-'+grant['lease']+'.service'
            try:
                folder=m.API_RUN/issue['ticket']
                (folder/'key').rename(folder/'identity')
                (folder/'known').write_text('rfs-peer '+grant['hostKey']+'\n')
                spec=dict(grant,run=issue['ticket'],host='127.0.0.1',user='root')
                ssh,peer=m.api_transport(spec)
                self.assertEqual(m.call(*ssh,peer,'id -u').strip(),'0')
                sample=Path(tmp)/'payload';sample.write_bytes(os.urandom(65536))
                target=Path(tmp)/'restored'
                m.call('rsync','-a','-e',m.shlex.join(ssh),peer+':'+str(sample),str(target))
                self.assertEqual(sample.read_bytes(),target.read_bytes())
                m.call(*ssh,'-O','exit',peer)
            finally:
                m.call('systemctl','stop',unit)
                m.api_expire(issue['ticket'])
                self.assertFalse((folder/'identity').exists())
                self.assertFalse((Path('/run')/unit[:-8]/'authorized').exists())

class LiveInventory(unittest.TestCase):
    def test_isolated_stdin(self):
        with tempfile.TemporaryDirectory() as work:
            env = dict(os.environ)
            env.pop('PYTHONPATH',None)
            env.pop('PYTHONHOME',None)
            payload = m.inventory_payload()
            check = ('import sys\nassert sys.flags.isolated and sys.flags.no_site\n'
                     'assert not ({"managed_proxy","backup","proxy","public_proxy","software_inventory"} & set(sys.modules))\n')
            data = subprocess.check_output([sys.executable,'-I','-S','-B','-'],cwd=work,
                env=env,input=(payload+check).encode(),timeout=45)
            result = json.loads(data)
            self.assertEqual(result['mode'],'read_only')
            self.assertIn('systemctl',result['sources'])
            self.assertIsNone(result['lastOperation'])
            self.assertFalse(result['updateAvailable'])
            self.assertFalse(result['packageAvailable'])
            self.assertEqual(list(Path(work).iterdir()),[])

    def test_resume_inventory_password_port(self):
        import contextlib
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as work, contextlib.ExitStack() as stack:
            root = Path(work)
            ident = 'c'*32
            job = root/ident
            job.mkdir()
            (job/'stage').mkdir()
            (job/'stage/partial').write_text('kept')
            state = root/'current.json'
            state.write_text(json.dumps(dict(id=ident,phase='inventory',host='example.test',port=11122,key='')))
            backup = SimpleNamespace(UBUNTU_RELEASES={'24.04':'noble'},Engine=lambda:None,runs=lambda e:[],utc=lambda:'test',
                private_dir=lambda p:root if p.name=='migration' else p,
                atomic_json=lambda p,data:p.write_text(json.dumps(data)))
            stack.enter_context(patch.dict(sys.modules,backup=backup))
            stack.enter_context(patch.object(m,'migration_lock',lambda r:contextlib.nullcontext()))
            stack.enter_context(patch('builtins.input',side_effect=['2']))
            stack.enter_context(patch('builtins.print'))
            stack.enter_context(patch('shutil.which',return_value='/usr/bin/rsync'))
            stack.enter_context(patch('software_inventory.scan',return_value={}))
            stack.enter_context(patch.object(m,'call',return_value='source'))
            stack.enter_context(patch.object(m,'discover',return_value=[]))
            stack.enter_context(patch.object(m,'resume_timer'))
            apt=stack.enter_context(patch.object(m,'prepare_apt'))
            stack.enter_context(patch.object(m,'sync',side_effect=KeyboardInterrupt))
            host = dict(apps=[],enabled='',docker=[],sources='',legacy='')
            stack.enter_context(patch.object(m,'runtime_snapshot',return_value={}))
            stack.enter_context(patch.object(m,'platform_pair',return_value={k:dict(version='24.04',compatible=True) for k in ('source','destination')}))
            stack.enter_context(patch.object(m,'inspect_host',side_effect=[
                dict(host,machine='source'),dict(host,machine='target')]))
            probe = stack.enter_context(patch.object(m.subprocess,'check_output',return_value=b'{}'))
            stack.callback(os.umask,os.umask(0o077))
            with self.assertRaises(KeyboardInterrupt):
                m.main('en')
            apt.assert_called_once()
            argv = probe.call_args.args[0]
            self.assertEqual(argv[:3],['ssh','-p','11122'])
            self.assertEqual(argv[-2:],['root@example.test','python3 -I -S -B -'])
            self.assertNotIn('BatchMode=yes',argv)
            self.assertNotIn('-i',argv)
            resumed = json.loads(state.read_text())
            self.assertEqual((resumed['id'],resumed['phase']),(ident,'initial'))
            self.assertEqual((job/'stage/partial').read_text(),'kept')

    def test_public_ipv4_merge(self):
        a,b,d = '1.1.1.1','8.8.8.8','9.9.9.9'
        public = m.ipv4_addresses(lambda *args:json.dumps([{'addr_info':[
            {'family':'inet','local':x} for x in (a,b,'10.0.0.1')]}]))
        mapping = m.address_map(dict(public_ipv4=public,route='dev eth0 src '+a),
                                dict(public_ipv4=[d],route='dev ens3 src '+d))
        self.assertEqual(mapping,{a:d,b:d})
        with tempfile.TemporaryDirectory() as work:
            p = Path(work)/'app.conf'
            p.write_text(f'listen {a}:443\nbind={b}:8443\npeer={a}\nsecret={b}\n')
            m.adapt(p,'','',mapping=mapping)
            self.assertEqual(p.read_text(),f'listen {d}:443\nbind={d}:8443\npeer={a}\nsecret={b}\n')
        live = m.listeners(lambda *args:f'tcp LISTEN 0 128 {a}:443 0.0.0.0:*\n'
                           f'udp UNCONN 0 0 {b}:443 0.0.0.0:*')
        self.assertFalse(m.binding_conflicts(mapping,live,[]))
        self.assertTrue(m.binding_conflicts(mapping,live,[('tcp','0.0.0.0',443,True)]))
        live.update(m.configured_listeners(f'# bind {a}:80\nListenStream={b}:443\n'))
        self.assertIn(d+':443',m.binding_conflicts(mapping,live,[])[0])



class Manifest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.job = Path(tmp.name).resolve()
        self.stage = self.job/'stage'
        self.live = '/opt/mtproxyl/config.toml'
        self.old = '/opt/mtproxymax/mtproxy/config.toml'
        self.src = dict(apps=['mtproxyl.service'],mounts=['/var/lib/docker',self.old],
                        definitions='/opt/retired/old',software={'rows':[{'name':'MTProxyMax'}]},
                        packages='',dkms='')
        self.props = 'Id=mtproxyl.service\nEnvironmentFiles=/etc/optional.env (ignore_errors=yes)'
        self.meta = {'/var/lib/docker':['dir'],'/opt/mtproxyl':['dir'],self.live:['file',4]}
        for path in ('var/lib/docker','opt/mtproxyl'):
            (self.stage/path).mkdir(parents=True)
        self.repairs = []

    def remote(self,*argv):
        if argv[0]=='systemctl':
            return self.props
        if argv[0]=='docker':
            return '/var/lib/docker\n'
        if argv[0]=='python3':
            return json.dumps({p:self.meta.get(p,['missing']) for p in argv[5:]})
        if 'echo running' in argv[-1]:
            return 'running'
        if 'docker inspect' in argv[-1]:
            return '\n'.join(name+' '+state+' '+json.dumps([{'Source':path,'Type':'bind'}])
                for name,state,path in [('/mtproxyl','true',self.live),('/retired','false',self.old)])
        return '/opt/mtproxyl\n'

    def repair(self,paths):
        self.repairs.extend(paths)
        for path in paths:
            (self.stage/path[1:]).write_text('data')

    def refresh(self):
        from types import SimpleNamespace
        from backup import APT_TOOL_REPLACEMENTS
        def save(p,data):
            p.write_text(json.dumps(data))
        with patch.dict(sys.modules,backup=SimpleNamespace(protected_package=lambda _:False,APT_TOOL_REPLACEMENTS=APT_TOOL_REPLACEMENTS)):
            return m.refresh_manifest(self.src,dict(packages=''),self.remote,self.job,self.repair,save)

    def test_retired_mount_and_partial_stage(self):
        previous = self.job/'original.json'
        previous.write_text('{"/opt/mtproxyl":false}')
        other = self.stage/'kept'
        other.write_text('existing')
        self.assertEqual(set(self.refresh()),{'/opt/mtproxyl','/var/lib/docker'})
        self.assertEqual(self.repairs,[self.live])
        self.assertNotIn(self.old,self.src['mounts'])
        report = json.loads((self.job/'dependencies.json').read_text())
        self.assertEqual(report['skipped'][self.old],'optional missing')
        self.assertEqual(report['skipped']['/opt/retired/old'],'stale')
        self.assertEqual(report['skipped']['/etc/optional.env'],'optional missing')
        self.assertIn(self.live,report['mandatory'])
        self.assertNotIn(self.old,report['mandatory'])
        self.refresh()
        self.assertEqual(self.repairs,[self.live])
        self.assertEqual(other.read_text(),'existing')
        self.assertEqual(previous.read_text(),'{"/opt/mtproxyl":false}')

    def test_active_bind_missing(self):
        del self.meta[self.live]
        with self.assertRaisesRegex(ValueError,'Docker /mtproxyl'):
            self.refresh()
        self.assertFalse(self.repairs)

    def test_active_service_and_broken_link(self):
        self.props += '\nEnvironmentFiles=/etc/mandatory.env (ignore_errors=no)'
        with self.assertRaisesRegex(ValueError,'mandatory.env'):
            self.refresh()
        self.meta['/etc/mandatory.env'] = ['broken']
        with self.assertRaisesRegex(ValueError,'broken'):
            self.refresh()

    def test_incomplete_repair_blocks_cutover(self):
        self.repair = lambda paths:None
        with self.assertRaisesRegex(ValueError,'Staging incomplete'):
            self.refresh()

    def test_retry_rebuilds_saved_operation_without_prepare(self):
        import contextlib
        from types import SimpleNamespace
        root = self.job/'state'
        root.mkdir()
        ident = 'e'*32
        job = root/ident
        job.mkdir()
        self.job = job
        self.stage = job/'stage'
        for path in ('var/lib/docker','opt/mtproxyl'):
            (self.stage/path).mkdir(parents=True)
        def save(p,data):
            p.write_text(json.dumps(data))
        def private(path):
            return root if path.name=='migration' else path
        from backup import APT_TOOL_REPLACEMENTS
        fake = SimpleNamespace(Engine=lambda:None,runs=lambda e:[],utc=lambda:'test',
            private_dir=private,atomic_json=save,protected_package=lambda _:False,APT_TOOL_REPLACEMENTS=APT_TOOL_REPLACEMENTS)
        state = root/'current.json'
        save(state,dict(phase='retry',id=ident,host='source',key='',port=11122,
                        machine='src',units=['mtproxyl.service'],paths=[self.old],source_recovered=True))
        save(job/'source.json',dict(self.src,enabled='',docker=[],machine='src'))
        save(job/'target.json',dict(apps=[],enabled='',docker=[],machine='dst',packages=''))
        save(job/'original.json',{'/opt/mtproxyl':False})
        def cmd(*args):
            if args[0]=='ssh':
                import shlex
                values = shlex.split(args[-1])
                return 'src' if values[0]=='cat' else self.remote(*values)
            return 'loaded' if args[0]=='systemctl' else 'dst'
        def sync(ssh,peer,stage,paths,final,repair):
            self.assertFalse(final)
            if repair is True:
                self.repair(paths)
        with contextlib.ExitStack() as stack:
            stack.enter_context(patch.dict(sys.modules,backup=fake,software_inventory=SimpleNamespace()))
            stack.enter_context(patch.object(m,'migration_lock',lambda r:contextlib.nullcontext()))
            stack.enter_context(patch.object(m,'resources'))
            stack.enter_context(patch.object(m,'prepare_runtime'))
            stack.enter_context(patch.object(m.time,'sleep'))
            stack.enter_context(patch.object(m,'call',cmd))
            stack.enter_context(patch.object(m,'sync',sync))
            dispatch = stack.enter_context(patch.object(m,'dispatch'))
            stop = stack.enter_context(patch.object(m,'control'))
            stack.enter_context(patch('builtins.input',side_effect=['2','']))
            stack.callback(os.umask,os.umask(0o077))
            m.main('en')
            dispatch.assert_not_called()
            stop.assert_not_called()
        saved = json.loads(state.read_text())
        self.assertEqual(saved['id'],ident)
        self.assertNotIn(self.old,saved['paths'])
        self.assertEqual(self.repairs,[self.live])
        self.assertEqual(json.loads((job/'original.json').read_text()),{'/opt/mtproxyl':False})

    def test_stat_batch(self):
        file = self.job/'file'
        file.write_text('abc')
        paths = [str(file),str(self.job/'missing')]
        data = m.probe_paths(lambda _,*args:subprocess.check_output([sys.executable,*args],text=True),paths)
        self.assertEqual(data[paths[0]],['file',3])
        self.assertEqual(data[paths[1]],['missing'])




class RuntimeRecovery(unittest.TestCase):
    def test_mixed_iproute_json_prepare(self):
        import types
        links = [None,{},dict(ifname='empty',addr_info=[]),dict(ifname='down',addr_info=None),
                 dict(ifname='wan',flags=None,linkinfo=None,address='aa:bb:cc:dd:ee:ff',
                      addr_info=[{},None,dict(peer='1.1.1.1'),dict(local=123),dict(local='bad'),
                                 dict(family='inet6',local='8.8.8.8'),dict(scope='link',local='8.8.4.4'),
                                 dict(family='inet',local='78.17.56.85',scope='global',prefixlen=24),
                                 dict(family='inet',local='89.125.19.191',secondary=True),
                                 dict(family='inet6',local='2606:4700:4700::1111',scope='global'),
                                 dict(family='inet6',local='2606:4700:4700::1001',tentative=True)]),
                 dict(ifname='awg6',flags=['UP'],addr_info=[dict(local='1.1.1.1')])]
        def remote(*args):
            if args[0]=='ip' and '-j' in args:
                return json.dumps(links)
            if args[0]=='ss' and '-4' in args and 'autobound' not in args:
                return 'udp UNCONN 0 0 89.125.19.191:59095 0.0.0.0:*'
            return ''
        def local(*args):
            if args[0]=='ip':
                return json.dumps([{},dict(ifname='ens3',addr_info=[{},dict(local='9.247.157.229')])])
            return ''
        src,dst = dict(enabled=''),{}
        with patch.dict(sys.modules,backup=types.SimpleNamespace()),patch.object(m,'call',local), \
             patch.object(m,'awg_libraries',return_value=[]):
            m.prepare_runtime(src,dst,remote,None,[])
        self.assertEqual(m.ipv4_addresses(remote),['78.17.56.85','89.125.19.191'])
        self.assertEqual(src['public_ipv6'],['2606:4700:4700::1111'])
        self.assertEqual(m.address_map(src,dst),dict.fromkeys(m.ipv4_addresses(remote),'9.247.157.229'))
        self.assertEqual(src['runtime']['vpn'],['awg6'])
        self.assertEqual(src['runtime']['ports'][0][3],59095)
        self.assertEqual(m.up_interfaces(remote),{'awg6'})

    def test_live_ufw_alias_and_hook_discovery(self):
        def cmd(*args):
            script=args[-1]
            if 'is-enabled' in script:
                return 'enabled'
            if 'status verbose' in script:
                return 'Status: active'
            if 'ip6tables-save' in script:
                return '*filter\n:INPUT DROP [0:0]\nCOMMIT\n'
            if 'ip6tables' in script:
                return ('-P INPUT DROP\n-N guard6\n-A INPUT -j ufw6-before-input\n'
                        '-A ufw6-before-input -m comment --comment "AntiScan IPv6" -j guard6\n'
                        '-A guard6 -j DROP\n')
            return ('*nat\n:ANTISCAN_OLD - [0:0]\nCOMMIT\n*filter\n:INPUT DROP [0:0]\n'
                    ':guard4 - [0:0]\n-A INPUT -j ufw-before-input\n'
                    '[1:40] -A ufw-before-input -j guard4\n-A ufw-before-input -j unrelated\n'
                    '-A guard4 -m set --match-set anti_scan4 src -j DROP\nCOMMIT\n')
        live=m.firewall_snapshot(cmd)
        for family,anchor in [('4','ufw-before-input'),('6','ufw6-before-input')]:
            info=live['families'][family]
            self.assertTrue(info['drop'] and info['ufw'])
            self.assertEqual(info['chains'],['guard'+family])
            self.assertEqual([row[1] for row in info['rules']],[anchor,'guard'+family])
        with patch('builtins.print') as output:
            self.assertEqual(m.source_checks({},cmd),[])
        for call in output.call_args_list[:2]:
            self.assertEqual(call.args[-1],1)

    def test_dns_filters(self):
        def link(name,ip,kind=''):
            return dict(ifname=name,linkinfo={'info_kind':kind},addr_info=[dict(local=ip)])
        links = [link('docker0','8.8.8.8'),link('lo','127.0.0.1'),link('awg6','1.1.1.1'),
                 link('eth1','10.2.3.4'),link('eth2','169.254.5.6'),link('wan','9.9.9.9'),
                 link('custom','8.8.4.4','tun'),link('eth0','2606:4700:4700::1111')]
        self.assertEqual(m.public_addresses(links,4),['9.9.9.9'])
        self.assertEqual(m.public_addresses(links,6),['2606:4700:4700::1111'])
        self.assertEqual(m.dns_report(dict(public_ipv4=['1.1.1.1','8.8.8.8']),dict(public_ipv4=['9.9.9.9'])),
                         'DNS A: 1.1.1.1, 8.8.8.8 -> 9.9.9.9')

    def test_mtproxyl_fields(self):
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)/'opt/mtproxyl'
            folder.mkdir(parents=True)
            mapping = {'1.1.1.1':'9.9.9.9','8.8.8.8':'9.9.9.9'}
            for file,raw,expected in [
                ('.web-public-ip','8.8.8.8\n','9.9.9.9\n'),
                ('nft-rules.conf','define ZAPRET2_FILTER_IP = { 1.1.1.1, 8.8.8.8 }\n',
                 'define ZAPRET2_FILTER_IP = { 9.9.9.9 }\n'),
                ('nft-rules.conf','ZAPRET2_FILTER_IP="1.1.1.1"\npeer=8.8.8.8\n',
                 'ZAPRET2_FILTER_IP="9.9.9.9"\npeer=8.8.8.8\n'),
                ('other.conf','ZAPRET2_FILTER_IP=1.1.1.1','ZAPRET2_FILTER_IP=1.1.1.1')]:
                path = folder/file
                path.write_bytes(raw.encode())
                m.adapt(path,'','',mapping=mapping)
                self.assertEqual(path.read_bytes(),expected.encode())

    def test_mtproxyl_cache_and_post_start_review(self):
        with tempfile.TemporaryDirectory() as work:
            job=Path(work).resolve()
            root=job/'live'
            old,new='89.125.19.191','9.247.157.229'
            src=dict(public_ipv4=[old],route='dev eth0 src '+old)
            dst=dict(public_ipv4=[new],route='dev ens3 src '+new)
            raw=f'1770000000 proxy.example|{old}|yes|{old}| {old}\n'
            for folder in (job/'stage',root):
                file=folder/m.WEB_CACHE
                file.parent.mkdir(parents=True)
                file.write_bytes(raw.encode())
                m.adapt(file,'','',mapping={old:new})
                self.assertEqual(file.read_bytes(),raw.replace(old,new).encode())
            self.assertEqual(m.cache_status(file,{old:new}),'destination')
            self.assertEqual(m.adapt_cache('unexpected '+old,{old:new}),'unexpected '+old)
            conf=root/'app.conf'
            conf.write_text('interface=ens3\n# '+old+'\n')
            (job/'review.json').write_text(json.dumps([['app.conf',1]]))
            self.assertEqual(m.review_live(job,src,dst,root),[])
            file.write_bytes(raw.encode())
            conf.write_text('interface=ens3\ninterface=eth0\npeer='+old+'\n')
            self.assertEqual(m.review_live(job,src,dst,root),[('app.conf',2),('app.conf',3),(str(Path(m.WEB_CACHE)),1)])
            self.assertEqual(file.read_bytes(),raw.encode())
            self.assertEqual(m.cache_status(file,{old:new}),'source')

    def test_ssh_firewall_excludes_x11_and_loopback(self):
        def probe(*args):
            if args[0]=='ss':
                return '\n'.join(f'tcp LISTEN 0 128 {addr}:{port} *:* users:(("{owner}",pid=3,fd=5))'
                    for addr,port,owner in [('0.0.0.0',11122,'sshd'),('127.0.0.1',6010,'sshd'),
                        ('[::1]',6010,'sshd'),('[::ffff:127.0.0.1]',6010,'sshd'),('*',6011,'sshd-session'),
                        ('*',6012,'sshd')])
            if 'sshd -T' in args[-1]:
                return '11122\n6010\n'
            return '[::]:2202 ssh.socket ssh.service\n127.0.0.1:6010 ssh.socket ssh.service'
        ports=m.ssh_listeners(probe)
        self.assertEqual(ports,[2202,11122])
        for family in ('ufw','ufw6'):
            rules=m.ssh_before_rules(f'*filter\n:{family}-before-input - [0:0]\nCOMMIT\n',ports)
            self.assertNotIn('6010',rules)
            self.assertIn('--dport 11122',rules)

    def test_ufw_ssh_before_both_families(self):
        for prefix in ('ufw','ufw6'):
            text = f'*filter\n:{prefix}-before-input - [0:0]\n-A {prefix}-before-input -j DROP\nCOMMIT\n'
            output = m.ssh_before_rules(text,[11122,2202])
            for port in (11122,2202):
                self.assertLess(output.index(f'--dport {port} -j ACCEPT'),output.index('-j DROP'))
            self.assertIn(f'-A {prefix}-before-input -j DROP',output)

    def test_masked_firewall_activation(self):
        with tempfile.TemporaryDirectory() as work:
            config = Path(work)/'ufw.conf'
            config.write_text('ENABLED=no')
            commands = []
            def run(*args):
                commands.append(args)
                if args==('ufw','--force','enable'):
                    config.write_text('ENABLED=yes')
                return 'Status: active'
            with patch.object(m,'call',run),patch.object(m,'ssh_listeners',return_value=[11122]):
                m.enable_ufw([11122],config)
            self.assertLess(commands.index(('systemctl','unmask','ufw.service')),
                            commands.index(('systemctl','enable','ufw.service')))
            self.assertLess(commands.index(('ufw','--force','prepend','allow','11122/tcp')),
                            commands.index(('ufw','--force','enable')))

    def test_antiscan_hooks_and_policy(self):
        import copy
        def cmd(*args):
            script = args[-1]
            if 'is-enabled' in script:
                return 'enabled\n'
            if 'status verbose' in script:
                return 'Status: active'
            return (':INPUT DROP [0:0]\n:ANTISCAN - [0:0]\n-A INPUT -j ufw-before-input\n'
                    '-A INPUT -j ANTISCAN\n-A ANTISCAN -m set --match-set blocked src -j DROP\n')
        expected = m.firewall_snapshot(cmd)
        self.assertEqual(m.check_firewall(expected,expected),[])
        for family in ('4','6'):
            bad = copy.deepcopy(expected)
            bad['families'][family]['rules'].pop(0)
            bad['families'][family]['drop'] = False
            bad['state']='masked'
            errors = m.check_firewall(expected,bad)
            self.assertEqual(len(errors),3)
            self.assertIn('IPv'+family+' AntiScan chains/hooks',errors)

    def test_oneshot_and_order(self):
        result = 'Type=oneshot\nResult=success\nExecMainStatus=0\nExecMainStartTimestampMonotonic=120'
        self.assertTrue(m.successful_oneshot(lambda *a:result,'mtproxyl.service'))
        self.assertFalse(m.successful_oneshot(lambda *a:result.replace('success','failure'),'mtproxyl.service'))
        self.assertEqual(m.startup_groups(['x-ui.service','docker.service','antiscan-ipset-restore.service']),
            [['antiscan-ipset-restore.service'],['docker.service'],['x-ui.service']])

    def test_awg_and_ufw_manifest(self):
        tools = m.awg_tools(lambda *a:'/usr/bin/awg\n/usr/bin/awg-quick\n/usr/bin/unrelated\n')
        paths = m.extra_paths({'awg_tools':tools,'runtime':{'firewall':{'active':True}}})
        self.assertEqual(paths,['/usr/bin/awg','/usr/bin/awg-quick','/etc/ufw','/etc/default/ufw'])
        self.assertEqual(m.awg_libraries(lambda *a:'libmnl0:amd64: /usr/lib/libmnl.so\n',tools),['libmnl0:amd64'])

    def test_vpn_runtime(self):
        runtime = dict(ports=[[4,'udp','0.0.0.0',59095,[]]],vpn=['tun6','awg6'],
                       tables=[[4,'1006','awg6',True]],firewall={'active':False,'families':{}})
        def cmd(*args):
            if 'link' in args:
                return json.dumps([dict(ifname=n,flags=['UP']) for n in ('tun6','awg6')])
            return 'default dev awg6 table 1006' if 'route' in args else '100: from all lookup 1006'
        with patch.object(m,'firewall_snapshot',return_value={}),patch.object(m,'ssh_listeners',return_value=[22]),\
             patch.object(m,'live_ports',return_value=[('udp','0.0.0.0',59095,[])]) as ports,\
             patch.object(m,'call',side_effect=cmd) as run:
            self.assertEqual(m.runtime_errors(dict(runtime=runtime),dict(live_ssh=[22])),[])
            with patch.object(m,'call',side_effect=AssertionError('local probe')):
                self.assertEqual(m.source_checks(dict(runtime=runtime,live_ssh=[22]),cmd),[])
            run.side_effect = lambda *a:'[]' if 'link' in a else ''
            ports.return_value = []
            errors = m.runtime_errors(dict(runtime=runtime),dict(live_ssh=[22]))
            for expected in ('IPv4 udp/59095','VPN awg6','VPN tun6','policy 1006','route 1006/awg6'):
                self.assertIn(expected,errors)

    def test_repair_affected_controller(self):
        with patch.object(m,'control',side_effect=[ValueError('failed'),None]) as start, \
             patch.object(m,'call',return_value='failed'),patch.object(m,'prepare_tools') as fix:
            m.start_applications(Path('job'),{'awg_tools':['/usr/bin/awg']},['x-ui.service'])
            fix.assert_called_once()
            self.assertEqual(start.call_count,2)

    def test_repeat_separates_rollback_journal(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            old = dict(id='a'*32,machine='src',host='source',key='',port=11122,phase='done',fenced=True)
            new = m.new_attempt(old,'b'*32)
            stage = root/old['id']/'stage'
            stage.mkdir(parents=True)
            (stage/'data').write_text('warm')
            (stage.parent/'original.json').write_text('saved')
            (root/new['id']).mkdir()
            m.reuse_stage(root,new)
            self.assertEqual((root/new['id']/'stage/data').read_text(),'warm')
            self.assertEqual((stage.parent/'original.json').read_text(),'saved')
            self.assertNotIn('fenced',new)
            self.assertEqual(new['phase'],'inventory')



class Lifecycle(unittest.TestCase):
    def row(self,ident='a',running=True):
        return dict(Name='/mtproxyl',Id=ident*64,Image='sha256:'+'1'*64,State=dict(Running=running),
                    Config=dict(Image='mtproxyl-telemt:3.5.17-66708d2',Cmd=['serve'],Env=['SECRET=private']),
                    HostConfig=dict(NetworkMode='host'),NetworkSettings={},Mounts=[])

    def test_compose_role_and_conflict(self):
        old,new=self.row(),self.row('b')
        for r in (old,new):
            r['Config']['Labels']={'com.docker.compose.'+key:value for key,value in
                                   [('project','demo'),('service','edge'),('container-number','1')]}
        new['Name']='/demo-edge-1'
        src=dict(docker_recipes=True,docker_store=dict(containers=[old['Id']]))
        with tempfile.TemporaryDirectory() as work:
            job=Path(work)
            (job/'docker-private.json').write_text(json.dumps([old]))
            self.assertEqual(m.reconcile_inventory(self.fail,src,job,True,[new]),[])
            new['Config']['Cmd']=['wrong']
            with self.assertRaisesRegex(ValueError,'configuration') as err:
                m.reconcile_inventory(self.fail,src,job,True,[new])
            self.assertNotIn('private',str(err.exception))
            new['Config']['Cmd']=['serve']
            new['Image']='sha256:'+'2'*64
            with self.assertRaisesRegex(ValueError,'image differs'):
                m.reconcile_inventory(self.fail,src,job,True,[new])

    def test_legacy_recovering_new_id_pid_and_udp(self):
        old,new=self.row(),self.row('b')
        saved=dict(name='mtproxyl',state='running',image=old['Config']['Image'])
        ports=[[4,'udp','0.0.0.0',53156,['proxy']],[4,'udp','0.0.0.0',59595,['server']],
               [4,'udp','0.0.0.0',59095,[]],[4,'tcp','0.0.0.0',8443,['proxy']]]
        runtime=dict(vpn=[],tables=[],ports=ports,firewall=dict(active=False,families={}))
        src=dict(machine='src',docker=[old['Id']],software=dict(rows=[dict(containers=[saved])]),runtime=runtime)
        state=dict(machine='src',id='a'*32,units=['mtproxyl.service'],phase='recovering',fenced=True,docker_frozen=True)
        seen=[]
        def remote(*args):
            seen.append(args)
            if args[0]=='cat':
                return '32768 60999' if 'port_range' in args[-1] else 'src'
            if args[0]=='docker':
                if args[1]=='ps':
                    return new['Id']
                if args[1]=='inspect':
                    return json.dumps([new])
                self.fail(args)
            if args[0]=='sh' and 'docker info' in args[-1]:
                return 'ready'
            if len(args)>1 and 'ConditionResult' in args[-2]:
                return 'ActiveState=active\nNRestarts=0\nMainPID='+str(len(seen))
            if '-j' in args:
                return '[]'
            return ''
        def live(cmd,family,autobound=False):
            if family==6:
                return []
            result=[('udp','0.0.0.0',51666,['proxy'])]
            return result if autobound else result+[tuple(r[1:]) for r in ports[1:]]
        with tempfile.TemporaryDirectory() as work,patch.object(m,'ROOT',Path(work)),patch.object(m.time,'sleep'), \
             patch.object(m,'live_ports',live),patch.object(m,'stop_destination'),patch.object(m,'firewall_restore'):
            stage=Path(work)/state['id']/'stage'
            stage.mkdir(parents=True)
            marker=stage/'keep'
            marker.touch()
            m.recover_source(state,src,remote,lambda phase:state.update(phase=phase))
            self.assertEqual(state['phase'],'retry')
            self.assertFalse(state['fenced'] or state['docker_frozen'])
            self.assertTrue(marker.exists())
            self.assertFalse(any(old['Id'] in args for args in seen))
            # Fixed bindings in new snapshots cannot be replaced by an auto-bound socket.
            runtime['fixed_bindings']=True
            self.assertIn('IPv4 udp/53156',m.source_checks(src,remote))


class Planner(unittest.TestCase):
    def test_acl_order_after_id_swap(self):
        import struct
        def encode(a,b):
            return struct.pack('<IHHIHHI',2,2,a,991,2,b,992)
        self.assertEqual(m.mapped_acl(encode(4,6),{2:{991:992,992:991}}),encode(6,4))

    def test_narrow_replacement(self):
        import backup
        self.assertEqual(m.native_package('libavdevice62:amd64'),'libavdevice62')
        self.assertEqual(m.native_package('libavdevice62:i386'),'libavdevice62:i386')
        with patch.object(m,'call',return_value='ii optional'):
            plan='Remv dnsutils [1]\nInst bind9-dnsutils (2 Ubuntu)\n'
            self.assertNotIn('--no-remove',m.replacement_flags(plan,set()))
            self.assertIn('--no-remove',backup.APT_RECOVERY_FLAGS)
            for extra,owned in [('',{'dnsutils'}),('Remv openssh-server [1]',set()),('Remv libavdevice62 [1]',set())]:
                with self.assertRaises(ValueError):m.replacement_flags(plan+extra,owned)

    def test_partial_apt(self):
        import backup
        def run(argv,**kw):
            if 'optional' in argv:raise backup.Failure('Depends: absent')
            return 'ok'
        self.assertEqual(m.simulate_packages(run,['base','optional','other'],{'base'}),(['base','other'],['optional'],'ok'))
        with self.assertRaises(backup.Failure):m.simulate_packages(run,['optional'],{'optional'})
        with self.assertRaises(backup.Failure):m.simulate_packages(lambda *a,**kw:(_ for _ in ()).throw(backup.Failure('disk full')),['optional'],set())

    def test_apt_virtual_and_missing(self):
        def query(kind,*names):
            if kind=='showpkg':return 'Package: mail-agent\nReverse Provides:\npostfix 1\nexim4 2\n'
            return ''
        result=m.apt_resolve(['mail-agent','dnsutils','old-one','old-two'],{'postfix','bind9-dnsutils'},query)
        self.assertEqual(result[0],['bind9-dnsutils','postfix'])
        self.assertEqual(result[2],['old-one','old-two'])

    def test_conflict(self):
        src = {'packages':'mtr\t1\nlinux-image-test\t2\npostgresql\t16\n'}
        dst = {'packages':'mtr-tiny\t1\n'}
        self.assertEqual(m.package_plan(src,dst,lambda n:n.startswith('linux-')),['mtr','postgresql'])
        self.assertEqual(m.package_plan(dst,src,lambda n:False),[])

    def test_shell_assets_survive_migration_copy(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve()
            source=root/'staged'
            target=root/'target'
            home=source/'home/demo'
            home.mkdir(parents=True)
            for path in (source/'usr/local/bin',source/'usr/local/sbin',home/'.local/bin'):
                path.mkdir(parents=True)
            command=home/'.local/bin/worktool'
            command.write_text('#!/bin/sh\necho retained\n')
            command.chmod(0o755)
            (home/'.profile').write_text('export PATH="$HOME/.local/bin:$PATH"\n')
            (home/'.bashrc').write_text("alias workalias='worktool'\n")
            for name in ('bin','sbin'):
                (source/'usr/local'/name/'worklink').symlink_to('../../../home/demo/.local/bin/worktool')
                m.copy_tree(source/'usr/local'/name,target/'usr/local'/name)
            m.copy_tree(home,target/'home/demo')
            result=subprocess.check_output(['bash','-ec',
                '. "$HOME/.profile"; . "$HOME/.bashrc"; alias workalias; worktool; "$1"; "$2"',
                'shell-recovery',target/'usr/local/bin/worklink',target/'usr/local/sbin/worklink'],
                env={**os.environ,'HOME':str(target/'home/demo')},text=True)
            self.assertEqual(result.splitlines(),["alias workalias='worktool'",'retained','retained','retained'])

    def test_identity_collision(self):
        def run(*args):
            return {'passwd':'root:x:0:0::/:/bin/bash\napp:x:998:990::/:/bin/false',
                    'group':'root:x:0:\napp:x:990:'}[args[1]]
        self.assertEqual(m.identities({'users':'app:x:991:992::/:/bin/false','groups':'app:x:992:'},run),
                         ['--usermap=991:998','--groupmap=992:990'])

    def test_context(self):
        with tempfile.TemporaryDirectory() as d:
            old,new = 'dev eth0 src 192.0.2.1','dev ens3 src 198.51.100.2'
            for name,data,expected in [
                ('bind.conf',b'listen 192.0.2.1:42\n# dev eth0',b'listen 198.51.100.2:42\n# dev eth0'),
                ('a.sh',b'ip link set dev eth0 up',b'ip link set dev ens3 up'),
                ('history.log',b'listen 192.0.2.1',None),('x.conf',b'\0bind 192.0.2.1',None),
                ('remote.ini',b'peer=192.0.2.1',None)]:
                p = Path(d)/name
                p.write_bytes(data)
                m.adapt(p,old,new)
                self.assertEqual(p.read_bytes(),expected or data)

    def test_discovery(self):
        src = dict(packages='',dkms='',mounts=['/srv/bind'],definitions='EnvironmentFiles=/etc/odd/app.cfg')
        paths = m.discover(src,dict(packages=''),lambda *a:'/root/.acme.sh\n/root/cert\n'
            '/etc/ssh/sshd_config\n/etc/netplan/a.yaml\n/etc/machine-id\n/var/lib/containerd\n'
            '/var/lib/docker\n/etc/systemd/system/AntiScan.service.d\n',protected=lambda _:False)
        self.assertEqual(set(paths),{'/root/.acme.sh','/root/cert','/srv/bind','/etc/odd/app.cfg',
            '/var/lib/containerd','/var/lib/docker','/etc/systemd/system/AntiScan.service.d'})

    def test_transport_scope(self):
        names=['rfs-source-old.service','rfs-mig-x.service','rfs-expire-1.timer',
               'rfs-migration-a.service','rfs-migration-a.timer','rfs-backup-'+'f'*32+'.service']
        self.assertEqual(m.app_units('routerforge-app.service\nrouterforge-management-native.socket'),['routerforge-app.service'])
        self.assertTrue(m.transport_endpoint(['sshd']))
        self.assertFalse(m.transport_endpoint(['zapret']))
        apps=['rfs-backup-daily.service','rfs-app.service','zapret.service']
        self.assertEqual(m.app_units('\n'.join(names+apps)),sorted(apps))
        m.control(self.fail,names,True,'a'*32)
        with tempfile.TemporaryDirectory() as work:
            job=Path(work)
            listing='zapret.service loaded active running\nrfs-app.service loaded inactive dead'
            plan=m.source_plan(lambda *a:listing,names+apps+['gone.service'],{'transient':['gone.service']},job)
            self.assertEqual(plan,['zapret.service'])
            self.assertEqual(m.api_read(job/'presentation.json')['repairRequired'],['rfs-backup-daily.service'])
        def refused(*args):
            if args[:2]==('systemctl','stop'):raise subprocess.CalledProcessError(5,args)
            return ''
        with self.assertRaises(subprocess.CalledProcessError):m.control(refused,['zapret.service'],True,'a'*32)

    def test_dynamic_units(self):
        self.assertEqual(m.app_units('ssh.service x\nAntiScan.service x\ncustom.timer x\n'
                                     'routerforge-monitor.service x\nsystemd-networkd.service x'),
                         ['AntiScan.service','custom.timer'])

    def test_late_failure(self):
        with patch.object(m.time,'sleep'):
            with self.assertRaises(ValueError):
                states = iter(['active','0','active','0','failed'])
                m.control(lambda *a:next(states) if 'show' in a else '',['app.service'],False,'a'*32)



    def test_ambiguous_values_and_credentials(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d)/'app.conf'
            path.write_text('listen 192.0.2.1:80 # 192.0.2.1\npeer=192.0.2.1\n'
                            'bind=192.0.2.1 token=secret\ninterface=eth0\n')
            review = set()
            m.adapt(path,'dev eth0 src 192.0.2.1','dev ens3 src 198.51.100.1',review)
            self.assertEqual(path.read_text(),'listen 198.51.100.1:80 # 192.0.2.1\npeer=192.0.2.1\n'
                             'bind=192.0.2.1 token=secret\ninterface=ens3\n')
            self.assertEqual(review,{(str(path),2),(str(path),3)})

    def test_bounded_transport_retries(self):
        from unittest.mock import Mock
        with patch.object(m.time,'sleep'):
            error = subprocess.CalledProcessError(255,'ssh')
            action = Mock(side_effect=[error,error,'connected'])
            self.assertEqual(m.retry(action),'connected')
            failure = Mock(side_effect=error)
            with self.assertRaises(RuntimeError):
                m.retry(failure)
            self.assertEqual(failure.call_count,3)
            fatal = Mock(side_effect=subprocess.CalledProcessError(23,'rsync'))
            with self.assertRaises(RuntimeError):
                m.retry(fatal,(10,12,30,255))
            self.assertEqual(fatal.call_count,1)

    def test_sqlite_integrity(self):
        import backup, contextlib, sqlite3
        with tempfile.TemporaryDirectory() as d:
            job = Path(d).resolve()
            root = job/'stage'/'app'
            root.mkdir(parents=True)
            path = root/'live.db3'
            with contextlib.closing(sqlite3.connect(path)) as db:
                db.execute('pragma journal_mode=wal')
                db.execute('create table t(v)')
                db.execute('insert into t values(19)')
                db.commit()
                (root/'old.db').write_bytes(backup.SQLITE_HEADER+b'x'*256)
                sidecar = root/'live.db3-wal'
                before = sidecar.read_bytes()
                active = ['/app/live.db3', '/out-of-scope/other.db']
                self.assertEqual(m.clone_sqlite(job,active,['/app']),[])
                report = m.api_read(job/'sqlite-check.json')
                self.assertEqual(report['verified'],1)
                self.assertEqual(len(report['warnings']),1)
                self.assertEqual(sidecar.read_bytes(),before)
            path.write_bytes(b'bad header')
            self.assertRegex(m.clone_sqlite(job,active,['/app'])[0],'/app/live.db3 / invalid SQLite header')
            path.unlink()
            self.assertRegex(m.clone_sqlite(job,active,['/app'])[0],'/app/live.db3 / missing staged database')

    def test_swap_paths_stay_owned_by_destination(self):
        import backup
        swaps = 'Filename Type Size Used Priority\n/active\\040swap file 1024 0 -2\n/dev/vdb partition 1024 0 -3\n'
        fstab = '/opt/disabled\\040swap none swap defaults 0 0\nUUID=123 none swap defaults 0 0\n'
        self.assertEqual(backup.swap_files(swaps,fstab),
                         {'/active swap','/opt/disabled swap','/swapfile','/swap.img'})
        with tempfile.TemporaryDirectory() as d:
            job = Path(d).resolve()
            stage = job/'stage'
            stage.mkdir()
            target = job/'target'
            (target/'etc').mkdir(parents=True)
            (target/'etc/fstab').write_text(fstab)
            snapshot = {('/proc/swaps',):swaps,('/etc/fstab',):'',
                        ('/proc/self/mountinfo',):'1 0 8:1 / / rw - ext4 /dev/vda rw\n'}
            exclusions = m.clone_exclusions(lambda command, *args: snapshot[args])
            backup.atomic_json(job/'clone-excludes.json',exclusions)
            (stage/'opt').mkdir()
            for name in ('swapfile','active swap','opt/disabled swap','opt/application'):
                (stage/name).write_bytes(b'legacy staged bytes')
            plan = m.clone_plan(stage,target,job).read_bytes().split(b'\0')
            self.assertIn(b'opt/application',plan)
            for name in (b'swapfile',b'active swap',b'opt/disabled swap'):
                self.assertNotIn(name,plan)
        before = backup.active_swap(swaps)
        with patch.object(m,'clone_target_swap',return_value=(set(),before)):
            m.verify_clone_swap(Path('/'),before)
        with patch.object(m,'clone_target_swap',return_value=(set(),{})):
            with self.assertRaisesRegex(ValueError,'Destination swap is no longer active'):
                m.verify_clone_swap(Path('/'),before)

    def test_failback_independent_starts_conditions_and_api(self):
        events=[]
        state=dict(id='a'*32,machine='src',units=['cron.timer','broken.service','demo.service',
                   'docker.service','antiscan-ipset-restore.service','mtproxyl.service'])
        def remote(*args):
            events.append(args)
            if args[0]=='cat':
                return 'src'
            if args[0]=='sh':
                return 'ready'
            if args[:2]==('docker','ps'):
                return 'b'*64
            if args[:2]==('docker','inspect'):
                running=('docker','start','b'*64) in events
                return json.dumps([dict(Id='b'*64,Name='/demo',Image='sha256:example',
                                        Config={},HostConfig={},State=dict(Running=running))])
            if args==('systemctl','start','broken.service'):
                raise ValueError('failed start')
            if args[:2]==('systemctl','show'):
                if args[-1]=='demo.service':
                    return 'ActiveState=inactive\nConditionResult=no'
                if args[-1]=='mtproxyl.service':
                    return 'ActiveState=inactive\nType=oneshot\nResult=success\nExecMainStatus=0\nExecMainStartTimestampMonotonic=10'
                return 'ActiveState=active'
            return ''
        src=dict(docker=['b'*64],runtime={'firewall':{'families':{}}})
        with patch.object(m.time,'sleep'),patch.object(m,'runtime_errors',return_value=['VPN awg6']) as runtime:
            with self.assertRaisesRegex(ValueError,'VPN awg6.*broken.service') as error:
                m.restore_source(state,src,remote)
            self.assertNotIn('demo.service',str(error.exception))
            self.assertNotIn('mtproxyl',str(error.exception))
            self.assertIs(runtime.call_args.args[-1],remote)
        order=[a[-1] for a in events if a[:2]==('systemctl','start') or a[0]=='sh' or a[:2]==('docker','start')]
        self.assertEqual(order[:2],['antiscan-ipset-restore.service','docker.service'])
        self.assertIn('docker info',order[2])
        self.assertEqual(order[-2:],['b'*64,'cron.timer'])

    def test_failback_stops_timer_and_running_job_first(self):
        events=[]
        def local(*args):
            events.append(args)
            if 'LoadState' in args:
                return 'loaded'
            if 'Triggers' in args:
                return 'job.service'
            return 'active' if args[-1]=='job.service' else 'inactive'
        with patch.object(m,'call',local),patch.object(m,'control',side_effect=lambda cmd,u,*a:events.append(tuple(u))):
            with self.assertRaisesRegex(ValueError,'Target still running: job.service'):
                m.stop_destination(dict(id='a'*32,units=['demo.service','job.timer']),{})
        self.assertLess(events.index(('job.timer',)),events.index(('systemctl','stop','job.service')))
        self.assertLess(events.index(('systemctl','stop','job.service')),events.index(('demo.service',)))

    def test_failure_fences_before_restarting(self):
        state = dict(id='a'*32,units=['demo.service'],machine='source',fenced=True)
        events = []
        def remote(*args):
            if args[0]=='cat':
                return 'source'
            if args[:2]==('systemctl','start'):
                events.append(args[-1])
            return 'ActiveState=active' if args[:2]==('systemctl','show') else ''
        with patch.object(m,'call',side_effect=lambda *a:'loaded' if 'LoadState' in a else 'inactive'),patch.object(
                m.time,'sleep'),patch.object(m,'control',
                side_effect=lambda cmd,units,stop,ident:events.append((cmd is remote,stop))):
            m.recover_source(state,{'docker':[]},remote,events.append)
        self.assertEqual(events,['recovering',(False,True),'demo.service','retry'])
        self.assertFalse(state['fenced'])
        with patch.object(m,'call',return_value='loaded'),patch.object(m,'control',
                side_effect=ValueError('not stopped')) as control:
            with self.assertRaises(ValueError):
                m.recover_source(state,{'docker':[]},remote,events.append)
            self.assertEqual(control.call_count,1)

    def test_destination_failure_keeps_verified_source(self):
        state=dict(id='a'*32,phase='start',source_live=True,fenced=False,units=['demo.service'])
        phases=[]
        with patch.object(m,'stop_destination') as stop,patch.object(m,'restore_source') as restore:
            state['releasing']=True
            m.recover_source(state,{},self.fail,phases.append)
            self.assertNotIn('releasing',state)
        stop.assert_called_once()
        restore.assert_called_once_with(state,{},self.fail,start=False)
        self.assertEqual(phases,['recovering','retry'])
        self.assertTrue(state['source_live'])

    def test_final_pause_restores_source(self):
        self.exercise_cutover(True)

    def test_disconnect_resume_and_undo(self):
        self.exercise_cutover(False)

    def test_existing_prepare_only_runs_final_sync(self):
        self.exercise_cutover(True,prepared=True)

    def exercise_cutover(self,pause,prepared=False):
        import backup, contextlib
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as work, contextlib.ExitStack() as stack:
            root = Path(work)
            stack.enter_context(patch.object(m,'UNIT_DIR',root))
            def atomic(p,data):
                p.write_text(json.dumps(data))
            def private(p):
                if str(p).endswith('migration'):
                    return root
                p.mkdir(exist_ok=True)
                return p
            stack.enter_context(patch.multiple(backup,Engine=lambda:None,runs=lambda e:[],
                                                private_dir=private,atomic_json=atomic,utc=lambda:'test'))
            stack.enter_context(patch.dict(sys.modules,software_inventory=SimpleNamespace()))
            stack.enter_context(patch.object(m,'migration_lock',lambda r:contextlib.nullcontext()))
            job = root/('a'*32)
            job.mkdir()
            state = root/'current.json'
            if prepared:
                payload=job/'stage/opt/demo'
                payload.parent.mkdir(parents=True)
                payload.write_bytes(b'preserved')
                inode=payload.stat().st_ino
            atomic(state,dict(phase='prepare' if prepared else 'initial',id=job.name,host='source',key='',port=22,
                              machine='src',units=['demo.service','demo.timer','cron.service'],paths=['/opt/demo']))
            for name,machine in [('source','src'),('target','dst')]:
                atomic(job/(name+'.json'),dict(enabled='',apps=[],docker=[],ufw='',machine=machine))
            active = {'src':True,'dst':False}
            def cmd(*args):
                if args[0]=='ssh':
                    if args[-1].startswith('python3 -I -S -c'):
                        return '[]'
                    if args[-1].startswith('systemctl list-units'):
                        return '\n'.join(u+' loaded active running' for u in ('demo.service','demo.timer','cron.service'))
                    if args[-1].startswith('find '):
                        return ''
                    if 'systemctl start' in args[-1]:
                        active['src']=True
                    if 'ConditionResult' in args[-1]:
                        return 'ActiveState=active' if active['src'] else 'ActiveState=inactive'
                    return 'inactive' if 'systemctl' in args[-1] else 'src'
                if args[0]=='systemctl':
                    return 'loaded' if 'LoadState' in args else ('active' if active['dst'] else 'inactive')
                return 'dst'
            startup=[]
            def control(run,units,stop,ident):
                side = 'dst' if run is cmd else 'src'
                if units:
                    active[side] = not stop
                if side=='dst' and not stop:
                    self.assertTrue(active['src'])
                    startup.append(tuple(units))
            phases = []
            stack.enter_context(patch.object(m.time,'sleep'))
            stack.enter_context(patch.object(m,'call',cmd))
            stack.enter_context(patch.object(m,'control',control))
            stack.enter_context(patch.object(m,'network'))
            stack.enter_context(patch.object(m,'check_runtime',side_effect=lambda *a:startup.append('checked')))
            stack.enter_context(patch.object(m,'resources'))
            prepare=stack.enter_context(patch.object(m,'prepare_runtime',side_effect=[None,KeyError('local'),None]))
            stack.enter_context(patch.object(m,'refresh_manifest',return_value=['/opt/demo']))
            def dispatch(data):
                if data['phase']=='publish':
                    self.assertEqual(active,dict(src=True,dst=False))
                    self.assertFalse(data['fenced'])
                    self.assertTrue(data['source_live'])
                phases.append(data['phase'])
            stack.enter_context(patch.object(m,'prepare_apt'))
            stack.enter_context(patch.object(m,'dispatch',dispatch))
            stack.enter_context(patch.object(m,'sync',side_effect=[None,KeyboardInterrupt,None,None]))
            stack.enter_context(patch('builtins.input',side_effect=['2','STOP','5','4','RETURN','2','REPEAT','2','','3','ROLLBACK']))
            stack.enter_context(patch('builtins.print'))
            old = os.umask(0o077)
            stack.callback(os.umask,old)
            if pause:
                def sync(*args,**kwargs):
                    if args[4]:raise m.TransferStopped('pause')
                    self.assertFalse(prepared,'initial transfer repeated')
                with patch.object(m,'sync',side_effect=sync),self.assertRaises(m.TransferStopped):
                    m.main('en')
                if prepared:
                    self.assertEqual(payload.stat().st_ino,inode)
                    self.assertEqual(payload.read_bytes(),b'preserved')
                after=json.loads(state.read_text())
                self.assertEqual(after['phase'],'retry')
                self.assertTrue(after['source_live'])
                self.assertFalse(after['fenced'])
                self.assertEqual(active,dict(src=True,dst=False))
                self.assertEqual(phases,['prepare'])
                return
            with self.assertRaises(KeyboardInterrupt):
                m.main('en')
            self.assertEqual(json.loads(state.read_text())['phase'],'final')
            self.assertFalse(any(active.values()))
            with patch.object(m,'restore_source',side_effect=KeyboardInterrupt),self.assertRaises(KeyboardInterrupt):
                m.main('en',automatic=job.name)
            self.assertEqual(json.loads(state.read_text())['phase'],'resume-source')
            with patch.object(m,'sync',side_effect=AssertionError('cold copy repeated')):
                m.main('en',automatic=job.name)
            self.assertEqual(startup,[('demo.service',),'checked',('demo.timer','cron.service')])
            self.assertIn('demo.timer',(job/'report.txt').read_text())
            self.assertEqual(active,dict(src=True,dst=True))
            data=json.loads(state.read_text())
            self.assertEqual(data['phase'],'done')
            # A destination failure after resuming publish must not bounce the source.
            atomic(state,dict(data,phase='start'))
            with patch.object(m,'check_runtime',side_effect=ValueError('target failed')), \
                 patch.object(m,'restore_source',wraps=m.restore_source) as verify, \
                 self.assertRaisesRegex(ValueError,'target failed'):
                m.main('en',automatic=job.name)
            self.assertEqual(verify.call_args.kwargs,dict(start=False))
            self.assertEqual(active,dict(src=True,dst=False))
            self.assertEqual(json.loads(state.read_text())['phase'],'retry')
            active['dst']=True
            data.pop('source_live')
            atomic(state,dict(data,fenced=True,docker_frozen=True))
            active['src']=False
            with patch.object(m,'stop_destination',side_effect=AssertionError('target stopped')):
                m.main('en')
            self.assertEqual(active,dict(src=True,dst=True))
            self.assertFalse(json.loads(state.read_text())['fenced'])
            m.main('en')
            self.assertEqual(active,dict(src=True,dst=False))
            self.assertEqual(json.loads(state.read_text())['phase'],'returned')
            self.assertEqual(phases,['prepare','publish'])
            # A manual return leaves the previous completed state on disk.
            data=json.loads(state.read_text())
            atomic(state,dict(data,phase='done',fenced=True,docker_frozen=True))
            marker=job/'stage'/'keep'
            marker.touch()
            with self.assertRaisesRegex(KeyError,'local'):
                m.main('en')
            self.assertEqual(json.loads(state.read_text())['phase'],'retry')
            self.assertEqual(active,dict(src=True,dst=False))
            self.assertTrue(marker.exists())
            m.main('en')
            self.assertEqual(prepare.call_count,3)
            self.assertTrue(marker.exists())
            self.assertEqual(json.loads(state.read_text())['phase'],'retry')
            self.assertEqual(phases,['prepare','publish'])
            self.assertEqual(active,dict(src=True,dst=False))
            m.main('en')
            self.assertEqual(phases,['prepare','publish','undo'])
            self.assertEqual(json.loads(state.read_text())['phase'],'cancelled')


def mixed_binaries(job,tree):
    source=job/'entry.c'
    source.write_text('void entry(void){for(;;){}}')
    def build(name,target,*args):
        path=tree/name
        path.parent.mkdir(parents=True,exist_ok=True)
        subprocess.run(['clang','--target='+target,'-fuse-ld=lld','-nostdlib','-fno-stack-protector',
                        str(source),'-o',str(path),*args],check=True)
    bsd='x86_64-unknown-freebsd11.4'
    # The foreign executable must actually request a non-Linux SONAME.
    source.write_text('void foreign_entry(void){}')
    subprocess.run(['clang','--target='+bsd,'-fuse-ld=lld','-nostdlib','-shared',source,
                    '-Wl,-soname,libthr.so.3','-o',job/'foreign.so'],check=True)
    source.write_text('extern void foreign_entry(void); void entry(void){foreign_entry();}')
    build('freebsd/mdig',bsd,'-Wl,-e,entry,--dynamic-linker,/libexec/ld-elf.so.1',str(job/'foreign.so'))
    assert 'libthr.so.3' in m.call('readelf','-Wd',str(tree/'freebsd/mdig'))
    source.write_text('void entry(void){for(;;){}}')
    build('android/mdig','x86_64-linux-android24','-Wl,-e,entry,--dynamic-linker,/system/bin/linker64')
    build('arm/mdig','arm-linux-gnueabi','-Wl,-e,entry')
    build('mips/mdig','mips-linux-gnu','-Wl,-e,entry')
    build('mac/mdig','x86_64-apple-macos11','-Wl,-e,_entry')
    build('linux/mdig','x86_64-linux-gnu','-static','-Wl,-e,entry')
    for name in ('nfqws','tpws','ip2net','nfqws2'):
        shutil.copy2(tree/'linux/mdig',tree/'linux'/name)
    return source


@unittest.skipUnless(sys.platform=='linux' and os.geteuid()==0,'Linux root fixture')
class Linux(unittest.TestCase):
    def test_mixed_application_tree(self):
        import hashlib
        import backup
        with tempfile.TemporaryDirectory() as work:
            job=Path(work)
            tree=job/'stage/opt/bundle'
            tree.mkdir(parents=True)
            source=mixed_binaries(job,tree)
            source.write_text('int test(void){return 0;}')
            lib=job/'libmissingrfs.so'
            subprocess.run(['cc','-shared','-fPIC',source,'-o',lib],check=True)
            source.write_text('extern int test(void); int main(void){return test();}')
            subprocess.run(['cc',source,'-L'+work,'-lmissingrfs','-o',tree/'needed'],check=True)
            (tree/'rootfs/bin').mkdir(parents=True)
            shutil.copy2(tree/'needed',tree/'rootfs/bin/app')
            (tree/'rootfs/pyvenv.cfg').write_text('foreign')
            local=tree/'localenv'
            site=local/'lib/python3.12/site-packages'
            site.mkdir(parents=True)
            (local/'pyvenv.cfg').write_text('version = 3.12.2\ninclude-system-site-packages = false\n')
            (local/'bin').mkdir()
            (local/'bin/python').symlink_to('/usr/bin/python3.12')
            (site/'private.egg-link').write_text('/opt/bundle/project')
            shutil.copy2(tree/'needed',tree/'unused')
            required={'/opt/bundle/'+str(p.relative_to(tree)):p.parent.name+'.service executable'
                      for p in tree.rglob('*') if p.is_file() and p.name!='unused'}
            backup.atomic_json(job/'dependencies.json',dict(required=required))
            def digest():
                return {str(p):hashlib.sha256(p.read_bytes()).digest() for p in tree.rglob('*') if p.is_file()}
            original=digest()
            for apply in (False,False,True):m.portable_apps(job,['/opt/bundle'],apply)
            self.assertEqual(original,digest())
            warnings=m.api_read(job/'presentation.json')['abiWarnings']
            self.assertIn('bundle.service / libmissingrfs.so',warnings)
            self.assertEqual(len(warnings),2)
            self.assertIn('COMPAT_VENV_LOCAL / /opt/bundle/localenv',warnings[1])
            result=subprocess.run([tree/'needed'],capture_output=True)
            self.assertNotEqual(result.returncode,0)
            self.assertIn(b'libmissingrfs.so',result.stderr)
            # Real activation failure must never satisfy the service gate.
            name='rfs-abi-'+job.name+'.service'
            unit=Path('/run/systemd/system')/name
            try:
                unit.write_text('[Service]\nType=oneshot\nExecStart='+str(tree/'needed')+'\n')
                with self.assertRaises((ValueError,subprocess.CalledProcessError)):
                    m.start_applications(job,{},[name])
                self.assertEqual(m.call('systemctl','show','--value','-p','ActiveState',name).strip(),'failed')
            finally:
                subprocess.run(['systemctl','reset-failed',name],check=False)
                unit.unlink(missing_ok=True)
                m.call('systemctl','daemon-reload')

    def test_live_iproute_inventory(self):
        combined=json.loads(m.call('ip','-j','-d','address','show','scope','global'))
        for family in (4,6):
            single=json.loads(m.call('ip','-j','-d','-'+str(family),'address','show','scope','global'))
            self.assertEqual(m.public_addresses(combined,family),m.public_addresses(single,family))
        self.assertIn('lo',m.up_interfaces(m.call))

    def test_failback_only_current_guards(self):
        with tempfile.TemporaryDirectory() as work:
            roots=[Path(work)/name for name in ('etc','run')]
            name='90-rfs-'+'a'*32+'.conf'
            for i in range(17):
                directory=roots[i%2]/f'job{i}.service.d'
                directory.mkdir(parents=True)
                (directory/name).touch()
            other=directory/name.replace('a','b')
            other.touch()
            reloads=[]
            def run(*args):
                if args[0]=='find':
                    return subprocess.check_output(['find',*roots,*args[3:]],text=True)
                reloads.append(args)
            with self.assertRaisesRegex(ValueError,'guards remain'):
                m.remove_guards(run,'a'*32,False)
            m.remove_guards(run,'a'*32)
            self.assertEqual(reloads,[('systemctl','daemon-reload')])
            self.assertFalse(list(Path(work).rglob(name)))
            self.assertTrue(other.exists())

    def test_two_pass_remote_protocol(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            source,stage = root/'source',root/'stage'
            source.mkdir()
            stage.mkdir()
            transport = root/'local-transport'
            transport.write_text('#!/bin/sh\nshift\nexec "$@"\n')
            transport.chmod(0o700)
            db = source/'db'
            db.write_bytes(b'old')
            stale = source/'stale'
            stale.touch()
            m.sync([str(transport)],'fixture',stage,[str(source)],False)
            dest = stage/db.relative_to('/')
            self.assertEqual(dest.read_bytes(),b'old')
            (dest.parent/'stale').unlink()
            (dest.parent/'kept').touch()
            m.sync([str(transport)],'fixture',stage,[str(source)],False,repair='missing')
            self.assertTrue((dest.parent/'kept').exists())
            self.assertTrue((dest.parent/'stale').exists())
            timestamp = db.stat().st_mtime_ns
            db.write_bytes(b'new')
            os.utime(db,ns=(timestamp,timestamp))
            stale.unlink()
            m.sync([str(transport)],'fixture',stage,[str(source)],True)
            self.assertEqual(dest.read_bytes(),b'new')
            self.assertFalse((dest.parent/'stale').exists())

    def test_cold_sync(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            source,stage = root/'source',root/'stage'
            source.mkdir()
            stage.mkdir()
            f = source/'db'
            f.write_bytes(b'old')
            os.chown(f,991,992)
            subprocess.run(['setfacl','-m','u:995:r',str(f)],check=True)
            subprocess.run(['setfacl','-m','d:g:992:rx',str(source)],check=True)
            m.copy_tree(source,stage,['--usermap=991:998,995:996','--groupmap=992:990'],True)
            self.assertEqual((stage/'db').stat().st_uid,998)
            self.assertEqual((stage/'db').stat().st_gid,990)
            self.assertIn('user:996:r--',m.call('getfacl','-n',str(stage/'db')))
            self.assertIn('default:group:990:r-x',m.call('getfacl','-n',str(stage)))
            (stage/'stale').touch()
            f.write_bytes(b'final-write')
            m.copy_tree(source,stage,exact=True)
            self.assertFalse((stage/'stale').exists())
            self.assertEqual((stage/'db').read_bytes(),b'final-write')

    def test_live_udp_rebind_keeps_explicit_high_port(self):
        import socket
        with socket.socket(type=socket.SOCK_DGRAM) as probe:
            probe.bind(('0.0.0.0',0))
            high=probe.getsockname()[1]
        with socket.socket(type=socket.SOCK_DGRAM) as fixed, socket.socket(type=socket.SOCK_DGRAM) as first, \
             socket.socket(type=socket.SOCK_DGRAM) as second:
            fixed.bind(('0.0.0.0',high))
            first.bind(('0.0.0.0',0))
            old=first.getsockname()[1]
            # Use real ss and kernel socket ownership, isolate unrelated runner services.
            def cmd(*args):
                if args[0]=='ss' and '-4' in args:
                    return '\n'.join(line for line in m.call(*args).splitlines()
                                     if 'pid='+str(os.getpid())+',' in line)
                return '[]' if '-j' in args else ''
            snap=m.runtime_snapshot(cmd,{})
            self.assertEqual([r[3] for r in snap['ports']],[high])
            second.bind(('0.0.0.0',0))
            self.assertNotEqual(second.getsockname()[1],old)
            first.close()
            src=dict(runtime=snap)
            self.assertEqual(m.runtime_errors(src,dict(live_ssh=[]),cmd),[])
            fixed.close()
            self.assertIn('IPv4 udp/'+str(high),m.runtime_errors(src,dict(live_ssh=[]),cmd))

    def test_live_tcp_udp(self):
        import socket
        with socket.socket() as tcp, socket.socket(type=socket.SOCK_DGRAM) as udp:
            tcp.bind(('127.0.0.1',0))
            tcp.listen()
            udp.bind(('127.0.0.1',0))
            endpoints = [(p,a,n) for p,a,n,_ in m.live_ports(m.call,4)]
            for proto,sock in [('tcp',tcp),('udp',udp)]:
                self.assertIn((proto,*sock.getsockname()),endpoints)

    def test_restore_both_hook_families(self):
        commands = []
        rules = [['-A','ANTISCAN','-j','DROP'],['-A','INPUT','-j','ANTISCAN']]
        baseline = dict(chains=['ANTISCAN'],rules=rules)
        with tempfile.TemporaryDirectory() as work, patch.object(m,'rule_dump',return_value=''), \
             patch.object(m,'call',side_effect=lambda *a:commands.append(a)):
            m.restore_hooks(Path(work),{'families':{'4':baseline,'6':baseline}})
            for tool in ('iptables','ip6tables'):
                actions = [c[3] for c in commands if c[0]==tool]
                self.assertEqual(actions,['-N','-A','-I'])
            self.assertEqual(len(json.loads((Path(work)/'hooks.json').read_text())),6)

    def test_worker_preserves_manifest_error(self):
        import backup
        with tempfile.TemporaryDirectory() as d:
            engine = backup.Engine(Path(d)/'engine')
            with patch.object(backup.subprocess,'run'):
                run = backup.start(engine,'migration','a'*32,snapshot='publish')
            detail = 'Missing data: /opt/active/config.toml'
            with patch.object(m,'worker',side_effect=ValueError(detail)):
                with self.assertRaisesRegex(backup.Failure,'Missing data'):
                    backup.execute(engine,run['id'])
            self.assertEqual(backup.run_get(engine,run['id'])['error'],detail)

    def test_worker_undo(self):
        import backup
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            job = root/('a'*32)
            job.mkdir()
            file = root/'database'
            file.write_text('before')
            m.checkpoint(job,file)
            file.write_text('after')
            m.checkpoint(job,file)
            backup.atomic_json(root/'current.json',dict(id=job.name,phase='undo'))
            for name in ('source','target'):
                backup.atomic_json(job/(name+'.json'),{})
            engine = backup.Engine(root/'engine')
            with patch.object(m,'ROOT',root),patch.object(backup.subprocess,'run') as launch:
                data = backup.start(engine,'migration',job.name,snapshot='undo')
                launch.assert_called_once()
            with patch.object(m,'ROOT',root),patch.object(m,'call',side_effect=lambda *a:
                    '' if a[0]=='systemctl' else subprocess.check_output(a,text=True)):
                backup.execute(engine,data['id'])
            self.assertEqual(backup.run_get(engine,data['id'])['state'],'success')
            self.assertEqual(file.read_text(),'before')
            m.restore_files(job)
            self.assertEqual(file.read_text(),'before')


if __name__=='__main__':
    unittest.main()
