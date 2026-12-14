"""Managed SFTP profile validation and real isolated OpenSSH/Restic round trip."""
import base64
import hashlib
import json
import os
from pathlib import Path
import pwd
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
from types import SimpleNamespace
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import backup as b

KEY=base64.b64encode(b'fixture-public-key').decode()
FP='SHA256:'+base64.b64encode(hashlib.sha256(b'fixture-public-key').digest()).decode().rstrip('=')
CRED={'host':'nas.example','port':22022,'username':'fixture','auth':'password','secret':'fixture-sftp-secret','fingerprint':FP}

class ManagedSFTP(unittest.TestCase):
    def test_endpoint_and_path(self):
        for host in ('-oProxyCommand=x','nas\nUser root','foo bar','a..b'):
            with self.assertRaises(b.Failure): b.sftp_endpoint({'host':host,'port':22})
        for path in ('/a/../b','/a/*','relative','/','/a/..','/a\ncd','/a/[x]'):
            with self.assertRaises(b.Failure): b.sftp_path(path)
        self.assertEqual(b.sftp_path('/Crap/BKP/VPS/DS1/Restic'),'/Crap/BKP/VPS/DS1/Restic')
        self.assertEqual(b.sftp_path('/Crap//BKP/./VPS/DS1/'),'/Crap/BKP/VPS/DS1')
        self.assertEqual(b.sftp_path('//',root=True),'/')
    def test_create_nested_and_existing(self):
        with tempfile.TemporaryDirectory() as d:
            # Faithful batch fixture: '-' ignores a failed command; a subsequent
            # cd must succeed. It cannot remove a file or change its permissions.
            root=Path(d);existing=root/'Crap'/'BKP';existing.mkdir(parents=True)
            foreign=existing/'keep.txt';foreign.write_text('leave me alone')
            target=existing/'VPS'/'DS1';e=b.Engine(root/'engine',restic='fixture-restic')
            def batch(p,alias,commands,timeout=25):
                cwd=Path('/');out=[]
                for command in commands:
                    op,_,arg=command.partition(' ');ignore=op.startswith('-');op=op.lstrip('-')
                    try:
                        if op=='mkdir':Path(arg).mkdir()
                        elif op=='cd':
                            cwd=Path(arg)
                            if not cwd.is_dir():raise FileNotFoundError()
                        elif op=='ls':out.extend(x.name for x in cwd.iterdir())
                        elif op=='rmdir':Path(arg).rmdir()
                        else:raise AssertionError(command)
                    except OSError:
                        if not ignore:raise b.Failure('SFTP_DIRECTORY_NOT_FOUND') from None
                return out
            spec={'id':'DSNAS','repository':str(target)+'//','backend':'sftp','mount':None,'password':'','initialize':True,'credentials':CRED,'format':'rff'}
            with patch.object(b,'sftp_keys',return_value=[{'algorithm':'ssh-ed25519','fingerprint':FP,'key':KEY}]),patch.object(b,'sftp_batch',side_effect=batch):
                with self.assertRaisesRegex(b.Failure,'SFTP_DIRECTORY_NOT_FOUND'):
                    b.profile_add_rpc(e,dict(spec,initialize=False))
                self.assertFalse(target.exists());self.assertFalse(e.profile_path('DSNAS').exists())
                profile=b.profile_add_rpc(e,spec);self.assertEqual(profile['id'],'DSNAS')
                self.assertTrue(target.is_dir());self.assertEqual(list(target.iterdir()),[])
                self.assertEqual(foreign.read_text(),'leave me alone')
                task=b.task_save(e,{'id':'FULL','profile':'DSNAS','mode':'full','format':'rff'})
                self.assertEqual(task['id'],'FULL');self.assertEqual(task['paths'],[])
                self.assertEqual(task['retention'],{'last':7})
    def test_fingerprint_config_and_secret(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)
            with patch.object(b,'sftp_keys',return_value=[{'algorithm':'ssh-ed25519','fingerprint':FP,'key':KEY}]):
                alias,meta=b.sftp_configure(p,CRED)
                self.assertNotIn(CRED['secret'],json.dumps(meta))
                self.assertNotIn(CRED['secret'],(p/'sftp-config').read_text())
                self.assertIn('Port 22022',(p/'sftp-config').read_text())
                self.assertIn('StrictHostKeyChecking yes',(p/'sftp-config').read_text())
                self.assertEqual((p/'sftp-known-hosts').read_text(),f'{alias} ssh-ed25519 {KEY}\n')
                self.assertEqual((p/'sftp-password').stat().st_mode&0o777,0o600)
                self.assertEqual(subprocess.check_output([str(p/'sftp-askpass')],text=True).strip(),CRED['secret'])
                self.assertNotIn(CRED['secret'],json.dumps(b.sftp_env(p,{})))
                with self.assertRaisesRegex(b.Failure,'SFTP_HOST_KEY_CHANGED'):
                    b.sftp_configure(p,dict(CRED,fingerprint='SHA256:'+'Z'*43))
    def test_init_empty_and_failure_cleanup(self):
        with tempfile.TemporaryDirectory() as d:
            e=b.Engine(Path(d)/'engine',restic='fixture-restic')
            spec={'id':'test','repository':'/repo','backend':'sftp','mount':None,'password':'restic-password','initialize':True,'credentials':CRED}
            with patch.object(b,'sftp_keys',return_value=[{'algorithm':'ssh-ed25519','fingerprint':FP,'key':KEY}]),patch.object(b,'sftp_batch',return_value=['.','..','existing.tar']):
                with self.assertRaisesRegex(b.Failure,'INIT_REQUIRES_EMPTY_DIRECTORY'):b.profile_add_rpc(e,spec)
                self.assertFalse(e.profile_path('test').exists())
            with patch.object(b,'sftp_keys',return_value=[{'algorithm':'ssh-ed25519','fingerprint':FP,'key':KEY}]),patch.object(b,'sftp_batch',return_value=['.','..']),patch.object(b.subprocess,'run',return_value=SimpleNamespace(returncode=0,stdout='')) as cmd:
                profile=b.profile_add_rpc(e,spec);self.assertEqual(profile['sftp']['port'],22022)
                args=cmd.call_args.args[0];env=cmd.call_args.kwargs['env']
                self.assertIn('sftp.command=ssh -F ', ' '.join(args))
                self.assertNotIn(CRED['secret'],json.dumps([args,env,e.list_profiles()]))
                self.assertIn('SSH_ASKPASS',env)
    def test_probe_and_browse(self):
        with tempfile.TemporaryDirectory() as d:
            e=b.Engine(Path(d)/'engine',restic='fixture-restic')
            with patch.object(b,'sftp_keys',return_value=[{'algorithm':'ssh-ed25519','fingerprint':FP,'key':KEY}]),patch.object(b,'sftp_batch',return_value=['drwxr-xr-x 2 root root 4096 Dec 14 12:00 Backups','-rw-r--r-- 1 root root 1 Dec 14 12:00 file','drwxr-xr-x 2 root root 4096 Dec 14 12:00 ..']):
                self.assertEqual(b.rpc(e,{'action':'sftp-probe','spec':{'host':'nas.example','port':22022}}),[{'algorithm':'ssh-ed25519','fingerprint':FP}])
                self.assertEqual(b.rpc(e,{'action':'sftp-browse','spec':{'credentials':CRED,'path':'/'}}),{'path':'/','directories':['Backups']})
                self.assertFalse(list(e.root.glob('.sftp-*')))

class RealSFTP(unittest.TestCase):
    def test_real_openssh_restic(self):
        if os.geteuid()!=0 or not all(shutil.which(x) for x in ('sshd','ssh-keygen','ssh-keyscan','sftp','restic','useradd','chpasswd','userdel')):
            if os.environ.get('RFS_REQUIRE_SFTP')=='1':self.fail('OpenSSH and Restic fixture required')
            self.skipTest('root/OpenSSH/Restic not available')
        user='rfssftpfixture';password='Fixture-SFTP-987!';proc=None;created=False
        with tempfile.TemporaryDirectory(prefix='rfs-sftp-fixture-',dir='/var/lib') as d:
            root=Path(d);root.chmod(0o755);home=root/'home';home.mkdir()
            try:
                subprocess.run(['useradd','-M','-d',str(home),'-s','/bin/sh',user],check=True);created=True
                subprocess.run(['chpasswd'],input=user+':'+password+'\n',text=True,check=True)
                account=pwd.getpwnam(user);os.chown(home,account.pw_uid,account.pw_gid);home.chmod(0o755)
                # Install the fixture key before sshd starts. An explicit, root-owned
                # public-key file avoids dependence on distro-specific home defaults.
                subprocess.run(['ssh-keygen','-q','-t','ed25519','-N','','-f',str(root/'clientkey')],check=True)
                authorized=root/'authorized_keys';authorized.write_text((root/'clientkey.pub').read_text());authorized.chmod(0o644)
                with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
                subprocess.run(['ssh-keygen','-q','-t','ed25519','-N','','-f',str(root/'hostkey')],check=True)
                Path('/run/sshd').mkdir(exist_ok=True)
                config=root/'sshd_config';config.write_text(f'Port {port}\nListenAddress 127.0.0.1\nHostKey {root}/hostkey\nPidFile {root}/sshd.pid\nPasswordAuthentication yes\nPubkeyAuthentication yes\nAuthorizedKeysFile {authorized}\nStrictModes yes\nKbdInteractiveAuthentication no\nUsePAM no\nPermitRootLogin no\nAllowUsers {user}\nLogLevel DEBUG1\nSubsystem sftp internal-sftp\nForceCommand internal-sftp\n')
                sshd=shutil.which('sshd')
                subprocess.run([sshd,'-t','-f',str(config)],check=True)
                # OpenSSH >=9.8 penalizes repeated unauthenticated keyscan and
                # failed-login connections. Exempt ONLY this loopback test server
                # if supported; never modify the system sshd or product SSH policy.
                exempt=['-o','PerSourcePenaltyExemptList=127.0.0.1/32']
                support=subprocess.run([sshd,'-t','-f',str(config),*exempt],capture_output=True)
                options=exempt if support.returncode==0 else []
                print('FIXTURE / OpenSSH loopback penalty exemption:',bool(options),flush=True)
                with (root/'sshd.log').open('w') as log:
                    proc=subprocess.Popen([sshd,'-D','-e','-f',str(config),*options],stderr=log,stdout=log)
                    for _ in range(50):
                        try:
                            with socket.create_connection(('127.0.0.1',port),timeout=.2):break
                        except OSError:time.sleep(.1)
                    else:self.fail('isolated sshd did not start')
                    e=b.Engine(root/'engine');endpoint={'host':'127.0.0.1','port':port};keys=b.sftp_probe(endpoint)
                    cred=dict(endpoint,username=user,auth='password',secret=password,fingerprint=keys[0]['fingerprint'])
                    self.assertEqual(b.sftp_browse(e,{'credentials':cred,'path':str(home)})['directories'],[])
                    spec={'id':'nas','repository':str(home/'Backups'/'Restic')+'/','backend':'sftp','mount':None,'password':'fixture-restic','initialize':True,'credentials':cred}
                    profile=b.profile_add_rpc(e,spec);self.assertNotIn(password,json.dumps(profile))
                    src=root/'source';src.mkdir();(src/'payload').write_text('managed SFTP roundtrip')
                    e.run(profile,'backup','--',str(src),capture=True)
                    snapshots=json.loads(e.run(profile,'snapshots','--json',capture=True).stdout);self.assertEqual(len(snapshots),1)
                    restored=root/'restored';e.run(profile,'restore',snapshots[0]['id'],'--target',str(restored),capture=True)
                    self.assertEqual((restored/src.relative_to('/')/'payload').read_text(),'managed SFTP roundtrip')
                    e.run(profile,'check',capture=True)
                    # Key import uses the same pinned host but does not store a password.
                    # Do all positive round trips before deliberately failing auth.
                    print('FIXTURE / private-key authentication',flush=True)
                    keyengine=b.Engine(root/'key-engine')
                    classifier=b.sftp_failure
                    def report_sftp_failure(stderr):
                        print('FIXTURE / SFTP stderr: '+stderr.strip(),file=sys.stderr,flush=True)
                        return classifier(stderr)
                    with patch.object(b,'sftp_failure',side_effect=report_sftp_failure):
                        keyprofile=b.profile_add_rpc(keyengine,dict(spec,initialize=False,credentials=dict(cred,auth='key',secret=(root/'clientkey').read_text())))
                    self.assertEqual(len(json.loads(keyengine.run(keyprofile,'snapshots','--json',capture=True).stdout)),1)
                    self.assertFalse((keyengine.profile_path('nas')/'sftp-password').exists())
                    # Existing repo reattaches without any manual ssh config.
                    other=b.Engine(root/'other-engine');attached=b.profile_add_rpc(other,dict(spec,initialize=False))
                    self.assertEqual(len(json.loads(other.run(attached,'snapshots','--json',capture=True).stdout)),1)
                    # A second storage is a plain RFF catalogue, no Restic init.
                    direct=b.Engine(root/'direct-engine');direct.restic=None
                    ds=dict(spec,id='rff',repository=str(home/'VPS'/'DS1')+'/',password='',format='rff')
                    profile=b.profile_add_rpc(direct,ds);self.assertEqual(profile['format'],'rff')
                    self.assertFalse((direct.profile_path('rff')/'password').exists())
                    task=b.task_save(direct,{'id':'files','profile':'rff','mode':'files','paths':[str(src)],'format':'rff','retention':{'last':2}})
                    first=b.task_backup(direct,task);second=b.task_backup(direct,task)
                    dest=home/'VPS'/'DS1';dest.chmod(0o555)
                    try:
                        with self.assertRaises((b.Failure,OSError)):b.task_backup(direct,task)
                    finally:dest.chmod(0o755)
                    self.assertEqual({x['id'] for x in b.rff_list(direct,'nas:rff')},{first,second})
                    third=b.task_backup(direct,task)
                    self.assertEqual({x['id'] for x in b.rff_list(direct,'nas:rff')},{second,third})
                    self.assertFalse((dest/first).exists())
                    # Reattach from another server-side engine without ownership of old archives.
                    fresh=b.Engine(root/'fresh-rff');fresh.restic=None
                    b.profile_add_rpc(fresh,dict(ds,initialize=False))
                    self.assertEqual({x['id'] for x in b.rff_list(fresh,'nas:rff')},{second,third})
                    import io
                    output=io.BytesIO();b.rff_download(fresh,third,output,'nas:rff')
                    self.assertEqual(output.getvalue(),(dest/third/'archive.rff').read_bytes())
                    result=b.rff_import(fresh,io.BytesIO(output.getvalue()),None,'server')
                    self.assertEqual(result['snapshot']['type'],'server-direct-backup-v1')
                    # No credentials are returned and wrong pin cannot create a profile.
                    with self.assertRaisesRegex(b.Failure,'SFTP_HOST_KEY_CHANGED'):
                        b.profile_add_rpc(e,dict(spec,id='wrong',repository=str(home/'Wrong'),credentials=dict(cred,fingerprint='SHA256:'+'Z'*43)))
                    self.assertFalse((home/'Wrong').exists())
                    with self.assertRaises(b.Failure):
                        b.profile_add_rpc(e,dict(spec,id='wrongpass',repository=str(home/'WrongPass'),credentials=dict(cred,secret='wrong-password')))
                    self.assertFalse((home/'WrongPass').exists())

            except BaseException:
                # Only isolated fixture logs, never user credentials or private keys.
                if (root/'sshd.log').is_file():
                    print('=== ISOLATED SSHD FAILURE LOG (last 160 lines) ===',file=sys.stderr,flush=True)
                    print('\n'.join((root/'sshd.log').read_text(errors='replace').splitlines()[-160:]),file=sys.stderr,flush=True)
                raise
            finally:
                if proc is not None:proc.terminate();proc.wait(timeout=10)
                if created:subprocess.run(['userdel',user],check=True)

if __name__=='__main__':unittest.main()
