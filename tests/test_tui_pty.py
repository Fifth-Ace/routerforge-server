"""Exercise the actual RFS menu in a Linux PTY, with all actions stubbed."""
import errno, fcntl, os, pty, select, signal, struct, termios, time, unittest
from pathlib import Path
UI=Path(__file__).resolve().parents[1]/'ui.sh'
ROOT_PROMPT='Выбор [0 / Enter — выход]: '
BACK_PROMPT='Выбор [0 / Enter — назад]: '
CLEAR=b'\x1b[0m\x1b[H\x1b[2J\x1b[H'
HARNESS=r'''
set -Eeuo pipefail
export NO_COLOR=1 TERM=xterm RFS_LANG=ru LC_ALL=C.UTF-8
VERSION=1.1.0; APP_DIR=/nonexistent
rfs_t(){ printf '%s' "$1"; }
source "$1"
rfs_update_probe(){ RFS_UPDATE_STATE=available; RFS_UPDATE_REMOTE_SHA=1234567890abcdef1234567890abcdef12345678; RFS_UPDATE_REMOTE_VERSION=1.1.0; }
rfs_update_status_text(){ printf 'Установлена: 1.1.0 (aaaaaaaaaaaa)  →  Доступна: 1.1.0 (1234567890ab)  [ОБНОВЛЕНИЕ]'; }
rfs_pause(){ :; }
info(){ printf '%s\n' "$*"; }
self_update(){ printf 'MOCK_UPDATE\n'; return 1; }
status(){ printf 'MOCK_STATUS_START\n'; sleep 2; printf 'MOCK_STATUS_END\n'; }
backup_menu(){ printf 'MOCK_BACKUP\n'; }
proxy_menu(){ printf 'MOCK_PROXY\n'; }
rfs_menu
printf 'CLEAN_EXIT\n'
'''
# Exercise actual manager.sh submenu functions without touching systemd, tokens,
# installed programs, firewall or real configuration.
OPERATIONAL=r'''
set -Eeuo pipefail
export TERM=xterm RFS_LANG=ru LC_ALL=C.UTF-8
unset NO_COLOR
source "$2/manager.sh"
RFS_MON=off; RFS_MAN=off; RFS_FULL=off; RFS_HTTPS=off
root(){ :; }
systemctl(){
 local state
 if [[ "$2" == routerforge-monitor.service ]]; then state=$RFS_MON; else state=$RFS_MAN; fi
 if [[ "$state" == on ]]; then printf 'active\n'; else printf 'inactive\n'; return 3; fi
}
monitor(){
 printf 'MOCK_MONITOR %s\n' "$*"
 case "$1" in enable) RFS_MON=on;; disable) RFS_MON=off;; token) printf 'MOCK_ONE_TIME_TOKEN\n';; esac
}
management(){
 case "$1" in
 status) if [[ "$RFS_FULL" == on ]]; then printf 'FULL ACCESS: enabled\n'; else printf 'FULL ACCESS: disabled\n'; fi;;
 enable) RFS_MAN=on; printf 'MOCK_MANAGEMENT_ENABLE\n';;
 disable) RFS_MAN=off; RFS_FULL=off; printf 'MOCK_MANAGEMENT_DISABLE\n';;
 full-enable) RFS_FULL=on; printf 'MOCK_FULL_ENABLE\n';;
 full-disable) RFS_FULL=off; printf 'MOCK_FULL_DISABLE\n';;
 rotate) printf 'MOCK_ROTATE_FAILED\n'; return 7;;
 esac
}
https_api(){
 case "$1" in
 status) if [[ "$RFS_HTTPS" == on ]]; then printf 'HTTPS API: ON\nURL: https://fixture.example:2233\n'; else printf 'HTTPS API: OFF\n'; fi;;
 enable) RFS_HTTPS=on; printf 'MOCK_HTTPS_ENABLE\n';;
 disable) RFS_HTTPS=off; printf 'MOCK_HTTPS_DISABLE\n';;
 settings) printf 'MOCK_HTTPS_SETTINGS\n';;
 esac
}
backup(){ printf 'MOCK_BACKUP %s\n' "$*"; }
proxy(){ printf 'MOCK_PROXY %s\n' "$*"; }
swap(){ printf 'MOCK_SWAP %s\n' "$*"; }
python3(){
 if [[ "$1" == -B && "$2" == "$APP_DIR/migration.py" ]]; then
   printf 'MOCK_MIGRATION %s %s %s\n' "$3" "$4" "$5"
 else command python3 "$@"; fi
}
rfs_update_probe(){ RFS_UPDATE_STATE=current; RFS_UPDATE_REMOTE_SHA=1234567890abcdef1234567890abcdef12345678; RFS_UPDATE_REMOTE_VERSION=1.1.0; }
rfs_update_status_text(){ printf 'Версия актуальна'; }
rfs_menu
printf 'CLEAN_EXIT\n'
'''
CONTINUE_PROMPT='Enter — продолжить в этом меню...'
class TUI(unittest.TestCase):
    def setUp(self):
        self.fixture=None
        if self._testMethodName.startswith('test_operational_'):
            import tempfile, shutil
            self.fixture=tempfile.TemporaryDirectory(prefix='rfs-tui-')
            root=Path(self.fixture.name)
            for name in ('ui.sh','locale.sh'):shutil.copyfile(UI.parent/name,root/name)
            src=(UI.parent/'manager.sh').read_text(encoding='utf-8')
            assert src.rstrip().endswith('main "$@"')
            src=src.rstrip().removesuffix('main "$@"')
            src=src.replace('APP_DIR=/opt/routerforge-server','APP_DIR="'+str(root)+'"',1)
            src=src.replace('STATE_DIR=/var/lib/routerforge-server','STATE_DIR="'+str(root/'state')+'"',1)
            (root/'manager.sh').write_text(src,encoding='utf-8')
            report=root/'state/reports/sample';report.mkdir(parents=True)
            (report/'summary.txt').write_text('MOCK_REPORT_CONTENT\n',encoding='utf-8')
        self.pid,self.fd=pty.fork();self.buf=b''
        if self.pid==0:
            if self.fixture:
                os.execlp('bash','bash','-c',OPERATIONAL,'fixture',str(UI),self.fixture.name)
            harness=HARNESS
            if self._testMethodName=='test_buffered_banner_color':
                harness=harness.replace('export NO_COLOR=1 TERM=xterm','unset NO_COLOR\nexport TERM=xterm',1)
            os.execlp('bash','bash','-c',harness,'fixture',str(UI))
        self.resize(40,132);self.initial=self.wait_for(ROOT_PROMPT)
    def tearDown(self):
        try:os.kill(self.pid,signal.SIGTERM)
        except ProcessLookupError:pass
        try:os.close(self.fd)
        except OSError:pass
        try:os.waitpid(self.pid,0)
        except ChildProcessError:pass
        if self.fixture:self.fixture.cleanup()
    def resize(self,r,c):fcntl.ioctl(self.fd,termios.TIOCSWINSZ,struct.pack('HHHH',r,c,0,0))
    def send(self,s):os.write(self.fd,s.encode())
    def wait_for(self,text,timeout=10):
        target=text.encode();end=time.monotonic()+timeout
        while target not in self.buf:
            left=end-time.monotonic()
            if left<=0: self.fail(f'Missing {text!r}; tail={self.buf[-1000:]!r}')
            if select.select([self.fd],[],[],left)[0]:
                try:data=os.read(self.fd,65536)
                except OSError as e:
                    if e.errno==errno.EIO:self.fail(f'PTY exited; tail={self.buf[-1000:]!r}')
                    raise
                self.buf+=data
        pos=self.buf.index(target)+len(target);previous=self.buf[:pos];self.buf=self.buf[pos:];return previous
    def frame(self,prompt=BACK_PROMPT,timeout=10):
        data=self.wait_for(prompt,timeout)
        self.assertIn(CLEAR,data,'every frame must clear the full screen before rendering')
        return data.rsplit(CLEAR,1)[-1]
    def submenu(self):
        return self.wait_for(BACK_PROMPT)
    def action(self,number,marker):
        self.send(str(number)+'\n');self.wait_for(marker)
        self.wait_for(CONTINUE_PROMPT);self.send('\n');return self.submenu()
    def assert_toggle(self,data,number,label,enabled):
        state='Включено' if enabled else 'Выключено'
        color=b'\x1b[32m' if enabled else b'\x1b[90m'
        self.assertIn(color+f' [{number}] {label} — {state}'.encode()+b'\x1b[0m',data)
    def test_operational_migration_submenu(self):
        import re
        self.send('5\n')
        data=self.submenu()
        self.assertIn(b'\x1b[36m'+'Миграция сервера'.encode()+b'\x1b[0m',data)
        rows=[line for line in data.splitlines() if line.startswith(b'\x1b[32m [')]
        self.assertEqual(len(rows),6)
        for key,row in zip('123450',rows):
            self.assertEqual(re.findall(rb'\[(\d)\]',row),[key.encode()])
        self.assertIn('без остановки назначения'.encode(),rows[4])
        for number in range(1,6):
            self.action(number,f'MOCK_MIGRATION ru --action {number}')
        self.send('\n');self.frame(ROOT_PROMPT)
        self.resize(20,40)
        self.wait_for('RFS> ')
        self.send('5\n')
        data=self.submenu()
        narrow=[line for line in data.splitlines() if line.startswith(b'\x1b[32m [')]
        self.assertEqual(len(narrow),6)
        for line in narrow:
            self.assertLess(len(re.sub(r'\x1b\[\d+m','',line.decode())),40)
        self.send('0\n');self.frame('RFS> ');self.send('0\n');self.wait_for('CLEAN_EXIT')

    def test_operational_swap_submenu(self):
        self.send('1\n');self.frame()
        self.send('4\n');data=self.submenu()
        self.assertIn('Управление SWAP'.encode(),data)
        self.action(1,'MOCK_SWAP status --human ru')
        self.send('2\n')
        self.wait_for('Размер в ГиБ')
        self.send('4\n')
        self.wait_for('MOCK_SWAP size 4')
        self.wait_for(CONTINUE_PROMPT);self.send('\n');self.submenu()
        self.send('0\n');self.frame()
        self.send('0\n');self.frame(ROOT_PROMPT)
        self.send('0\n');self.wait_for('CLEAN_EXIT')

    def test_operational_api_toggles_and_token_pause(self):
        self.send('3\n');self.frame();self.send('1\n');data=self.submenu()
        for number,label in [(1,'Мониторинг'),(3,'Управление через API'),(5,'Полный доступ'),(6,'Внешний HTTPS API')]:self.assert_toggle(data,number,label,False)
        self.assertNotIn(b'\nactive\r\n',data)
        data=self.action(1,'MOCK_MONITOR enable');self.assert_toggle(data,1,'Мониторинг',True)
        data=self.action(2,'MOCK_ONE_TIME_TOKEN');self.assert_toggle(data,1,'Мониторинг',True)
        data=self.action(3,'MOCK_MANAGEMENT_ENABLE');self.assert_toggle(data,3,'Управление через API',True)
        data=self.action(6,'MOCK_HTTPS_ENABLE');self.assert_toggle(data,6,'Внешний HTTPS API',True)
        self.assertIn(b'https://fixture.example:2233',data)
        data=self.action(6,'MOCK_HTTPS_DISABLE');self.assert_toggle(data,6,'Внешний HTTPS API',False)
        self.send('5\n');self.wait_for('[Y/n]: ');self.send('n\n');data=self.submenu();self.assert_toggle(data,5,'Полный доступ',False)
        self.send('5\n');self.wait_for('[Y/n]: ');self.send('y\n');self.wait_for('MOCK_FULL_ENABLE');self.wait_for(CONTINUE_PROMPT);self.send('\n');data=self.submenu();self.assert_toggle(data,5,'Полный доступ',True)
        data=self.action(4,'STATE: FAIL / RC=7');self.assert_toggle(data,3,'Управление через API',True)
        data=self.action(5,'MOCK_FULL_DISABLE');self.assert_toggle(data,5,'Полный доступ',False)
        data=self.action(3,'MOCK_MANAGEMENT_DISABLE');self.assert_toggle(data,3,'Управление через API',False)
        data=self.action(1,'MOCK_MONITOR disable');self.assert_toggle(data,1,'Мониторинг',False)
        self.send('0\n');data=self.frame();self.assertIn('Доступ и безопасность'.encode(),data)
        self.send('0\n');self.frame(ROOT_PROMPT);self.send('0\n');self.wait_for('CLEAN_EXIT')
    def test_operational_backup_proxy_reports_and_language(self):
        self.send('6\n');self.submenu()
        data=self.action(2,'MOCK_BACKUP status');self.assertIn('Резервное копирование'.encode(),data)
        data=self.action(3,'MOCK_BACKUP profiles');self.assertIn('Хранилища'.encode(),data)
        self.send('0\n');self.frame(ROOT_PROMPT);self.send('4\n');self.frame();self.send('3\n');self.submenu()
        data=self.action(1,'MOCK_PROXY inventory');self.assertIn('Reverse Proxy Manager'.encode(),data)
        self.send('0\n');self.frame();self.send('0\n');self.frame(ROOT_PROMPT)
        self.send('2\n');self.frame();self.send('8\n');self.submenu()
        data=self.action(1,'MOCK_REPORT_CONTENT');self.assertIn(b'sample',data)
        self.send('0\n');self.frame();self.send('0\n');self.frame(ROOT_PROMPT)
        self.send('7\n');self.frame();self.send('1\n');self.submenu()
        self.send('1\n');data=self.submenu();self.assertIn(b'\x1b[32m [1] '+ 'Русский'.encode(),data)
        self.send('0\n');self.frame();self.send('0\n');self.frame(ROOT_PROMPT);self.send('0\n');self.wait_for('CLEAN_EXIT')
    def test_apt_failure_never_reports_pass(self):
        import subprocess
        script=r'''
set -Eeuo pipefail
source <(sed '$d' "$1")
root(){ :; }; ubuntu(){ :; }; confirm(){ :; }
apt-get(){ printf 'MOCK_APT %s\n' "$*"; return 42; }
rc=0; updates || rc=$?
printf 'UPDATE_RC=%s\n' "$rc"
apt-get(){ printf 'MOCK_APT %s\n' "$*"; if [[ "$1" == update ]]; then return 0; else return 42; fi; }
rc=0; updates || rc=$?
printf 'UPGRADE_RC=%s\n' "$rc"
apt-get(){ :; }; updates
'''
        data=subprocess.check_output(['bash','-c',script,'fixture',str(UI.parent/'manager.sh')]).decode()
        self.assertIn('UPDATE_RC=1',data)
        self.assertIn('UPGRADE_RC=1',data)
        self.assertEqual(data.count('APT: PASS'),1)
        self.assertGreater(data.index('APT: PASS'),data.index('UPGRADE_RC=1'))
    def test_buffered_banner_color(self):
        frame=self.initial.rsplit(CLEAR,1)[-1]
        for color in (b'\x1b[1;96m',b'\x1b[96m',b'\x1b[36m',b'\x1b[90m'):
            self.assertIn(color,frame)
        self.send('2\n');frame=self.frame()
        self.assertIn(b'\x1b[1;96m',frame)
        self.send('0\n');frame=self.frame(ROOT_PROMPT)
        self.assertIn(b'\x1b[1;96m',frame)
        self.send('0\n');self.wait_for('CLEAN_EXIT')

    def test_operational_one_confirmation_full_access(self):
        self.send('3\n');data=self.frame()
        self.assertIn('Включить полный доступ'.encode(),data)
        self.send('3\n');self.wait_for('[Y/n]: ');self.send('y\n')
        data=self.wait_for('MOCK_FULL_ENABLE')
        self.assertIn(b'MOCK_MONITOR enable',data)
        self.assertIn(b'MOCK_MANAGEMENT_ENABLE',data)
        self.assertNotIn(b'[Y/n]',data)
        self.send('\n');self.frame()
        self.send('3\n');self.wait_for('MOCK_FULL_DISABLE')
        self.send('\n');self.frame()
        self.send('0\n');self.frame(ROOT_PROMPT);self.send('0\n');self.wait_for('CLEAN_EXIT')
    def test_resize_preserves_choice_and_exit(self):
        self.send('7\n');self.frame();self.send('3');time.sleep(.12);self.resize(18,60)
        self.wait_for(BACK_PROMPT+'3')
        self.send('\n');self.wait_for('MOCK_UPDATE');self.frame();self.send('0\n');self.frame(ROOT_PROMPT)
        self.resize(12,40);self.frame('RFS> ')
        self.send('2\n');data=self.frame('RFS> ');self.assertIn('[1] Интерфейсы и маршруты'.encode(),data)
        self.send('0\n');self.frame('RFS> ');self.send('6\n');self.wait_for('MOCK_BACKUP');self.frame('RFS> ')
        self.send('2\n');self.frame('RFS> ')
        self.send('0\n');self.frame('RFS> ')
        self.send('\n');data=self.wait_for('CLEAN_EXIT');self.assertIn(b'\x1b[?1049l',data)
    def test_idle_repaint_and_no_redraw_during_action(self):
        self.frame(ROOT_PROMPT,timeout=9)
        self.send('1\n');self.frame()
        self.send('1\n');self.wait_for('MOCK_STATUS_START');self.resize(20,60)
        data=self.wait_for('MOCK_STATUS_END');self.assertNotIn(b'\x1b[H',data)
        self.frame()
        self.send('\n');self.frame(ROOT_PROMPT)
        self.send('\n');self.wait_for('CLEAN_EXIT')
    def test_main_numbers_and_mapping_are_stable(self):
        self.resize(20,70);data=self.frame(ROOT_PROMPT)
        for number in range(1,8):self.assertIn(f'[{number}]'.encode(),data)
        self.assertNotIn(b'[S]',data);self.assertNotIn(b'[31]',data)
        self.send('b\n');self.frame(ROOT_PROMPT)
        self.send('2\n');data=self.frame();self.assertIn('[1] Интерфейсы и маршруты'.encode(),data)
        self.resize(40,132);data=self.frame();self.assertIn('[2] Управление портами'.encode(),data)
        self.send('0\n');self.frame(ROOT_PROMPT);self.send('4\n');self.frame();self.send('3\n');self.wait_for('MOCK_PROXY');self.frame()
        self.send('0\n');self.frame(ROOT_PROMPT)
        self.send('0\n');self.wait_for('CLEAN_EXIT')
    def test_all_sections_restart_at_one_and_share_header(self):
        import re
        expected=[5,9,3,7,4]
        names=['Система и диагностика','Сеть и Firewall','Доступ и безопасность','Приложения и службы','RouterForge Server']
        self.assertIn(CLEAR,self.initial)
        initial=self.initial.rsplit(CLEAR,1)[-1]
        header=initial.split('Главное меню'.encode(),1)[0]
        self.assertIn('RouterForge Server'.encode(),header)
        self.assertIn('████'.encode(),header)
        self.assertNotIn(b'\x1b[1;96m',header,'NO_COLOR must be honored')
        for page,count in enumerate(expected,1):
            self.send(f'{7 if page==5 else page}\n');data=self.frame()
            self.assertTrue(data.startswith(header),'header changed between pages')
            body=data[len(header):]
            self.assertTrue(body.startswith(names[page-1].encode()))
            self.assertEqual([int(x) for x in re.findall(rb'\[([0-9]+)\] ',body)],list(range(1,count+1))+[0])
            self.send('\n');root=self.frame(ROOT_PROMPT);self.assertTrue(root.startswith(header))
        self.send('7\n');self.frame();self.send('3\n');self.wait_for('MOCK_UPDATE');self.frame();self.send('0\n');self.frame(ROOT_PROMPT)
        self.send('\n');self.wait_for('CLEAN_EXIT')
    def test_full_frame_overwrites_old_glyphs_after_resize(self):
        # Seed old logo glyphs. Overwrite alone would leave them to the right.
        import re
        self.send('3\n');self.frame()
        self.resize(20,70);data=self.wait_for(BACK_PROMPT)
        screen=[['█']*70 for _ in range(20)];row=col=0
        for token in re.split(r'(\x1b\[[0-9;?]*[A-Za-z])',data.decode('utf-8')):
            if token=='\x1b[2J':screen=[[' ']*70 for _ in range(20)]
            elif token=='\x1b[H':row=col=0
            elif token.startswith('\x1b['):continue
            else:
                for c in token:
                    if c=='\r':col=0
                    elif c=='\n':row=min(19,row+1)
                    elif ord(c)>=32:
                        if col>=70:row=min(19,row+1);col=0
                        screen[row][col]=c;col+=1
        self.assertFalse(any('█' in line for line in screen),'old logo pixels remain')
        self.assertIn('RouterForge Server',''.join(screen[0]))
        self.assertIn('Доступ и безопасность','\n'.join(''.join(line) for line in screen))
        self.send('\n');self.frame(ROOT_PROMPT)
        self.send('\n');self.wait_for('CLEAN_EXIT')

    def test_update_status_and_single_column_at_all_widths(self):
        import re
        for rows,cols,prompt in [(40,132,ROOT_PROMPT),(30,80,ROOT_PROMPT),(20,60,ROOT_PROMPT),(12,132,ROOT_PROMPT),(12,40,'RFS> ')]:
            self.resize(rows,cols);data=self.frame(prompt).decode()
            self.assertIn('1234567890ab',data)
            self.assertTrue('ОБНОВЛЕНИЕ' in data or 'Обновление' in data or 'Доступно обновление' in data)
            numbered=[line for line in data.splitlines() if re.search(r'\[[0-9]+\] ',line)]
            self.assertEqual([int(re.search(r'\[([0-9]+)\] ',line)[1]) for line in numbered],list(range(1,8))+[0])
            self.assertIn('Миграция сервера',numbered[4])
            self.assertIn('Резервное копирование',numbered[5])
            self.assertTrue(all(len(line.rstrip('\r'))<=cols for line in numbered))
            if cols>=80:self.assertIn('(VPS, Ubuntu, APT, SWAP)',data)
        self.send('\n');self.wait_for('CLEAN_EXIT')
    def test_status_variants_and_hint_color(self):
        import subprocess
        script=r'''
set -euo pipefail
export NO_COLOR=1 LC_ALL=C.UTF-8
source "$1"
rfs_t(){ printf '%s' "$1"; }
rfs_update_status_text(){ printf '%080d' 0; }
RFS_UPDATE_STATE=available;RFS_UPDATE_REMOTE_SHA=1234567890abcdef1234567890abcdef12345678;RFS_UPDATE_REMOTE_VERSION=unknown
rfs_update_display 40
RFS_UPDATE_STATE=current; rfs_update_display 40
RFS_UPDATE_STATE=unavailable; rfs_update_display 40
RFS_RESET=$'\033[0m';RFS_GREEN=$'\033[32m';rfs_menu_cell '1|Меню|описание' 40;printf '\n'
'''
        data=subprocess.check_output(['bash','-c',script,'fixture',str(UI)]).decode()
        self.assertIn('Доступно обновление: 1234567890ab',data)
        self.assertIn('Версия актуальна',data)
        self.assertIn('Проверка обновлений недоступна',data)
        self.assertIn('\x1b[90m (описание)\x1b[0m',data)

if __name__=='__main__':unittest.main()
