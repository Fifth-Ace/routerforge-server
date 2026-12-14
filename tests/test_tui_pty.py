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
class TUI(unittest.TestCase):
    def setUp(self):
        self.pid,self.fd=pty.fork();self.buf=b''
        if self.pid==0:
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
    def test_buffered_banner_color(self):
        frame=self.initial.rsplit(CLEAR,1)[-1]
        for color in (b'\x1b[1;96m',b'\x1b[96m',b'\x1b[36m',b'\x1b[90m'):
            self.assertIn(color,frame)
        self.send('2\n');frame=self.frame()
        self.assertIn(b'\x1b[1;96m',frame)
        self.send('0\n');frame=self.frame(ROOT_PROMPT)
        self.assertIn(b'\x1b[1;96m',frame)
        self.send('0\n');self.wait_for('CLEAN_EXIT')
    def test_resize_preserves_choice_and_exit(self):
        self.send('7');time.sleep(.12);self.resize(18,60)
        self.wait_for(ROOT_PROMPT+'7')
        self.send('\n');self.wait_for('MOCK_UPDATE');self.frame(ROOT_PROMPT)
        self.resize(12,40);self.frame('RFS> ')
        self.send('2\n');data=self.frame('RFS> ');self.assertIn('[1] Резервное копирование'.encode(),data)
        self.send('1\n');self.wait_for('MOCK_BACKUP');self.frame('RFS> ')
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
        self.send('2\n');data=self.frame();self.assertIn('[1] Резервное копирование'.encode(),data)
        self.resize(40,132);data=self.frame();self.assertIn('[2] Reverse Proxy Manager'.encode(),data)
        self.send('2\n');self.wait_for('MOCK_PROXY');self.frame()
        self.send('0\n');self.frame(ROOT_PROMPT)
        self.send('0\n');self.wait_for('CLEAN_EXIT')
    def test_all_sections_restart_at_one_and_share_header(self):
        import re
        expected=[4,2,4,4,4,2]
        names=['Система и диагностика','Управление сервером','SSH и защита','Установка сервисов','Сканирование и отчёты','Настройки']
        self.assertIn(CLEAR,self.initial)
        initial=self.initial.rsplit(CLEAR,1)[-1]
        header=initial.split('Главное меню'.encode(),1)[0]
        self.assertIn('RouterForge Server'.encode(),header)
        self.assertIn('████'.encode(),header)
        self.assertNotIn(b'\x1b[1;96m',header,'NO_COLOR must be honored')
        for page,count in enumerate(expected,1):
            self.send(f'{page}\n');data=self.frame()
            self.assertTrue(data.startswith(header),'header changed between pages')
            body=data[len(header):]
            self.assertTrue(body.startswith(names[page-1].encode()))
            self.assertEqual([int(x) for x in re.findall(rb'\[([0-9]+)\] ',body)],list(range(1,count+1))+[0])
            self.send('\n');root=self.frame(ROOT_PROMPT);self.assertTrue(root.startswith(header))
        self.send('7\n');self.wait_for('MOCK_UPDATE');self.frame(ROOT_PROMPT)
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
        self.assertIn('SSH и защита','\n'.join(''.join(line) for line in screen))
        self.send('\n');self.frame(ROOT_PROMPT)
        self.send('\n');self.wait_for('CLEAN_EXIT')

    def test_update_status_and_single_column_at_all_widths(self):
        import re
        for rows,cols,prompt in [(40,132,ROOT_PROMPT),(30,80,ROOT_PROMPT),(20,60,ROOT_PROMPT),(12,132,ROOT_PROMPT),(12,40,'RFS> ')]:
            self.resize(rows,cols);data=self.frame(prompt).decode()
            self.assertIn('1234567890ab',data)
            self.assertTrue('ОБНОВЛЕНИЕ' in data or 'Обновление' in data or 'Доступно обновление' in data)
            numbered=[line for line in data.splitlines() if re.search(r'\[[0-9]+\] ',line)]
            self.assertEqual(len(numbered),8)
            self.assertEqual([int(re.search(r'\[([0-9]+)\] ',line)[1]) for line in numbered],list(range(1,8))+[0])
            self.assertTrue(all(len(line.rstrip('\r'))<=cols for line in numbered))
            if cols>=80:self.assertIn('(VPS, Ubuntu, APT, мониторинг)',data)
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
