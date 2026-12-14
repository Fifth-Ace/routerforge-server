"""Exercise the actual RFS menu in a Linux PTY, with all actions stubbed."""
import errno, fcntl, os, pty, select, signal, struct, termios, time, unittest
from pathlib import Path
UI=Path(__file__).resolve().parents[1]/'ui.sh'
HARNESS=r'''
set -Eeuo pipefail
export NO_COLOR=1 TERM=xterm RFS_LANG=ru LC_ALL=C.UTF-8
VERSION=1.1.0; APP_DIR=/nonexistent
rfs_t(){ printf '%s' "$1"; }
source "$1"
rfs_update_probe(){ :; }
rfs_update_status_text(){ printf 'FIXTURE CURRENT'; }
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
        if self.pid==0:os.execlp('bash','bash','-c',HARNESS,'fixture',str(UI))
        self.resize(40,132);self.wait_for('Выбор [0 — назад/выход]: ')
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
    def test_resize_preserves_choice_and_exit(self):
        self.send('6\n');self.wait_for('[2] Обновить RFS');self.wait_for('Выбор [0 — назад/выход]: ')
        self.send('2');time.sleep(.12);self.resize(18,60)
        self.wait_for('Выбор [0 — назад/выход]: 2')
        self.send('\n');self.wait_for('MOCK_UPDATE');self.wait_for('Выбор [0 — назад/выход]: ')
        self.resize(12,40);self.wait_for('RFS> ')
        self.send('0\n');self.wait_for('[2] УПРАВЛЕНИЕ СЕРВЕРОМ');self.wait_for('RFS> ')
        self.send('2\n');self.wait_for('[1] Резервное копирование');self.wait_for('[2] Reverse Proxy Manager');self.wait_for('RFS> ')
        self.send('1\n');self.wait_for('MOCK_BACKUP');self.wait_for('RFS> ')
        self.send('0\n');self.wait_for('RFS> ')
        self.send('0\n');data=self.wait_for('CLEAN_EXIT');self.assertIn(b'\x1b[?1049l',data)
    def test_idle_repaint_and_no_redraw_during_action(self):
        data=self.wait_for('Выбор [0 — назад/выход]: ',timeout=9);self.assertIn(b'\x1b[H',data)
        self.send('1\n');self.wait_for('[1] Состояние VPS');self.wait_for('Выбор [0 — назад/выход]: ')
        self.send('1\n');self.wait_for('MOCK_STATUS_START');self.resize(20,60)
        data=self.wait_for('MOCK_STATUS_END');self.assertNotIn(b'\x1b[H',data)
        self.wait_for('Выбор [0 — назад/выход]: ')
        self.send('\n');data=self.wait_for('Выбор [0 — назад/выход]: ');self.assertIn(b'\x1b[H',data)
        self.send('0\n');self.wait_for('Выбор [0 — назад/выход]: ')
        self.send('0\n');self.wait_for('CLEAN_EXIT')
    def test_main_numbers_and_mapping_are_stable(self):
        self.resize(20,70)
        data=self.wait_for('Выбор [0 — назад/выход]: ')
        for number in range(1,8):self.assertIn(f'[{number}]'.encode(),data)
        self.assertNotIn(b'[S]',data);self.assertNotIn(b'[31]',data)
        self.send('b\n');self.wait_for('Выбор [0 — назад/выход]: ')
        self.send('2\n');self.wait_for('[1] Резервное копирование');self.wait_for('[2] Reverse Proxy Manager');self.wait_for('Выбор [0 — назад/выход]: ')
        self.resize(40,132);self.wait_for('[1] Резервное копирование');self.wait_for('[2] Reverse Proxy Manager');self.wait_for('Выбор [0 — назад/выход]: ')
        self.send('2\n');self.wait_for('MOCK_PROXY');self.wait_for('Выбор [0 — назад/выход]: ')
        self.send('0\n');self.wait_for('Выбор [0 — назад/выход]: ')
        self.send('0\n');self.wait_for('CLEAN_EXIT')
    def test_all_sections_restart_at_one(self):
        expected=[4,2,4,4,4,2,1]
        for page,count in enumerate(expected,1):
            self.send(f'{page}\n')
            data=self.wait_for('Выбор [0 — назад/выход]: ')
            import re
            self.assertEqual([int(x) for x in re.findall(rb'\[([0-9]+)\] ',data)],list(range(1,count+1))+[0])
            self.send('0\n');self.wait_for('Выбор [0 — назад/выход]: ')
        self.send('0\n');self.wait_for('CLEAN_EXIT')
if __name__=='__main__':unittest.main()
