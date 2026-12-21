package libvirtbackend

// The guest agent runs this fixed, read-only check. libvirt stream state and
// terminal text cannot distinguish an idle login prompt from an old shell.
const serialIdleScript = `
import os
import stat
import subprocess
from pathlib import Path

tty = Path('/dev/ttyS0').stat()
if os.geteuid() != 0 or not stat.S_ISCHR(tty.st_mode):
    raise SystemExit(1)

def getty_pid():
    result = subprocess.run(
        ['/usr/bin/systemctl', 'show', '--property=MainPID', '--value',
         'serial-getty@ttyS0.service'],
        capture_output=True, text=True, check=True, timeout=2,
    )
    return int(result.stdout)

def holds_tty(proc):
    for fd in (proc / 'fd').iterdir():
        try:
            entry = fd.stat()
        except FileNotFoundError:
            continue
        if stat.S_ISCHR(entry.st_mode) and entry.st_rdev == tty.st_rdev:
            return True
    return False

def classify(main):
    getty = None
    for proc in Path('/proc').iterdir():
        if not proc.name.isdecimal():
            continue
        pid = int(proc.name)
        try:
            fields = (proc / 'stat').read_bytes().rsplit(b')', 1)[1].split()
            controlling = int(fields[4]) == tty.st_rdev
            if not controlling and not holds_tty(proc):
                continue
            if pid != main:
                return 'busy-controlling' if controlling else 'busy-fd'
            if (proc.stat().st_uid != 0 or str((proc / 'exe').readlink()) not in
                    ('/sbin/agetty', '/usr/sbin/agetty')):
                return 'busy-main'
            getty = (pid, fields[19])
        except (FileNotFoundError, ProcessLookupError):
            continue
    return getty

main = getty_pid()
first = classify(main)
if isinstance(first, str):
    print(first)
elif first is not None and first == classify(main) and getty_pid() == main:
    print('idle')
else:
    print('unknown')
`
