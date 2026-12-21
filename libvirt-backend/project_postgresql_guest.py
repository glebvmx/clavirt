"""Fixed QGA program for an owner-provisioned PostgreSQL 17 service."""
from contextlib import suppress
import fcntl
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import time

MOUNT = Path('/srv/clavirt-postgresql')
DATA = MOUNT / 'data'
BIN = Path('/usr/lib/postgresql/17/bin')
UNIT = 'clavirt-postgresql.service'
UNIT_FILE = Path('/usr/local/lib/systemd/system') / UNIT
MASK = Path('/etc/systemd/system') / UNIT
SOCKET = '/run/clavirt-postgresql'
CREDENTIAL = Path('/etc/clavirt/postgresql/credential-ref')
HBA = DATA / 'pg_hba.conf'
EXEC_START = f'{BIN}/postgres -D {DATA} -c unix_socket_directories={SOCKET}'
DROP_IN = Path('/etc/systemd/system') / (UNIT + '.d') / '90-clavirt-wal-fence.conf'


def run(*args, timeout=8, check=True):
    return subprocess.run(args, check=check, timeout=timeout, text=True, capture_output=True,
                          env={'PATH': '/usr/bin:/usr/sbin', 'LC_ALL': 'C'})


def postgres(*args):
    return run('/usr/sbin/runuser', '-u', 'postgres', '--', str(BIN / args[0]), *args[1:], timeout=17).stdout

def sql(query):
    return postgres('psql', '-X', '-w', '-h', SOCKET, '-d', 'postgres', '-Atq',
                    '-v', 'ON_ERROR_STOP=1', '-c', query)


def authority(expected):
    assert set(expected) in ({'mode', 'system_identifier', 'credential_ref'},
                             {'mode', 'system_identifier', 'credential_ref', 'operation_id'},
                             {'mode', 'system_identifier', 'credential_ref', 'cluster_id'})
    assert re.fullmatch(r'[1-9][0-9]{0,19}', expected['system_identifier'])
    assert re.fullmatch(r'[a-z][a-z0-9]*(?:-[a-z0-9]+)*', expected['credential_ref'])
    assert MOUNT.is_mount() and DATA.resolve(strict=True) == DATA and DATA.is_dir()
    assert (DATA / 'PG_VERSION').read_text().strip() == '17'
    for path in (UNIT_FILE, CREDENTIAL):
        info = path.lstat()
        assert stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_mode & 0o022 == 0
        assert path.resolve(strict=True) == path and info.st_size < 4096
    assert CREDENTIAL.read_text().strip() == expected['credential_ref']
    assert 'ExecStart=' + EXEC_START in UNIT_FILE.read_text().splitlines()
    raw = run(str(BIN / 'pg_controldata'), str(DATA)).stdout
    ids = re.findall(r'^Database system identifier:\s*([0-9]+)$', raw, re.MULTILINE)
    assert ids == [expected['system_identifier']]


def observation():
    state = run('/usr/bin/systemctl', 'show', '-p', 'ActiveState', '--value', UNIT).stdout.strip()
    pid_file = DATA / 'postmaster.pid'
    masked = MASK.is_symlink() and os.readlink(MASK) == '/dev/null'
    if state in ('inactive', 'failed'):
        assert not os.path.lexists(pid_file)
        return {'role': 'fenced' if masked else 'stopped'}
    assert state == 'active' and not masked and pid_file.is_file() and not pid_file.is_symlink()
    query = """SELECT json_build_object(
        'role', CASE WHEN pg_is_in_recovery() THEN 'standby' ELSE 'primary' END,
        'lsn', CASE WHEN pg_is_in_recovery() THEN pg_last_wal_replay_lsn() ELSE pg_current_wal_flush_lsn() END,
        'upstream', (SELECT sender_host FROM pg_stat_wal_receiver WHERE status='streaming' AND sender_port=5432),
        'timeline', CASE WHEN pg_is_in_recovery()
            THEN (SELECT received_tli FROM pg_stat_wal_receiver WHERE status='streaming')
            ELSE ('x' || left(pg_walfile_name(pg_current_wal_lsn()), 8))::bit(32)::bigint END,
        'hba_file', current_setting('hba_file'),
        'system_identifier', (SELECT system_identifier::text FROM pg_control_system())
    )"""
    return json.loads(sql(query))


def backup_status(cluster, system_id):
    assert re.fullmatch(r'pg-[0-9a-f]{32}', cluster)
    config = Path('/etc/clavirt/postgresql/backup/pgbackrest.conf')
    if not config.is_file() or config.resolve() != config:
        return None
    try:
        output = run('/usr/sbin/runuser', '-u', 'postgres', '--', '/usr/bin/pgbackrest',
                     f'--config={config}', f'--stanza={cluster}', '--output=json', 'info', timeout=3).stdout
        stanza, = json.loads(output)
        if stanza['name'] != cluster or stanza['status']['code'] != 0:
            return None
        repo, = stanza['repo']
        database = stanza['db'][-1]
        if repo['status']['code'] != 0 or str(database['system-id']) != system_id:
            return None
        backups = [entry for entry in stanza['backup']
                   if entry['database']['id'] == database['id'] and entry.get('error') is False]
        backup = max(backups, key=lambda entry: entry['timestamp']['stop'])
        last_backup = backup['timestamp']['stop']
        if type(last_backup) is not int or not 0 < last_backup <= int(time.time()):
            return None
        result = {'last_backup_at': last_backup}
        annotations = backup.get('annotation') or {}
        operation_id = annotations.get('clavirt-operation', annotations.get('clavirt-intent'))
        if isinstance(operation_id, str) and re.fullmatch(r'(?:op-[1-9][0-9]{0,19}|pgreq-[0-9a-f]{32})', operation_id):
            result['operation_id'] = operation_id
        for archive in stanza['archive']:
            if archive['database']['id'] != database['id']:
                continue
            first, last = archive['min'], archive['max']
            if all(isinstance(segment, str) and re.fullmatch(r'[0-9A-F]{24}', segment)
                   for segment in (first, last)) and first <= last:
                result.update(first_wal=first, last_wal=last)
                break
        window = config.with_name('pitr-window.json')
        if result.get('last_wal'):
            with suppress(OSError, KeyError, TypeError, ValueError):
                meta = window.lstat()
                if stat.S_ISREG(meta.st_mode) and meta.st_uid == 0 and meta.st_mode & 0o022 == 0 and meta.st_size < 4096:
                    proof = json.loads(window.read_text())
                    start, end = proof['from'], proof['through']
                    if (proof['cluster'] == cluster and proof['system_identifier'] == system_id and
                            proof['full_backup'] == backup['label'] and type(start) is type(end) is int and
                            last_backup + 1 == start < end <= int(time.time()) and
                            result['first_wal'] <= proof['wal'] <= result['last_wal']):
                        result.update(pitr_from=start, pitr_through=end)
        return result
    except (subprocess.SubprocessError, OSError, KeyError, IndexError, TypeError, ValueError):
        return None


def install_once(path, contents):
    path.parent.mkdir(mode=0o755, exist_ok=True)
    assert path.parent.resolve(strict=True) == path.parent
    assert path.parent.stat().st_uid == 0 and path.parent.stat().st_mode & 0o022 == 0
    with tempfile.NamedTemporaryFile(mode='w', dir=path.parent) as staged:
        staged.write(contents)
        staged.flush()
        os.fchmod(staged.fileno(), 0o644)
        os.fsync(staged.fileno())
        with suppress(FileExistsError):
            os.link(staged.name, path)
    info = path.lstat()
    assert stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_mode & 0o022 == 0
    assert path.read_text() == contents
    for folder in (path.parent, path.parent.parent):
        fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def quiesce(operation_id, before):
    assert re.fullmatch(r'op-[1-9][0-9]{0,19}', operation_id)
    prefix = CREDENTIAL.parent / (operation_id + '-pg_hba.conf')
    if before['role'] == 'primary':
        assert before['hba_file'] in (str(HBA), str(prefix))
    else:
        assert before['role'] == 'stopped' and DROP_IN.is_file() and prefix.is_file()
    # The fast restart drains old sessions and loads the persistent gate at
    # startup. Physical replication still falls through to the original rules.
    supported = """SELECT current_setting('fsync') = 'on'
        AND current_setting('shared_preload_libraries') = ''
        AND NOT EXISTS (SELECT FROM pg_subscription)
        AND NOT EXISTS (SELECT FROM pg_prepared_xacts)"""
    if before['role'] == 'primary':
        assert sql(supported).strip() == 't'
    install_once(prefix, 'local all postgres peer\nlocal all all reject\nhost all all all reject\n'
                 + f'include "{HBA}"\n')
    legacy_drop_in = f'[Service]\nSendSIGKILL=no\nExecStart=\nExecStart={EXEC_START} -c hba_file={prefix}\n'
    drop_in = legacy_drop_in.replace('[Service]\n', '[Service]\nKillSignal=SIGINT\n', 1)
    # A pending intent can already own the original drop-in.
    if DROP_IN.is_file() and DROP_IN.read_text() == legacy_drop_in:
        drop_in = legacy_drop_in
    install_once(DROP_IN, drop_in)
    if before.get('hba_file') != str(prefix):
        run('/usr/bin/systemctl', 'daemon-reload')
        if before['role'] == 'primary':
            run('/usr/bin/systemctl', 'stop', UNIT, timeout=17)
        control = run(str(BIN / 'pg_controldata'), str(DATA)).stdout
        assert re.findall(r'^Database cluster state:\s*(.*)$', control, re.MULTILINE) == ['shut down']
        run('/usr/bin/systemctl', 'start', UNIT)
    until = time.monotonic() + 7
    while run(str(BIN / 'pg_isready'), '-q', '-h', SOCKET, '-t', '1', check=False).returncode:
        assert time.monotonic() < until
        time.sleep(0.2)
    assert sql(supported).strip() == 't'
    sql('CHECKPOINT')
    result = observation()
    assert result['role'] == 'primary' and result['hba_file'] == str(prefix)
    return result


def apply(request):
    authority(request)
    mode = request['mode']
    assert mode in ('observe', 'observe-console', 'quiesce', 'fence', 'promote', 'retire')
    before = observation()
    if mode in ('observe', 'observe-console'):
        result = before
        if mode == 'observe-console' and result['role'] == 'primary':
            result['backup'] = backup_status(request['cluster_id'], request['system_identifier'])
            result['writable_without_standby'] = sql(
                "SELECT current_setting('synchronous_standby_names') = '' "
                "AND NOT current_setting('default_transaction_read_only')::boolean"
            ).strip() == 't'
    elif mode == 'quiesce':
        result = quiesce(request['operation_id'], before)
    elif mode in ('fence', 'retire'):
        assert before['role'] in ('primary', 'stopped', 'fenced') or mode == 'retire' and before['role'] == 'standby'
        if before['role'] != 'fenced':
            run('/usr/bin/systemctl', 'mask', '--now', UNIT, timeout=17)
        result = observation()
        assert result['role'] == 'fenced'
    else:
        assert before['role'] in ('standby', 'primary')
        if before['role'] == 'standby':
            postgres('pg_ctl', 'promote', '-w', '-t', '12', '-D', str(DATA))
        result = observation()
        assert result['role'] == 'primary'
    if result['role'] in ('primary', 'standby'):
        assert result['system_identifier'] == request['system_identifier']
        assert re.fullmatch(r'[0-9A-F]{1,8}/[0-9A-F]{1,8}', result['lsn'] or '')
    return result


if __name__ == '__main__':
    request = json.loads(sys.stdin.buffer.read(4096))
    fd = os.open('/run/lock/clavirt-postgresql.lock', os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_RDWR, 0o600)
    with suppress(BrokenPipeError):
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            print(json.dumps(apply(request)))
        finally:
            os.close(fd)
