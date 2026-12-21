"""Fixed guest bootstrap operations for server-owned PostgreSQL members."""

import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import stat
import subprocess
import sys
import tempfile
import time
from uuid import UUID


MOUNT = Path('/srv/clavirt-postgresql')
DATA_DEVICE = Path('/dev/vdb')
FSTAB = Path('/etc/fstab')
LOCK = Path('/run/lock/clavirt-postgresql.lock')
PG = Path('/usr/lib/postgresql/17/bin')
CONF = Path('/etc/clavirt/postgresql')
PEER_HBA_INCLUDE = f"include_if_exists {CONF / 'service-peer-hba.conf'}\n"
UNIT = 'clavirt-postgresql.service'
UNIT_FILE = Path('/usr/local/lib/systemd/system') / UNIT
MASK = Path('/etc/systemd/system') / UNIT
LIMITS_DROP_IN = MASK.with_name(UNIT + '.d') / '10-open-files.conf'
CUTOVER_DROP_IN = MASK.with_name(UNIT + '.d') / '90-clavirt-wal-fence.conf'
OPEN_FILES_LIMIT = 65_536
SOCKET = '/run/clavirt-postgresql'
REPL_ROLE = 'clavirt_repl'
IDENTIFIER = re.compile(r'[a-z_][a-z0-9_]{0,62}')


def require(condition):
    if not condition:
        raise ValueError('managed PostgreSQL guest identity differs')


def run(*args, timeout=12, check=True, input_text=None):
    return subprocess.run(args, check=check, timeout=timeout, capture_output=True,
                          text=True, input=input_text, env={'PATH': '/usr/bin:/usr/sbin', 'LC_ALL': 'C'})


def mounted_identity():
    result = run('/usr/bin/findmnt', '-n', '-M', str(MOUNT), '-o', 'SOURCE,UUID,FSTYPE', check=False)
    if result.returncode == 1 and not result.stdout.strip():
        return None
    require(result.returncode == 0)
    return result.stdout.split()


def add_mount(fs_uuid):
    info = FSTAB.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022)
    line = f'UUID={fs_uuid} {MOUNT} ext4 defaults 0 2'
    with FSTAB.open('a+') as stream:
        stream.seek(0)
        current = stream.read(65536)
        require(stream.read(1) == '')
        entries = [row.split() for row in current.splitlines() if not row.lstrip().startswith('#')]
        existing = [entry for entry in entries if len(entry) > 1 and entry[1] == str(MOUNT)]
        if existing:
            require(existing == [line.split()])
            return
        stream.write(('' if current.endswith('\n') or not current else '\n') + line + '\n')
        stream.flush()
        os.fsync(stream.fileno())


def prepare_data(fs_uuid, size_gib):
    require(type(size_gib) is int and 0 < size_gib < 1 << 31)
    require(str(UUID(fs_uuid)) == fs_uuid)
    require(DATA_DEVICE.resolve(strict=True) == DATA_DEVICE and DATA_DEVICE.is_block_device())
    require(run('/usr/sbin/blockdev', '--getsize64', str(DATA_DEVICE)).stdout.strip() == str(size_gib << 30))
    probe = run('/usr/bin/lsblk', '--json', '-o', 'TYPE,MOUNTPOINTS', str(DATA_DEVICE))
    disks = json.loads(probe.stdout)['blockdevices']
    require(len(disks) == 1 and disks[0]['type'] == 'disk' and not disks[0].get('children'))
    mounts = [path for path in disks[0]['mountpoints'] if path]
    expected = [str(DATA_DEVICE), fs_uuid, 'ext4']
    current = mounted_identity()
    if current is not None:
        require(current == expected and mounts == [str(MOUNT)] and MOUNT.resolve(strict=True) == MOUNT)
        add_mount(fs_uuid)
        return
    require(not mounts)
    MOUNT.mkdir(mode=0o755, exist_ok=True)
    require(MOUNT.resolve(strict=True) == MOUNT and not any(MOUNT.iterdir()))
    signature = run('/usr/sbin/blkid', '-p', '-s', 'UUID', '-s', 'TYPE', '-o', 'export', str(DATA_DEVICE), check=False)
    if signature.returncode == 2 and signature.stdout == '' and signature.stderr == '':
        require(not run('/usr/sbin/wipefs', '--no-act', '--noheadings', str(DATA_DEVICE)).stdout.strip())
        run('/usr/sbin/mkfs.ext4', '-q', '-U', fs_uuid, '-L', 'clavirt-pg', str(DATA_DEVICE), timeout=25)
    else:
        require(signature.returncode == 0 and f'UUID={fs_uuid}' in signature.stdout.splitlines()
                and 'TYPE=ext4' in signature.stdout.splitlines())
    add_mount(fs_uuid)
    run('/usr/bin/mount', str(MOUNT))
    require(mounted_identity() == expected)


def install_file(path, text, owner='root', mode=0o600):
    identity = pwd.getpwnam(owner)
    content = text.encode()
    if os.path.lexists(path):
        info = path.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_uid == identity.pw_uid
                and stat.S_IMODE(info.st_mode) == mode and info.st_size == len(content))
        require(path.read_bytes() == content)
        return
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix='.clavirt-pg-', delete=False) as handle:
        temp = Path(handle.name)
        try:
            os.fchown(handle.fileno(), identity.pw_uid, identity.pw_gid)
            os.fchmod(handle.fileno(), mode)
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
            os.link(temp, path)
        finally:
            temp.unlink()


def postgres(*args, timeout=16, input_text=None, check=True):
    return run('/usr/sbin/runuser', '-u', 'postgres', '--', str(PG / args[0]), *args[1:],
               timeout=timeout, input_text=input_text, check=check).stdout


def system_identifier(data):
    require(data.resolve(strict=True) == data and (data / 'PG_VERSION').read_text().strip() == '17')
    result = postgres('pg_controldata', str(data))
    ids = re.findall(r'^Database system identifier:\s*([1-9][0-9]{0,19})$', result, re.MULTILINE)
    require(len(ids) == 1)
    return ids[0]


def private_ipv4(raw):
    value = ipaddress.IPv4Address(raw)
    require(str(value) == raw and value.is_private)
    return value


def validate_configuration(request):
    common = {'mode', 'filesystem_uuid', 'data_size_gib', 'member_ip', 'peer_ip', 'apps_cidr',
              'database_name', 'app_role', 'credential_ref', 'replication_password', 'ca_pem', 'cert_pem', 'key_pem'}
    primary = request['mode'] == 'prepare-primary'
    require(set(request) == common | ({'app_password'} if primary else {'system_identifier'}))
    member = private_ipv4(request['member_ip'])
    peer = private_ipv4(request['peer_ip'])
    apps = ipaddress.IPv4Network(request['apps_cidr'])
    require(member != peer and member not in apps and peer not in apps and str(apps) == request['apps_cidr'])
    database, role = request['database_name'], request['app_role']
    require(IDENTIFIER.fullmatch(database) and database not in ('postgres', 'template0', 'template1'))
    require(IDENTIFIER.fullmatch(role) and role not in ('postgres', REPL_ROLE) and not role.startswith('pg_'))
    require(re.fullmatch(r'[a-z][a-z0-9]*(?:-[a-z0-9]+)*', request['credential_ref']))
    for name in (('app_password', 'replication_password') if primary else ('replication_password',)):
        require(re.fullmatch(r'[a-zA-Z0-9_-]{24,128}', request[name]))
    if not primary:
        require(re.fullmatch(r'[1-9][0-9]{0,19}', request['system_identifier']))
    for name in ('ca_pem', 'cert_pem', 'key_pem'):
        require(0 < len(request[name]) < 4096 and request[name].startswith('-----BEGIN '))


def install_member_credentials(request):
    CONF.mkdir(parents=True, mode=0o755, exist_ok=True)
    info = CONF.lstat()
    require(CONF.resolve(strict=True) == CONF and info.st_uid == 0 and not info.st_mode & 0o022)
    for name, source in (('ca.pem', 'ca_pem'), ('server.pem', 'cert_pem')):
        install_file(CONF / name, request[source], owner='postgres', mode=0o644)
    install_file(CONF / 'server.key', request['key_pem'], owner='postgres')
    install_file(CONF / 'credential-ref', request['credential_ref'] + '\n')
    hba = ('local all postgres peer\nlocal replication postgres peer\n'
           f"hostssl replication {REPL_ROLE} {request['peer_ip']}/32 scram-sha-256\n"
           f"hostssl {request['database_name']} {request['app_role']} {request['apps_cidr']} scram-sha-256\n")
    config = (
        f"listen_addresses = '{request['member_ip']}'\n"
        "ssl = on\n"
        f"ssl_cert_file = '{CONF / 'server.pem'}'\n"
        f"ssl_key_file = '{CONF / 'server.key'}'\n"
        f"ssl_ca_file = '{CONF / 'ca.pem'}'\n"
        "password_encryption = 'scram-sha-256'\n"
        "archive_mode = off\n"
        "wal_level = replica\n"
        "max_wal_senders = 6\n"
        "wal_keep_size = '64MB'\n"
    )
    return config, hba


def stage_data(request, config, hba):
    data = MOUNT / 'data'
    receipt = MOUNT / '.clavirt-bootstrap-identity'
    primary = request['mode'] == 'prepare-primary'

    def check_identity(path):
        require(os.path.lexists(receipt))
        identity = system_identifier(path)
        if not primary:
            require(identity == request['system_identifier'])
        install_file(receipt, f"{request['mode']} {request['filesystem_uuid']} {identity}\n")
        return identity

    if os.path.lexists(data):
        return check_identity(data)

    temporary = MOUNT / '.clavirt-initdb'
    if os.path.lexists(temporary):
        identity = check_identity(temporary)
    else:
        require(not os.path.lexists(receipt))
        temporary.mkdir(mode=0o700)
        identity = pwd.getpwnam('postgres')
        os.chown(temporary, identity.pw_uid, identity.pw_gid)
        if primary:
            postgres('initdb', '--locale=C.UTF-8', '--auth-local=peer', '--auth-host=scram-sha-256', '-D', str(temporary))
        else:
            prepare_replica(temporary, request)
        identity = system_identifier(temporary)
        if not primary:
            require(identity == request['system_identifier'])
        (temporary / 'pg_hba.conf').unlink()
        install_file(temporary / 'pg_hba.conf', hba, owner='postgres')
        (temporary / 'clavirt-managed.conf').unlink(missing_ok=True)
        install_file(temporary / 'clavirt-managed.conf', config, owner='postgres')
        install_file(receipt, f"{request['mode']} {request['filesystem_uuid']} {identity}\n")
    os.rename(temporary, data)
    return identity


def prepare_replica(data, request):
    peer = request['peer_ip']
    passfile = CONF / 'replication.pgpass'
    install_file(passfile, f"{peer}:5432:replication:{REPL_ROLE}:{request['replication_password']}\n", owner='postgres')
    connection = (f'host={peer} port=5432 user={REPL_ROLE} passfile={passfile} '
                  f"sslmode=verify-full sslrootcert={CONF / 'ca.pem'} connect_timeout=8")
    postgres('pg_basebackup', '-w', '-D', str(data), '-d', connection, '--checkpoint=fast', '-X', 'stream', '-R', timeout=90)
    postgres('pg_verifybackup', str(data), timeout=30)


def start_member(data, config, hba):
    require(os.path.lexists(data / 'pg_hba.conf') and os.path.lexists(data / 'clavirt-managed.conf'))
    install_file(data / 'pg_hba.conf', hba, owner='postgres')
    install_file(data / 'clavirt-managed.conf', config, owner='postgres')
    pg_config = data / 'postgresql.conf'
    include = "include = 'clavirt-managed.conf'"
    with pg_config.open('a+') as stream:
        stream.seek(0)
        contents = stream.read(65537)
        require(len(contents) <= 65536)
        if include not in contents.splitlines():
            stream.write('\n' + include + '\n')
            stream.flush()
            os.fsync(stream.fileno())
    UNIT_FILE.parent.mkdir(parents=True, mode=0o755, exist_ok=True)
    install_file(UNIT_FILE,
                 '[Unit]\nDescription=Clavirt PostgreSQL\n'
                 f'RequiresMountsFor={MOUNT}\n[Service]\nUser=postgres\nGroup=postgres\n'
                 'RuntimeDirectory=clavirt-postgresql\n'
                 f'ExecStart={PG / "postgres"} -D {data} -c unix_socket_directories={SOCKET}\n'
                 'KillMode=mixed\nTimeoutStopSec=60\n[Install]\nWantedBy=multi-user.target\n', mode=0o644)
    drop_ins = LIMITS_DROP_IN.parent
    drop_ins.mkdir(mode=0o755, exist_ok=True)
    info = drop_ins.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022)
    install_file(LIMITS_DROP_IN, f'[Service]\nLimitNOFILE={OPEN_FILES_LIMIT}\n', mode=0o644)
    run('/usr/bin/systemctl', 'daemon-reload')
    require(run('/usr/bin/systemctl', 'show', '-p', 'LimitNOFILESoft', '--value', UNIT).stdout.strip()
            == str(OPEN_FILES_LIMIT))
    run('/usr/bin/systemctl', 'enable', '--now', UNIT)
    for _ in range(20):
        if run(str(PG / 'pg_isready'), '-q', '-h', SOCKET, '-U', 'postgres', '-d', 'postgres', '-t', '1', check=False).returncode == 0:
            break
        time.sleep(0.25)
    else:
        require(False)


def pg_query(sql):
    return postgres('psql', '-X', '-w', '-h', SOCKET, '-d', 'postgres', '-Atc', sql).strip()


def provision_roles(request):
    role, db = request['app_role'], request['database_name']
    # Identifiers and password alphabet were validated above. SQL goes through
    # stdin, so cleartext never appears in argv or reports.
    sql = (
        "SET log_statement='none';\nSET log_min_error_statement='panic';\n"
        f"SELECT 'CREATE ROLE {REPL_ROLE} REPLICATION LOGIN PASSWORD ''{request['replication_password']}''' "
        f"WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '{REPL_ROLE}') \\gexec\n"
        f"SELECT 'CREATE ROLE {role} LOGIN PASSWORD ''{request['app_password']}''' "
        f"WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '{role}') \\gexec\n"
        f"SELECT 'CREATE DATABASE {db} OWNER {role}' WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = '{db}') \\gexec\n"
    )
    postgres('psql', '-X', '-w', '-h', SOCKET, '-d', 'postgres', '-q', '-v', 'ON_ERROR_STOP=1', input_text=sql)
    assert_owner = (f"SELECT count(*) FROM pg_database d JOIN pg_roles r ON d.datdba=r.oid "
                    f"WHERE d.datname='{db}' AND r.rolname='{role}' AND r.rolcanlogin AND NOT r.rolsuper "
                    "AND NOT pg_is_in_recovery() AND current_setting('ssl')='on'")
    require(pg_query(assert_owner) == '1')


def configure_member(request):
    validate_configuration(request)
    prepare_data(request['filesystem_uuid'], request['data_size_gib'])
    config, hba = install_member_credentials(request)
    identity = stage_data(request, config, hba)
    start_member(MOUNT / 'data', config, hba)
    if request['mode'] == 'prepare-primary':
        provision_roles(request)
        return {'status': 'ready', 'role': 'primary', 'system_identifier': identity}
    return wait_standby(request['peer_ip'], identity)


def wait_standby(peer, identity):
    query = (
        "SELECT count(*) FROM pg_stat_wal_receiver WHERE pg_is_in_recovery() AND status='streaming' "
        f"AND sender_host='{peer}' AND current_setting('ssl')='on' "
        f"AND (SELECT system_identifier::text FROM pg_control_system())='{identity}'"
    )
    for _ in range(20):
        if pg_query(query) == '1':
            return {'status': 'ready', 'role': 'standby', 'system_identifier': identity}
        time.sleep(0.25)
    require(False)


def rejoin_standby(request):
    require(set(request) == {'mode', 'promotion_id', 'filesystem_uuid', 'system_identifier', 'credential_ref',
                             'peer_ip', 'replication_password'})
    operation = request['promotion_id']
    identity = request['system_identifier']
    filesystem = request['filesystem_uuid']
    require(re.fullmatch(r'op-[1-9][0-9]{0,19}', operation))
    require(re.fullmatch(r'[1-9][0-9]{0,19}', identity))
    require(str(UUID(filesystem)) == filesystem)
    require(re.fullmatch(r'[a-zA-Z0-9_-]{24,128}', request['replication_password']))
    peer = str(private_ipv4(request['peer_ip']))
    require(mounted_identity() == [str(DATA_DEVICE), filesystem, 'ext4'])
    require((CONF / 'credential-ref').read_text().strip() == request['credential_ref'])
    data = MOUNT / 'data'
    retained = MOUNT / ('.clavirt-fenced-' + operation)
    staging = MOUNT / ('.clavirt-rejoin-' + operation)
    receipt = MOUNT / ('.clavirt-rejoin-' + operation + '.identity')
    intent = f'{operation} {filesystem} {identity} {peer}\n'
    previous = retained if os.path.lexists(retained) else data
    if previous == retained or os.path.lexists(staging):
        require(receipt.is_file() and receipt.resolve() == receipt and receipt.read_text() == intent)
    require(system_identifier(previous) == identity and not os.path.lexists(previous / 'postmaster.pid'))
    hba = (previous / 'pg_hba.conf').read_text()
    config = (previous / 'clavirt-managed.conf').read_text()
    require(f'hostssl replication {REPL_ROLE} {peer}/32 scram-sha-256' in hba.splitlines())

    masked = MASK.is_symlink() and os.readlink(MASK) == '/dev/null'
    if not masked:
        require(previous == retained and os.path.lexists(receipt) and receipt.read_text() == intent)
        require(system_identifier(data) == identity and (data / 'standby.signal').is_file())
        require(not os.path.lexists(staging) and not os.path.lexists(CUTOVER_DROP_IN))
        start_member(data, config, hba)
        return wait_standby(peer, identity)

    state = run('/usr/bin/systemctl', 'show', '-p', 'ActiveState', '--value', UNIT).stdout.strip()
    require(state == 'inactive' and not os.path.lexists(data / 'postmaster.pid'))
    if os.path.lexists(CUTOVER_DROP_IN):
        require(CUTOVER_DROP_IN.is_file() and CUTOVER_DROP_IN.resolve() == CUTOVER_DROP_IN)
        require(f'{operation}-pg_hba.conf' in CUTOVER_DROP_IN.read_text())
    install_file(receipt, intent)
    if previous == data:
        if not os.path.lexists(staging):
            staging.mkdir(mode=0o700)
            owner = pwd.getpwnam('postgres')
            os.chown(staging, owner.pw_uid, owner.pw_gid)
            prepare_replica(staging, request)
        else:
            postgres('pg_verifybackup', str(staging), timeout=30)
        require(system_identifier(staging) == identity and (staging / 'standby.signal').is_file())
        os.rename(data, retained)
    if not os.path.lexists(data):
        require(system_identifier(staging) == identity and (staging / 'standby.signal').is_file())
        os.rename(staging, data)
    require(system_identifier(data) == identity and (data / 'standby.signal').is_file())
    require(not os.path.lexists(staging))
    for name, content in (('pg_hba.conf', hba), ('clavirt-managed.conf', config)):
        replacement = data / ('.clavirt-rejoin-' + name)
        install_file(replacement, content, owner='postgres')
        os.replace(replacement, data / name)
    durable = [data, MOUNT]
    if os.path.lexists(CUTOVER_DROP_IN):
        require(CUTOVER_DROP_IN.is_file() and CUTOVER_DROP_IN.resolve() == CUTOVER_DROP_IN)
        require(f'{operation}-pg_hba.conf' in CUTOVER_DROP_IN.read_text())
        CUTOVER_DROP_IN.unlink()
        durable.append(CUTOVER_DROP_IN.parent)
    for path in durable:
        directory = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    run('/usr/bin/systemctl', 'unmask', UNIT)
    start_member(data, config, hba)
    return wait_standby(peer, identity)


def confirm_live_member(request):
    filesystem = request['filesystem_uuid']
    identity = request['system_identifier']
    require(str(UUID(filesystem)) == filesystem and re.fullmatch(r'[1-9][0-9]{0,19}', identity))
    require(mounted_identity() == [str(DATA_DEVICE), filesystem, 'ext4'])
    require((CONF / 'credential-ref').read_text().strip() == request['credential_ref'])
    require(pg_query('SELECT system_identifier FROM pg_control_system()') == identity)


def certificate_fingerprint(pem):
    result = run('/usr/bin/openssl', 'x509', '-noout', '-sha256', '-fingerprint', input_text=pem)
    fingerprint = result.stdout.split('=', 1)[1].replace(':', '').strip().lower()
    require(re.fullmatch(r'[0-9a-f]{64}', fingerprint))
    return fingerprint


def verify_rotation_certificate(cert, address):
    for _ in range(10):
        result = run('/usr/bin/openssl', 'verify', '-CAfile', str(CONF / 'ca.pem'), '-purpose', 'sslserver',
                     '-verify_ip', address, str(cert), check=False)
        if result.returncode == 0:
            return
        # A newly issued leaf can reach the guest just before its notBefore.
        require(re.findall(r'(?m)^error (\d+) at ', result.stderr) == ['9'])
        time.sleep(0.5)
    require(False)


def rotate_tls(request):
    require(set(request) == {'mode', 'rotation_id', 'filesystem_uuid', 'system_identifier', 'credential_ref',
                             'member_ip', 'write_ip', 'old_sha256', 'certificate_pem', 'private_key_pem'})
    rotation = request['rotation_id']
    require(re.fullmatch(r'[a-z][a-z0-9-]{2,61}', rotation))
    require(re.fullmatch(r'[0-9a-f]{64}', request['old_sha256']))
    member, endpoint = (str(private_ipv4(request[key])) for key in ('member_ip', 'write_ip'))
    confirm_live_member(request)
    require(pg_query("SELECT current_setting('ssl')") == 'on')
    require(pg_query("SELECT current_setting('listen_addresses')") == member)
    for name in ('certificate_pem', 'private_key_pem'):
        require(request[name].startswith('-----BEGIN ') and 0 < len(request[name]) < 4096)
    expected = certificate_fingerprint(request['certificate_pem'])
    require(expected != request['old_sha256'])
    current_cert = Path(pg_query("SELECT current_setting('ssl_cert_file')"))
    require(current_cert.is_relative_to(CONF) and current_cert.resolve() == current_cert)
    require(certificate_fingerprint(current_cert.read_text()) in (request['old_sha256'], expected))

    staged = CONF / ('tls-' + rotation)
    staged.mkdir(mode=0o755, exist_ok=True)
    require(staged.resolve() == staged and staged.stat().st_uid == 0 and staged.stat().st_mode & 0o022 == 0)
    install_file(staged / 'intent', f"{request['old_sha256']} {expected} {member} {endpoint}\n")
    cert, key = staged / 'server.pem', staged / 'server.key'
    install_file(cert, request['certificate_pem'], owner='postgres', mode=0o644)
    install_file(key, request['private_key_pem'], owner='postgres')
    for address in (member, endpoint):
        verify_rotation_certificate(cert, address)
    require(run('/usr/bin/openssl', 'x509', '-pubkey', '-noout', '-in', str(cert)).stdout ==
            run('/usr/bin/openssl', 'pkey', '-pubout', '-in', str(key)).stdout)

    config = MOUNT / 'data' / 'clavirt-managed.conf'
    require(config.is_file() and config.resolve() == config)
    existing = config.read_text()
    updated = existing
    for option, file in (('ssl_cert_file', cert), ('ssl_key_file', key)):
        updated, count = re.subn(rf"(?m)^{option} = '[^']+'$", f"{option} = '{file}'", updated)
        require(count == 1)
    if updated != existing:
        replacement = config.with_name('.clavirt-tls-' + rotation)
        install_file(staged / 'previous.conf', existing)
        install_file(replacement, updated, owner='postgres')
        os.replace(replacement, config)
        directory = os.open(config.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    require(pg_query('SELECT pg_reload_conf()') == 't')
    for _ in range(20):
        connection = run('/usr/bin/openssl', 's_client', '-starttls', 'postgres', '-connect', f'{member}:5432',
                         '-verify_ip', member, '-CAfile', str(CONF / 'ca.pem'), '-verify_return_error',
                         '-showcerts', input_text='', timeout=2, check=False)
        match = re.search(r'-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----', connection.stdout, re.S)
        if match and connection.returncode == 0 and certificate_fingerprint(match.group()) == expected:
            return {'certificate_sha256': expected}
        time.sleep(0.25)
    require(False)


def rotate_app_secret(request):
    require(set(request) == {'mode', 'filesystem_uuid', 'system_identifier', 'credential_ref', 'app_role',
                             'application_password'})
    role, password = request['app_role'], request['application_password']
    require(IDENTIFIER.fullmatch(role) and role not in ('postgres', REPL_ROLE) and not role.startswith('pg_'))
    require(re.fullmatch(r'[a-zA-Z0-9_-]{24,128}', password))
    confirm_live_member(request)
    require(pg_query("SELECT NOT pg_is_in_recovery()") == 't')
    require(pg_query(f"SELECT count(*) FROM pg_roles WHERE rolname='{role}' AND rolcanlogin AND NOT rolsuper") == '1')
    sql = ("SET log_statement='none';\nSET log_min_error_statement='panic';\n"
           f"ALTER ROLE {role} PASSWORD '{password}';\n")
    postgres('psql', '-X', '-w', '-h', SOCKET, '-d', 'postgres', '-q', '-v', 'ON_ERROR_STOP=1', input_text=sql)
    return {'role': role, 'password_changed': True}



def additional_database_hba(data, original, updated):
    info = data.lstat()
    uid = pwd.getpwnam('postgres').pw_uid
    require(stat.S_ISREG(info.st_mode) and info.st_uid == uid and stat.S_IMODE(info.st_mode) == 0o600)
    # Cross-VPC clients have an operator-managed file with exact source IPs.
    # Child provisioning may replace the generated rules but must retain it.
    size = (len(original), len(updated))
    require(info.st_size in (*size, *(length + len(PEER_HBA_INCLUDE) for length in size)))
    content = data.read_text()
    suffix = PEER_HBA_INCLUDE if content.endswith(PEER_HBA_INCLUDE) else ''
    content = content.removesuffix(suffix)
    require(content in (original, updated))
    return content, suffix


def replace_database_hba(path, config):
    # Same-directory atomic replacement preserves the original rules and their order.
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix='.additional-database-hba-', delete=False) as handle:
        temporary = Path(handle.name)
        try:
            identity = pwd.getpwnam('postgres')
            os.fchown(handle.fileno(), identity.pw_uid, identity.pw_gid)
            os.fchmod(handle.fileno(), 0o600)
            handle.write(config.encode())
            handle.flush()
            os.fsync(handle.fileno())
            os.replace(temporary, path)
            directory = os.open(path.parent, os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        finally:
            temporary.unlink(missing_ok=True)


def managed_role_state(role):
    state = pg_query(
        "SELECT rolcanlogin AND NOT (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls) "
        "AND rolconnlimit=200 AND NOT EXISTS (SELECT FROM pg_auth_members WHERE member=r.oid) "
        f"FROM pg_roles r WHERE rolname='{role}'")
    require(state in ('', 't'))
    return state == 't'


def additional_database_state(database, role):
    role_matches = managed_role_state(role)
    database_status = pg_query(
        "SELECT CASE WHEN d.datallowconn AND d.datdba=r.oid THEN "
        "CASE WHEN EXISTS (SELECT FROM aclexplode(coalesce(d.datacl,acldefault('d',d.datdba))) "
        "WHERE grantee=0) THEN 'public' ELSE 'private' END ELSE 'foreign' END "
        f"FROM pg_database d LEFT JOIN pg_roles r ON r.rolname='{role}' WHERE d.datname='{database}'")
    # Missing rows indicate an in-progress operation. A conflicting row may
    # belong to a different administrator or intent and must not be adopted.
    require(database_status in ('', 'public', 'private'))
    extensions = False
    if database_status:
        extensions = postgres(
            'psql', '-X', '-w', '-h', SOCKET, '-d', database, '-Atc',
            "SELECT count(*)=4 FROM pg_extension WHERE extname IN ('amcheck','btree_gist','pg_trgm','plpgsql')"
        ).strip() == 't'
    return bool(role_matches), bool(database_status), database_status == 'private', extensions


def create_managed_role(role, password):
    sql = (
        "SET log_statement='none';\nSET log_min_error_statement='panic';\n"
        "SET log_min_duration_statement=-1;\nSET log_duration=off;\n"
        f'CREATE ROLE "{role}" LOGIN CONNECTION LIMIT 200 PASSWORD \'{password}\';\n'
    )
    postgres('psql', '-X', '-w', '-h', SOCKET, '-d', 'postgres', '-q', '-v', 'ON_ERROR_STOP=1', input_text=sql)


def provision_additional_database(database, role, password, exists):
    role_exists, database_exists, private, extensions = exists
    sql_role = f'"{role}"'
    sql_database = f'"{database}"'
    if not role_exists:
        create_managed_role(role, password)
    if not database_exists:
        # CREATE DATABASE cannot run in a transaction. On a resumed intent the
        # exact owner is verified before revoking default PUBLIC privileges.
        pg_query(f'CREATE DATABASE {sql_database} OWNER {sql_role}')
    if not private:
        pg_query(f'REVOKE ALL ON DATABASE {sql_database} FROM PUBLIC')
    pg_query(f"ALTER ROLE {sql_role} IN DATABASE {sql_database} SET statement_timeout='60s'")
    pg_query(f"ALTER ROLE {sql_role} IN DATABASE {sql_database} SET work_mem='8MB'")
    pg_query(f"ALTER ROLE {sql_role} IN DATABASE {sql_database} SET maintenance_work_mem='64MB'")
    if not extensions:
        postgres('psql', '-X', '-w', '-h', SOCKET, '-d', database, '-q', '-v', 'ON_ERROR_STOP=1', input_text=(
            'CREATE EXTENSION IF NOT EXISTS amcheck;\n'
            'CREATE EXTENSION IF NOT EXISTS btree_gist;\n'
            'CREATE EXTENSION IF NOT EXISTS pg_trgm;\n'
        ))
    require(all(additional_database_state(database, role)))


def child_database_hba(database, role, cidr, shared_stage):
    require(not shared_stage)
    return f'hostssl "{database}" "{role}" {cidr} scram-sha-256\n'


def configure_additional_database(request):
    common = {'mode', 'filesystem_uuid', 'system_identifier', 'credential_ref', 'operation_id',
              'role', 'peer_ip', 'apps_cidr', 'additional_apps_cidr', 'original_db', 'original_role', 'database', 'app_role'}
    apply_change = request['mode'] == 'apply-additional-database'
    primary = request['role'] == 'primary'
    require(request['role'] in ('primary', 'standby'))
    plural = 'prior_databases' in request
    if plural:
        common.add('prior_databases')
    require(set(request) == common | ({'password'} if apply_change and primary and not plural else set()))
    require(re.fullmatch(r'op-[1-9][0-9]{0,19}', request['operation_id'])
            or (not apply_change and request['operation_id'] == ''))
    peer = private_ipv4(request['peer_ip'])
    cidr = ipaddress.IPv4Network(request['apps_cidr'])
    additional_cidr = ipaddress.IPv4Network(request['additional_apps_cidr'])
    require(str(cidr) == request['apps_cidr'] and str(additional_cidr) == request['additional_apps_cidr']
            and peer not in cidr and peer not in additional_cidr and (plural or not cidr.overlaps(additional_cidr)))
    original_db, original_role = request['original_db'], request['original_role']
    database, role = request['database'], request['app_role']
    require(all(IDENTIFIER.fullmatch(name) for name in (original_db, original_role, role)))
    require(re.fullmatch(r'[a-z_][a-z0-9_-]{0,62}', database))
    require(database not in (original_db, 'postgres', 'template0', 'template1'))
    require(role not in (original_role, 'postgres', REPL_ROLE) and not role.startswith('pg_'))
    if apply_change and primary and not plural:
        require(re.fullmatch(r'[a-zA-Z0-9_-]{24,128}', request['password']))
    confirm_live_member(request)
    require(pg_query("SELECT pg_is_in_recovery()") == ('f' if primary else 't'))
    require(pg_query("SHOW ssl") == 'on')
    path = MOUNT / 'data' / 'pg_hba.conf'
    require(path.resolve(strict=True) == path and pg_query('SHOW hba_file') == str(path))
    original = ('local all postgres peer\nlocal replication postgres peer\n'
                f'hostssl replication {REPL_ROLE} {peer}/32 scram-sha-256\n'
                f'hostssl {original_db} {original_role} {cidr} scram-sha-256\n')
    shared_stage = False
    if plural:
        previous = json.loads(request['prior_databases'])
        require(isinstance(previous, list))
        names = {original_db, database}
        for item in previous:
            require(set(item) == {'database', 'owner', 'cidr'})
            db, owner = item['database'], item['owner']
            prefix = ipaddress.IPv4Network(item['cidr'])
            require(re.fullmatch(r'[a-z_][a-z0-9_-]{0,62}', db) and db not in names
                    and IDENTIFIER.fullmatch(owner) and str(prefix) == item['cidr'] and peer not in prefix)
            names.add(db)
            original += child_database_hba(db, owner, prefix, shared_stage)
    updated = original + child_database_hba(database, role, additional_cidr, shared_stage)
    hba, peer_include = additional_database_hba(path, original, updated)
    receipt = CONF / (f'database-{database}.json' if plural else 'additional-database.json')
    identity = json.dumps({key: request[key] for key in sorted(common - {'mode'})}) + '\n'
    exists = additional_database_state(database, role)
    staged = os.path.lexists(receipt)
    if staged:
        install_file(receipt, identity)
    else:
        require(not any(exists[1:] if plural else exists) and hba == original)
    if plural and primary:
        require(exists[0])
    if apply_change:
        if hba == updated and all(exists):
            return {'ready': True, 'role': request['role']}
        if not staged:
            install_file(receipt, identity)
        if primary and not plural:
            digest = hashlib.sha256(request['password'].encode()).hexdigest()
            install_file(CONF / 'additional-database-password.sha256', digest + chr(10))
        directory = os.open(CONF, os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
        if hba == original:
            replace_database_hba(path, updated + peer_include)
        before = pg_query('SELECT pg_conf_load_time()')
        require(pg_query('SELECT pg_reload_conf()') == 't')
        for _ in range(12):
            if pg_query('SELECT pg_conf_load_time()') != before:
                break
            time.sleep(0.25)
        else:
            require(False)
        if primary and not all(exists):
            provision_additional_database(database, role, request.get('password'), exists)
        hba, current_include = additional_database_hba(path, original, updated)
        require(current_include == peer_include)
        exists = additional_database_state(database, role)
    require(pg_query("SELECT NOT EXISTS (SELECT FROM pg_hba_file_rules WHERE error IS NOT NULL)") == 't')
    return {'ready': hba == updated and all(exists), 'role': request['role']}


def configure_managed_user(request):
    apply_change = request['mode'] == 'apply-postgresql-user'
    primary = request['role'] == 'primary'
    required = {'mode', 'filesystem_uuid', 'system_identifier', 'credential_ref', 'operation_id', 'role', 'app_role'}
    require(set(request) == required | ({'password'} if apply_change and primary else set()))
    role = request['app_role']
    operation_id = request['operation_id']
    require(request['role'] in ('primary', 'standby'))
    require(re.fullmatch(r'op-[1-9][0-9]{0,19}', operation_id) or (not apply_change and operation_id == ''))
    require(IDENTIFIER.fullmatch(role) and role not in ('postgres', REPL_ROLE) and not role.startswith('pg_'))
    confirm_live_member(request)
    require(pg_query('SELECT pg_is_in_recovery()') == ('f' if primary else 't'))
    exists = managed_role_state(role)
    receipt = CONF / f'user-{role}.json'
    if operation_id == '':
        require(not exists and not os.path.lexists(receipt))
        return {'ready': False, 'role': request['role']}
    identity = json.dumps({key: request[key] for key in sorted(required - {'mode'})}) + '\n'
    if os.path.lexists(receipt):
        install_file(receipt, identity)
    else:
        require(not exists)
        if apply_change:
            install_file(receipt, identity)
            directory = os.open(CONF, os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
    if apply_change and primary:
        password = request['password']
        require(re.fullmatch(r'[a-zA-Z0-9_-]{24,128}', password))
        digest = hashlib.sha256(password.encode()).hexdigest()
        install_file(CONF / f'user-{role}.sha256', digest + '\n')
        if not exists:
            create_managed_role(role, password)
            exists = managed_role_state(role)
    return {'ready': exists, 'role': request['role']}


def apply(request):
    modes = ('prepare-data', 'prepare-primary', 'prepare-standby', 'rejoin-standby',
             'rotate-tls', 'rotate-app-secret', 'observe-additional-database', 'apply-additional-database',
             'observe-postgresql-user', 'apply-postgresql-user')
    require(isinstance(request, dict) and request.get('mode') in modes)
    lock_fd = os.open(LOCK, os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_RDWR, 0o600)
    with os.fdopen(lock_fd, 'r+') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if request['mode'] in ('observe-additional-database', 'apply-additional-database'):
            return configure_additional_database(request)
        if request['mode'] in ('observe-postgresql-user', 'apply-postgresql-user'):
            return configure_managed_user(request)
        if request['mode'] == 'rejoin-standby':
            return rejoin_standby(request)
        if request['mode'] == 'rotate-tls':
            return rotate_tls(request)
        if request['mode'] == 'rotate-app-secret':
            return rotate_app_secret(request)
        if request['mode'] != 'prepare-data':
            return configure_member(request)
        require(set(request) == {'mode', 'filesystem_uuid', 'data_size_gib'})
        prepare_data(request['filesystem_uuid'], request['data_size_gib'])
    return {'status': 'mounted', 'filesystem_uuid': request['filesystem_uuid']}


if __name__ == '__main__':
    try:
        payload = sys.stdin.buffer.read(8193)
        require(len(payload) <= 8192)
        print(json.dumps(apply(json.loads(payload))))
    except (OSError, ValueError, subprocess.SubprocessError, KeyError, TypeError):
        sys.exit(1)
