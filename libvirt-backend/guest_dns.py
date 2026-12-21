#!/usr/bin/env python3
"""Change the DNS list in a pinned netplan file for one journalled operation."""
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys
import tempfile
import time


def stop_process_group(process):
    previous_mask = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGTERM, signal.SIGHUP})
    try:
        while True:
            try:
                os.killpg(process.pid, signal.SIGKILL)
                break
            except ProcessLookupError:
                break
            except OSError:
                time.sleep(0.05)
        process.communicate()
        while True:
            try:
                entries = list(Path('/proc').iterdir())
            except OSError:
                time.sleep(0.05)
                continue
            alive = False
            for entry in entries:
                if not entry.name.isdecimal():
                    continue
                try:
                    if os.getpgid(int(entry.name)) != process.pid:
                        continue
                    status = (entry / 'stat').read_text()
                    state = status[status.rfind(')') + 2:][:1]
                    if state != 'Z':
                        alive = True
                        break
                except (FileNotFoundError, ProcessLookupError):
                    continue
                except OSError:
                    alive = True
                    break
            if not alive:
                return
            time.sleep(0.05)
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, previous_mask)


def bounded_command(args, *, check, timeout, capture_output, text=False):
    previous_mask = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGTERM, signal.SIGHUP})
    try:
        process = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   text=text, start_new_session=True)
    except BaseException:
        signal.pthread_sigmask(signal.SIG_SETMASK, previous_mask)
        raise
    try:
        signal.pthread_sigmask(signal.SIG_SETMASK, previous_mask)
        stdout, stderr = process.communicate(timeout=timeout)
        stop_process_group(process)
    except BaseException:
        stop_process_group(process)
        raise
    result = subprocess.CompletedProcess(args, process.returncode, stdout, stderr)
    if check:
        result.check_returncode()
    return result


class Refused(Exception):
    pass


def require(value, message):
    if not value:
        raise Refused(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read_regular(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and before.st_uid == 0
                and before.st_gid == 0 and stat.S_IMODE(before.st_mode) == 0o600
                and 0 < before.st_size <= 4096, 'unexpected netplan file metadata')
        data = os.read(fd, 4097)
        after = os.fstat(fd)
        require((before.st_dev, before.st_ino, before.st_mtime_ns, before.st_ctime_ns, before.st_size) ==
                (after.st_dev, after.st_ino, after.st_mtime_ns, after.st_ctime_ns, after.st_size)
                and len(data) == before.st_size, 'netplan changed while reading')
        return data, (after.st_dev, after.st_ino, after.st_mtime_ns, after.st_ctime_ns)
    finally:
        os.close(fd)


def checkpoint_directory(root, operation, create, allow_existing=False):
    parent = root / 'var/lib'
    for name in ('clavirt', 'guest-dns', operation):
        current = parent / name
        if create:
            try:
                current.mkdir(mode=0o700)
            except FileExistsError:
                require(name != operation or allow_existing, 'operation checkpoint already exists')
            else:
                directory = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                try:
                    os.fsync(directory)
                finally:
                    os.close(directory)
        metadata = current.lstat()
        require(stat.S_ISDIR(metadata.st_mode) and metadata.st_uid == os.geteuid()
                and metadata.st_mode & 0o022 == 0, 'unsafe checkpoint directory')
        parent = current
    return parent


def durability_barrier(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def publish_marker(directory, name, value):
    marker = directory / name
    with marker.open('xb') as stream:
        os.fchmod(stream.fileno(), 0o600)
        stream.write(value)
        stream.flush()
        os.fsync(stream.fileno())
    descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def require_marker(directory, name, value):
    try:
        marker = read_regular(directory / name)[0]
    except FileNotFoundError:
        raise Refused('effect completion is unproven') from None
    require(marker == value, 'effect completion is unproven')


def read_generated_dns(root):
    directory = root / 'run/systemd/network'
    require(sorted(entry.name for entry in directory.iterdir()) == ['10-netplan-id0.network'],
            'additional generated network configuration')
    generated = directory / '10-netplan-id0.network'
    metadata = generated.lstat()
    require(stat.S_ISREG(metadata.st_mode) and metadata.st_uid == os.geteuid()
            and metadata.st_mode & 0o022 == 0 and metadata.st_size <= 16384,
            'unsafe generated network configuration')
    return [line[4:] for line in generated.read_text().splitlines() if line.startswith('DNS=')]


def validate_netplan_profile(root, before, mac, old_dns):
    active_files = []
    for directory in ('etc/netplan', 'run/netplan', 'lib/netplan'):
        path = root / directory
        if path.exists():
            active_files.extend(path.glob('*.yaml'))
            active_files.extend(path.glob('*.yml'))
    require(active_files == [root / 'etc/netplan/50-cloud-init.yaml'], 'additional netplan configuration')
    pattern = (r'network:\n  version: 2\n  ethernets:\n    id0:\n'
               r'      match:\n        macaddress: "' + re.escape(mac) + r'"\n'
               r'      addresses:\n      - "([^"\n]+)"\n'
               r'      nameservers:\n        addresses:\n'
               + ''.join('        - ' + re.escape(dns) + r'\n' for dns in old_dns)
               + r'      dhcp4: false\n      routes:\n      - to: "default"\n'
               r'        via: "([^"\n]+)"\n')
    match = re.fullmatch(pattern, before)
    require(match is not None, 'netplan layout differs from the supported profile')
    address = ipaddress.IPv4Interface(match.group(1))
    gateway = ipaddress.IPv4Address(match.group(2))
    require(gateway in address.network and gateway != address.ip, 'invalid static network')


def maintain(request, base='/', command=bounded_command):
    require(set(request) == {'mode', 'operation_id', 'mac', 'before_sha256', 'old_dns', 'new_dns'}, 'invalid request')
    mode, op = request['mode'], request['operation_id']
    mac = request['mac']
    require(mode in ('preview', 'apply', 'verify', 'rollback', 'verify_rollback', 'abort_before', 'verify_abort_before'), 'invalid mode')
    require(isinstance(op, str) and re.fullmatch(r'op-[a-zA-Z0-9_-]{1,100}', op), 'invalid operation')
    require(isinstance(mac, str) and re.fullmatch(r'(?:[0-9a-f]{2}:){5}[0-9a-f]{2}', mac), 'invalid MAC')
    require(re.fullmatch(r'[0-9a-f]{64}', request['before_sha256']), 'invalid preimage')
    for name in ('old_dns', 'new_dns'):
        values = request[name]
        require(isinstance(values, list) and 0 < len(values) <= 4 and len(set(values)) == len(values), 'invalid DNS')
        for address in values:
            parsed = ipaddress.IPv4Address(address)
            require(str(parsed) == address and not (parsed.is_unspecified or parsed.is_multicast or parsed.is_loopback or parsed.is_link_local), 'invalid DNS address')
    root = Path(base)
    links = root / 'sys/class/net'
    interfaces = [link.name for link in links.iterdir()
                  if re.fullmatch(r'[a-zA-Z0-9_.-]{1,15}', link.name)
                  and (link / 'address').read_text().strip() == mac]
    require(len(interfaces) == 1, 'interface identity differs')
    interface = interfaces[0]
    network = root / 'etc/netplan/50-cloud-init.yaml'
    lock = os.open(root / 'run', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(lock, (fcntl.LOCK_SH if mode in ('preview', 'verify', 'verify_rollback', 'verify_abort_before') else fcntl.LOCK_EX) | fcntl.LOCK_NB)
        current, identity = read_regular(network)
        require(not os.listxattr(network, follow_symlinks=False), 'netplan extended attributes require a separate migration')
        data = current.decode('utf-8')
        prefix = '      nameservers:\n        addresses:\n'
        old = prefix + ''.join('        - ' + a + '\n' for a in request['old_dns'])
        new = prefix + ''.join('        - ' + a + '\n' for a in request['new_dns'])
        require(data.count('      nameservers:\n') == 1 and (data.count(old) == 1 or data.count(new) == 1), 'unsupported DNS preimage')
        before = data if data.count(old) == 1 else data.replace(new, old, 1)
        after = before.replace(old, new, 1)
        require(sha(before.encode()) == request['before_sha256'] and before != after, 'preimage checksum differs')
        validate_netplan_profile(root, before, mac, request['old_dns'])
        checkpoint = root / 'var/lib/clavirt/guest-dns' / op
        receipt = sha(json.dumps([request['before_sha256'], mac, request['old_dns'], request['new_dns']], separators=(',', ':')).encode()).encode()
        if mode in ('abort_before', 'verify_abort_before'):
            generated_dns = read_generated_dns(root)
            observed = command(['/usr/bin/resolvectl', 'dns', interface], check=True, timeout=10, capture_output=True, text=True)
            require(generated_dns == request['old_dns'] and observed.stdout.split(':', 1)[-1].split() == request['old_dns'], 'runtime or generated DNS changed')
        if mode == 'preview':
            require(current == before.encode(), 'preview requires original file')
        elif mode in ('abort_before', 'verify_abort_before'):
            require(current == before.encode(), 'abort requires original file')
            checkpoint = checkpoint_directory(root, op, mode == 'abort_before', allow_existing=True)
            marker = checkpoint / 'aborted'
            require(not os.path.lexists(checkpoint / 'apply-started'), 'apply effect may have started')
            if mode == 'abort_before':
                with marker.open('xb') as stream:
                    os.fchmod(stream.fileno(), 0o600)
                    stream.write(request['before_sha256'].encode())
                    stream.flush()
                    os.fsync(stream.fileno())
                descriptor = os.open(checkpoint, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                try:
                    os.fsync(descriptor)
                finally:
                    os.close(descriptor)
            require(read_regular(marker)[0] == request['before_sha256'].encode(), 'abort marker differs')
        elif mode in ('verify', 'verify_rollback'):
            checkpoint = checkpoint_directory(root, op, False)
            expected_file = after.encode() if mode == 'verify' else before.encode()
            require(read_regular(checkpoint / 'before')[0] == before.encode() and current == expected_file, 'observed file or checkpoint differs')
            require_marker(checkpoint, 'apply-complete' if mode == 'verify' else 'rollback-complete', receipt)
        else:
            if mode == 'apply':
                require(current == before.encode() and not checkpoint.exists() and not os.path.lexists(checkpoint / 'aborted'), 'apply requires fresh original state')
                checkpoint = checkpoint_directory(root, op, True)
                with (checkpoint / 'before').open('xb') as stream:
                    os.fchmod(stream.fileno(), 0o600)
                    stream.write(current)
                    stream.flush()
                    os.fsync(stream.fileno())
                for directory in (checkpoint, checkpoint.parent):
                    descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                    try:
                        os.fsync(descriptor)
                    finally:
                        os.close(descriptor)
                publish_marker(checkpoint, 'apply-started', receipt)
                generated_dns = read_generated_dns(root)
                observed = command(['/usr/bin/resolvectl', 'dns', interface], check=True, timeout=10, capture_output=True, text=True)
                require(generated_dns == request['old_dns'] and observed.stdout.split(':', 1)[-1].split() == request['old_dns'], 'runtime or generated DNS changed')
                replacement = after.encode()
                dns = request['new_dns']
            else:
                checkpoint = checkpoint_directory(root, op, False)
                require(read_regular(checkpoint / 'before')[0] == before.encode() and current == after.encode(), 'rollback requires matching postimage')
                require_marker(checkpoint, 'apply-complete', receipt)
                publish_marker(checkpoint, 'rollback-started', receipt)
                generated_dns = read_generated_dns(root)
                observed = command(['/usr/bin/resolvectl', 'dns', interface], check=True, timeout=10, capture_output=True, text=True)
                require(generated_dns == request['new_dns'] and observed.stdout.split(':', 1)[-1].split() == request['new_dns'], 'runtime or generated DNS changed')
                replacement = before.encode()
                dns = request['old_dns']
            fd, temp = tempfile.mkstemp(prefix='.clavirt-dns-', dir=network.parent)
            try:
                os.fchmod(fd, 0o600)
                with os.fdopen(fd, 'wb') as stream:
                    stream.write(replacement)
                    stream.flush()
                    os.fsync(stream.fileno())
                again, changed = read_regular(network)
                require(identity == changed and again == current, 'netplan changed before publication')
                require((root / 'sys/class/net' / interface / 'address').read_text().strip() == mac, 'interface identity changed')
                os.replace(temp, network)
                directory = os.open(network.parent, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    os.fsync(directory)
                finally:
                    os.close(directory)
            finally:
                if os.path.exists(temp):
                    os.unlink(temp)
            command(['/usr/sbin/netplan', 'generate'], check=True, timeout=10, capture_output=True)
            command(['/usr/bin/resolvectl', 'dns', interface, *dns], check=True, timeout=10, capture_output=True)
        generated_dns = read_generated_dns(root)
        expected = request['new_dns'] if mode in ('apply', 'verify') else request['old_dns']
        require(generated_dns == expected, 'generated DNS differs')
        result = command(['/usr/bin/resolvectl', 'dns', interface], check=True, timeout=10, capture_output=True, text=True)
        actual = result.stdout.split(':', 1)[-1].split()
        require(actual == expected and read_generated_dns(root) == expected, 'runtime or generated DNS differs')
        expected_file = after.encode() if mode in ('apply', 'verify') else before.encode()
        final, final_identity = read_regular(network)
        require(final == expected_file and not os.listxattr(network, follow_symlinks=False), 'netplan changed during operation')
        if mode in ('apply', 'rollback', 'verify', 'verify_rollback', 'verify_abort_before'):
            durability_barrier(network)
            reread, current_identity = read_regular(network)
            require(reread == final and current_identity == final_identity, 'netplan changed before durability proof')
        if mode in ('apply', 'rollback'):
            publish_marker(checkpoint, mode + '-complete', receipt)
        elif mode in ('verify', 'verify_rollback', 'verify_abort_before'):
            marker = {'verify': 'apply-complete', 'verify_rollback': 'rollback-complete',
                      'verify_abort_before': 'aborted'}[mode]
            durability_barrier(checkpoint / marker)
        return {'mode': mode, 'before_sha256': sha(before.encode()), 'after_sha256': sha(after.encode()), 'dns': actual}
    finally:
        os.close(lock)


if __name__ == '__main__':
    def interrupted(signum, frame):
        raise InterruptedError(f"guest worker received signal {signum}")

    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGHUP, interrupted)
    try:
        print(json.dumps(maintain(json.load(sys.stdin)), sort_keys=True))
    except (Refused, ValueError, OSError, subprocess.SubprocessError) as exc:
        sys.exit(str(exc))
