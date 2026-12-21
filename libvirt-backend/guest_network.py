"""Fixed MAC-bound DHCP/static netplan publication. No caller paths/commands/bytes."""
import base64
import fcntl
import hashlib
import json
import ipaddress
import os
import secrets
import signal
import stat
import sys

NETPLAN = '/etc/netplan/50-cloud-init.yaml'
KEYS = '/home/ansible/.ssh/authorized_keys'


def require(v):
    if not v:
        raise RuntimeError('configured guest network refused')


def digest(b):
    return hashlib.sha256(b).hexdigest()


def postimage(mac, assignment=None):
    require(len(mac) == 17 and len(mac.split(':')) == 6 and all(len(x) == 2 and all(c in '0123456789abcdef' for c in x) for x in mac.split(':')))
    if assignment is not None:
        require(type(assignment) is dict and set(assignment) == {'vm_id', 'uuid', 'node_id', 'mac', 'network', 'ipv4', 'cidr'} and assignment['mac'] == mac)
        address = ipaddress.IPv4Address(assignment['ipv4'])
        subnet = ipaddress.IPv4Network(assignment['cidr'], strict=True)
        require(str(address) == assignment['ipv4'] and str(subnet) == assignment['cidr'] and 1 <= subnet.prefixlen <= 30 and address in subnet and address not in (subnet.network_address, subnet.broadcast_address))
        require(not (address.is_multicast or address.is_loopback or address.is_link_local or address.is_unspecified) and str(address) != '255.255.255.255')
        return ('network:\n  version: 2\n  ethernets:\n    id0:\n      match:\n        macaddress: "' + mac + '"\n      addresses:\n        - ' + str(address) + '/' + str(subnet.prefixlen) + '\n      dhcp4: false\n      dhcp6: false\n      accept-ra: false\n      link-local: []\n      optional: true\n').encode()
    return ('network:\n  version: 2\n  ethernets:\n    id0:\n      match:\n        macaddress: "' + mac + '"\n      dhcp4: true\n      dhcp6: false\n      accept-ra: false\n      link-local: []\n      dhcp-identifier: mac\n      optional: true\n').encode()


def parent(base, path, uid):
    fd = os.open(base, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for part in path.strip('/').split('/')[:-1]:
            require(part not in ('', '.', '..'))
            nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = nxt
            st = os.fstat(fd)
            require(st.st_uid in (0, uid) and not st.st_mode & 0o022)
        return fd
    except BaseException:
        os.close(fd)
        raise


def xattrs(fd):
    keys = sorted(os.listxattr(fd))
    require(len(keys) <= 16)
    values = {k: os.getxattr(fd, k) for k in keys}
    require(sum(len(k) + len(v) for k, v in values.items()) <= 65536)
    raw = json.dumps([(k, len(v), digest(v)) for k, v in values.items()], separators=(',', ':')).encode()
    return values, digest(raw)


def read(fd, name, pin, limit, sizes, attributes=False):
    f = os.open(name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=fd)
    try:
        st = os.fstat(f)
        require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_uid == pin['uid'] and st.st_gid == pin['gid'] and stat.S_IMODE(st.st_mode) == pin['mode'] and st.st_size in sizes and st.st_size <= limit)
        raw = b''
        while len(raw) <= limit:
            b = os.read(f, limit + 1 - len(raw))
            if not b:
                break
            raw += b
        require(len(raw) == st.st_size and len(raw) <= limit)
        attrs, ahash = xattrs(f) if attributes else ({}, '')
        after = os.fstat(f)
        identity = lambda v: (v.st_dev, v.st_ino, v.st_uid, v.st_gid, v.st_mode, v.st_nlink, v.st_size, v.st_mtime_ns, v.st_ctime_ns)
        require(identity(st) == identity(after))
        return raw, identity(st), attrs, ahash
    finally:
        os.close(f)


def maintain(request, base='/'):
    require(set(request) == {'mode', 'profile'})
    mode, p = request['mode'], request['profile']
    require(mode in ('preview', 'apply', 'verify'))
    f, a = p['netplan'], p['authorized_keys']
    require(f['uid'] == f['gid'] == 0 and f['mode'] == 0o600 and a['uid'] == a['gid'] == 1000 and a['mode'] == 0o600)
    assignment = p.get('static_assignment')
    if assignment is not None:
        require(assignment['vm_id'] == assignment['uuid'] == p['uuid'] and assignment['node_id'] == p['source']['id'] and assignment['network'] == 'network:' + p['network'])
    data = postimage(p['mac'], assignment)
    require(digest(data) == f['after_sha256'] and f['before_sha256'] != f['after_sha256'] and a['before_sha256'] == a['after_sha256'])
    lock = os.open(os.path.join(base, 'run'), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    fds = []
    tmp = None
    tmp_identity = None
    try:
        fcntl.flock(lock, (fcntl.LOCK_EX if mode == 'apply' else fcntl.LOCK_SH) | fcntl.LOCK_NB)
        nd = parent(base, NETPLAN, 0)
        fds.append(nd)
        kd = parent(base, KEYS, 1000)
        fds.append(kd)
        raw, identity, attrs, ahash = read(nd, '50-cloud-init.yaml', f, 4096, (f['bytes'], len(data)), True)
        require(digest(raw) in (f['before_sha256'], f['after_sha256']) and ahash == f['xattrs_sha256'])
        keys, _, _, _ = read(kd, 'authorized_keys', a, 16384, (a['bytes'],))
        require(digest(keys) == a['before_sha256'])
        fps = []
        for line in keys.splitlines():
            parts = line.split()
            if not parts or parts[0].startswith(b'#'):
                continue
            # Metadata convenience only: preserve every byte, report supported
            # plain public-key lines; options/other schemas confer no access proof.
            if len(parts) < 2 or parts[0] not in (b'ssh-ed25519', b'ssh-rsa', b'ecdsa-sha2-nistp256'):
                continue
            fp = 'SHA256:' + base64.b64encode(hashlib.sha256(base64.b64decode(parts[1], validate=True)).digest()).decode().rstrip('=')
            if fp not in fps:
                fps.append(fp)
        require(1 <= len(fps) <= 8)
        changed = False
        if mode == 'apply' and digest(raw) != f['after_sha256']:
            name = '.clavirt-netplan-' + secrets.token_hex(12)
            out = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=nd)
            tmp = name
            created = os.fstat(out)
            tmp_identity = (created.st_dev, created.st_ino)
            try:
                os.fchown(out, f['uid'], f['gid'])
                os.fchmod(out, f['mode'])
                require(os.write(out, data) == len(data))
                for k, v in attrs.items():
                    os.setxattr(out, k, v)
                os.fsync(out)
            finally:
                os.close(out)
            again, current, _, current_attrs = read(nd, '50-cloud-init.yaml', f, 4096, (f['bytes'], len(data)), True)
            keys_again, _, _, _ = read(kd, 'authorized_keys', a, 16384, (a['bytes'],))
            require(current == identity and again == raw and current_attrs == ahash and keys_again == keys)
            current_tmp = os.stat(tmp, dir_fd=nd, follow_symlinks=False)
            require((current_tmp.st_dev, current_tmp.st_ino) == tmp_identity and stat.S_ISREG(current_tmp.st_mode) and current_tmp.st_nlink == 1)
            os.rename(tmp, '50-cloud-init.yaml', src_dir_fd=nd, dst_dir_fd=nd)
            tmp = None
            os.fsync(nd)
            changed = True
        if mode == 'verify' or (mode == 'apply' and not changed):
            os.fsync(nd)  # durability barrier only; no new publication on recovery
        after, _, _, after_attrs = read(nd, '50-cloud-init.yaml', f, 4096, (f['bytes'], len(data)), True)
        keys_after, _, _, _ = read(kd, 'authorized_keys', a, 16384, (a['bytes'],))
        require(keys_after == keys and after_attrs == ahash)
        if mode != 'preview':
            require(after == data)
        return dict(schema=1, mode=mode, netplan_sha256=digest(after), xattrs_sha256=after_attrs, authorized_keys_sha256=digest(keys_after), authorized_key_fingerprints=fps, changed=changed, verified=mode != 'preview', execution_granted=False)
    finally:
        if tmp is not None:
            try:
                st = os.stat(tmp, dir_fd=nd, follow_symlinks=False)
                if (st.st_dev, st.st_ino) == tmp_identity:
                    os.unlink(tmp, dir_fd=nd)  # only this worker's unpublished temp
            except OSError:
                pass
        for fd in fds:
            os.close(fd)
        os.close(lock)


if __name__ == '__main__':
    try:
        signal.alarm(30)
        raw = sys.stdin.buffer.read(65537)
        require(len(raw) <= 65536)
        print(json.dumps(maintain(json.loads(raw))))
    except Exception:
        print(json.dumps(dict(schema=1, error='configured guest network refused')))
        sys.exit(1)
