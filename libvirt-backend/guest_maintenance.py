"""Fixed QGA payload. No HTTP-controlled commands, paths or replacement bytes."""
import fcntl
import hashlib
import json
import os
import signal
import stat
import sys


def require(value, message):
    if not value:
        raise RuntimeError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def directory(base, path, uid):
    """Hold canonical parent descriptors; refuse writable/symlink ancestors."""
    fd = os.open(base, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for part in path.strip('/').split('/')[:-1]:
            require(part not in ('', '.', '..'), 'noncanonical guest path')
            nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = nxt
            st = os.fstat(fd)
            require(st.st_uid in (0, uid) and not st.st_mode & 0o022,
                    'unsafe guest directory')
        return fd
    except BaseException:
        os.close(fd)
        raise


def read_file(fd, name, pin):
    f = os.open(name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=fd)
    try:
        st = os.fstat(f)
        require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and
                st.st_uid == pin['uid'] and st.st_gid == pin['gid'] and
                stat.S_IMODE(st.st_mode) == pin['mode'] and st.st_size <= 1048576 and
                (not pin.get('bytes') or st.st_size == pin['bytes']),
                'guest file identity or size differs')
        data = b''
        while len(data) <= 1048576:
            chunk = os.read(f, min(65536, 1048577 - len(data)))
            if not chunk:
                break
            data += chunk
        require(len(data) <= 1048576, 'guest file exceeds limit')
        return data, st
    finally:
        os.close(f)


def pickle_shape(data):
    # Disassemble only. No pickle.load(s), GLOBAL resolution or object creation.
    import pickletools
    require(2 <= len(data) <= 1048576 and data[:2] in
            (b'\x80\x02', b'\x80\x03', b'\x80\x04', b'\x80\x05'),
            'unsupported pickle protocol')
    ops = []
    for op, arg, pos in pickletools.genops(data):
        require(len(ops) < 4096 and op.proto <= data[1] and
                (op.name != 'PROTO' or pos == 0) and
                op.name not in ('NEXT_BUFFER', 'READONLY_BUFFER'),
                'pickle opcode or resource bound')
        ops.append((op.name, arg, pos))
    require(ops and ops[-1][0] == 'STOP' and ops[-1][2] + 1 == len(data),
            'pickle trailing data or missing STOP')
    boundaries = {pos for _, _, pos in ops} | {len(data)}
    frame_end = 0
    for name, arg, pos in ops:
        if name == 'FRAME':
            require(pos >= frame_end and pos + 9 + arg in boundaries and
                    pos + 9 + arg <= len(data), 'invalid pickle frame')
            frame_end = pos + 9 + arg

    class Discard:
        def write(self, text):
            return len(text)

    # Stack/memo sanity without executing REDUCE/GLOBAL. Disassembly contains
    # private data and is always discarded, never sent to stdout or a file.
    pickletools.dis(data, out=Discard())
    return ops


def pickle_postimage(data, old, new, matches):
    require(len(new) <= len(old) and 1 <= matches <= 8 and
            data.count(old) == matches, 'pickle public-key count differs')
    before = pickle_shape(data)
    allowed = {'BINUNICODE', 'SHORT_BINUNICODE', 'BINUNICODE8',
               'BINSTRING', 'SHORT_BINSTRING', 'BINBYTES', 'SHORT_BINBYTES', 'BINBYTES8'}
    literal_matches = 0
    for name, arg, _ in before:
        if name in allowed:
            if isinstance(arg, str):
                count = arg.count(old.decode('utf-8'))
                if count:
                    require('\x00' not in arg, 'opaque pickle target literal')
                literal_matches += count
            elif isinstance(arg, bytes):
                count = arg.count(old)
                if count:
                    require(b'\x00' not in arg, 'opaque pickle target literal')
                    arg.decode('utf-8')
                literal_matches += count
    require(literal_matches == matches, 'key outside supported pickle literals')
    out = data.replace(old, new + b' ' * (len(old) - len(new)))
    after = pickle_shape(out)
    require(len(out) == len(data) and old.split()[1] not in out and
            [(name, pos) for name, _, pos in before] ==
            [(name, pos) for name, _, pos in after], 'pickle layout or revocation differs')
    return out


def postimage(data, pin, old, new, access=b''):
    if pin['kind'] == 'cloud_init_pickle':
        require(pin['action'] == 'replace_fixed_width', 'unsupported pickle action')
        out = pickle_postimage(data, old, new, pin['matches'])
        require(digest(out) == pin['after_sha256'], 'pickle postimage hash differs')
        return out
    require(b'\x00' not in data, 'binary text cache is unsupported')
    data.decode('utf-8')
    require(data.count(old) == pin['matches'], 'guest key count differs')
    if pin['action'] == 'append_access':
        require(pin['kind'] == 'authorized_keys' and
                pin['path'] == '/home/ansible/.ssh/authorized_keys' and
                pin['matches'] == 0 and 0 < len(data) <= 16384 and
                data.endswith(b'\n') and 0 < len(access) <= 512 and
                access.startswith(b'ssh-ed25519 ') and
                not any(c in access for c in (b'\r', b'\n', b'\x00', b'\t')) and
                len(access.split()) >= 2 and access.split()[1] not in data,
                'additional access key preimage differs')
        # Preserve every existing byte; append one configured complete line.
        out = data + access + b'\n'
    elif pin['action'] == 'remove':
        require(pin['kind'] == 'authorized_keys', 'cache removal unsupported')
        lines = data.splitlines(keepends=True)
        require(sum(line.rstrip(b'\r\n') == old for line in lines) == pin['matches'],
                'authorized key must occupy a complete line')
        out = b''.join(line for line in lines if line.rstrip(b'\r\n') != old)
    elif pin['action'] == 'replace':
        if pin['kind'] == 'authorized_keys':
            require(sum(line == old for line in data.splitlines()) == pin['matches'],
                    'authorized key must occupy a complete line')
        out = data.replace(old, new)
    else:
        require(pin['action'] == 'verify', 'unsupported guest action')
        out = data
    require(digest(out) == pin['after_sha256'] and old.split()[1] not in out,
            'guest postimage hash or revocation differs')
    if pin['kind'] == 'authorized_keys':
        require(new in out.splitlines(), 'replacement login key missing')
    return out


def maintain(request, base='/'):
    """base is a local test seam; the QGA entry point always uses /."""
    require(set(request) == {'mode', 'profile'}, 'invalid guest request')
    mode = request['mode']
    require(mode in ('preview', 'apply', 'verify'), 'invalid guest mode')
    profile = request['profile']
    old, new = profile['old_key'].encode(), profile['new_key'].encode()
    access = profile.get('access_key', '').encode()
    # Lock an existing inode, so preview creates no lock file or guest marker.
    lock = os.open(os.path.join(base, 'run'), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(lock, (fcntl.LOCK_EX if mode == 'apply' else fcntl.LOCK_SH) | fcntl.LOCK_NB)
        prepared = []
        try:
            # Validate the entire set before publishing the first replacement.
            for pin in profile['files']:
                fd = directory(base, pin['path'], pin['uid'])
                try:
                    name = pin['path'].split('/')[-1]
                    data, st = read_file(fd, name, pin)
                    h = digest(data)
                    require(h in (pin['before_sha256'], pin['after_sha256']),
                            'unknown guest preimage')
                    if h == pin['after_sha256']:
                        require(old.split()[1] not in data, 'revoked key remains')
                        if pin['kind'] == 'cloud_init_pickle':
                            pickle_shape(data)
                        if pin['kind'] == 'authorized_keys':
                            require(new in data.splitlines(), 'replacement login key missing')
                            if pin['action'] == 'append_access':
                                require(access and data.splitlines().count(access) == 1,
                                        'additional login key missing')
                        after = data
                    else:
                        require(mode != 'verify', 'guest cleanup is incomplete')
                        after = postimage(data, pin, old, new, access)
                    prepared.append((fd, name, pin, data, after, st))
                except BaseException:
                    os.close(fd)
                    raise
            for fd, name, pin, data, after, st in prepared:
                if mode != 'apply' or data == after:
                    continue
                # Re-read through the held parent and refuse concurrent guest writes.
                current, now = read_file(fd, name, pin)
                require(current == data and (now.st_dev, now.st_ino) == (st.st_dev, st.st_ino),
                        'guest file changed before publication')
                tmp = '.clavirt-key-' + os.urandom(16).hex()
                out = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                              0o600, dir_fd=fd)
                try:
                    os.fchown(out, st.st_uid, st.st_gid)
                    # Preserve ACL/security xattrs, then the original permission bits.
                    src = os.open(name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=fd)
                    try:
                        source_stat = os.fstat(src)
                        require(stat.S_ISREG(source_stat.st_mode) and
                                (source_stat.st_dev, source_stat.st_ino) == (st.st_dev, st.st_ino),
                                'guest xattr source changed')
                        for key in os.listxattr(src):
                            os.setxattr(out, key, os.getxattr(src, key))
                    finally:
                        os.close(src)
                    os.fchmod(out, stat.S_IMODE(st.st_mode))
                    with os.fdopen(os.dup(out), 'wb') as stream:
                        stream.write(after)
                        stream.flush()
                    os.fsync(out)
                    current, now = read_file(fd, name, pin)
                    require(current == data and (now.st_dev, now.st_ino) == (st.st_dev, st.st_ino),
                            'guest file changed during publication')
                    os.rename(tmp, name, src_dir_fd=fd, dst_dir_fd=fd)
                    os.fsync(fd)
                finally:
                    os.close(out)
                    # An interrupted temporary preimage is never made: temp holds postimage only.
                    try:
                        os.unlink(tmp, dir_fd=fd)
                    except FileNotFoundError:
                        pass
            if mode != 'preview':
                for fd, name, pin, _, _, _ in prepared:
                    data, _ = read_file(fd, name, pin)
                    require(digest(data) == pin['after_sha256'] and old.split()[1] not in data,
                            'guest final verification failed')
            return {'schema': 1, 'mode': mode, 'files': len(prepared),
                    'verified': mode != 'preview', 'execution_granted': False}
        finally:
            for item in prepared:
                os.close(item[0])
    finally:
        os.close(lock)


if __name__ == '__main__':
    try:
        # Guest-side bound survives loss/cancellation of the host RPC.
        signal.alarm(30)
        raw = sys.stdin.buffer.read(65537)
        require(len(raw) <= 65536, 'guest request too large')
        print(json.dumps(maintain(json.loads(raw))))
    except Exception:
        # No file bodies, public-key lines or raw guest errors in HTTP/log output.
        print(json.dumps({'schema': 1, 'error': 'guest maintenance refused or incomplete'}))
        sys.exit(1)
