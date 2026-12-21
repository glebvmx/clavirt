"""Fixed guest-agent payload for the dedicated Traefik VM."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import time

ROOT = Path("/etc/clavirt-alb")
STATIC = ROOT / "traefik.yaml"
DYNAMIC = ROOT / "dynamic" / "routes.yaml"
PROGRESS = ROOT / "pending"
APPLIED = ROOT / "applied"
CASES = (STATIC, DYNAMIC)
UNIT = "clavirt-alb.service"
TRAEFIK = Path("/usr/local/bin/traefik")
MAX_CONFIG = 384 << 10


def protected_dir(path):
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise ValueError("private directory required")


def read(path, max_bytes):
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    with os.fdopen(descriptor, "rb") as fp:
        info = os.fstat(fp.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022 or info.st_size > max_bytes:
            raise ValueError("configured file ownership differs")
        data = fp.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise ValueError("configured file exceeds bound")
        return data


def binary_digest():
    fd = os.open(TRAEFIK, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as fp:
        info = os.fstat(fp.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022 or info.st_size > 256 << 20:
            raise ValueError("Traefik executable ownership differs")
        return hashlib.file_digest(fp, "sha256").hexdigest()


def persist(path, content, mode=0o644):
    if content is None:
        path.unlink(missing_ok=True)
    else:
        fd, tmp = tempfile.mkstemp(dir=path.parent)
        try:
            with os.fdopen(fd, "wb") as fp:
                os.fchmod(fp.fileno(), mode)
                fp.write(content)
                fp.flush()
                os.fsync(fp.fileno())
            os.replace(tmp, path)
        finally:
            Path(tmp).unlink(missing_ok=True)
    directory = os.open(path.parent, os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def service(*args, check=True):
    return subprocess.run(
        ["/usr/bin/systemctl", *args, UNIT], capture_output=True, timeout=8, check=check
    )


def documents(image):
    if image is None:
        return None, None
    files = tuple(image[key].encode() for key in ("static", "dynamic"))
    if any(not data or len(data) > MAX_CONFIG for data in files):
        raise ValueError("missing or oversized ALB documents")
    return files


def image_receipt(image):
    if image is None:
        return None
    return hashlib.sha256(json.dumps(image, sort_keys=True).encode()).hexdigest().encode()


def load_certificate(label):
    if not re.fullmatch(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?", label):
        raise ValueError("invalid ALB certificate reference")
    crt = ROOT / "certificates" / (label + ".crt")
    key = ROOT / "certificates" / (label + ".key")
    protected_dir(crt.parent)
    if read(crt, 128 << 10) is None or read(key, 128 << 10) is None:
        raise ValueError("configured ALB certificate material unavailable")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(crt, key)
    return crt


def certificate(image):
    overrides = image.get("host_certificates", {})
    if not set(overrides).issubset(image["hostnames"]):
        raise ValueError("unexpected hostname in TLS configuration")
    contexts = {}
    hosts = {}
    for host in image["hostnames"]:
        label = overrides.get(host, image["certificate_ref"])
        if label not in contexts:
            crt = load_certificate(label)
            context = ssl.create_default_context(cafile=crt)
            context.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
            pem = crt.read_text().split("-----END CERTIFICATE-----", 1)[0] + "-----END CERTIFICATE-----"
            contexts[label] = context, ssl.PEM_cert_to_DER_cert(pem[pem.index("-----BEGIN CERTIFICATE-----"):])
        hosts[host] = contexts[label]
    return hosts


def verify_serving(image, certificates):
    deadline = time.monotonic() + 4
    while time.monotonic() < deadline:
        try:
            for hostname in image["hostnames"]:
                if time.monotonic() >= deadline:
                    raise ValueError("TLS verification exceeded its deadline")
                context, leaf = certificates[hostname]
                with socket.create_connection((image["ip"], 443), timeout=0.5) as peer:
                    with context.wrap_socket(peer, server_hostname=hostname) as stream:
                        if stream.getpeercert(binary_form=True) != leaf:
                            raise ValueError("active certificate differs from the selected leaf")
            for port in (80, 2222):
                with socket.create_connection((image["ip"], port), timeout=0.5):
                    pass
            return
        except OSError:
            time.sleep(0.15)
    raise ValueError("configured ALB listeners did not start")


def apply(image, current):
    desired = documents(image)
    if image is None:
        if service("is-active", check=False).returncode == 0:
            service("stop")
    else:
        crt = certificate(image)
    for path, existing, target in zip(CASES, current, desired):
        if existing != target:
            persist(path, target)
    if image is not None:
        service("restart")
        verify_serving(image, crt)
    persist(APPLIED, image_receipt(image), 0o600)


def run(command):
    protected_dir(ROOT)
    protected_dir(DYNAMIC.parent)
    if binary_digest() != command["binary_sha256"]:
        raise ValueError("Traefik binary differs from the pinned image")
    if service("show", "--property=LoadState", "--value").stdout.strip() != b"loaded":
        raise ValueError("dedicated Traefik unit unavailable")

    lock = os.open(ROOT / "lock", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(lock, "rb") as fp:
        info = os.fstat(fp.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
            raise ValueError("private Traefik lock required")
        fcntl.flock(fp, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return execute_locked(command)


def execute_locked(command):
    before, after = command["before"], command["after"]
    prev, wanted = documents(before), documents(after)
    current = tuple(read(path, MAX_CONFIG) for path in CASES)
    receipt = hashlib.sha256(json.dumps([before, after], sort_keys=True).encode()).hexdigest().encode()
    pending = read(PROGRESS, 128)
    if pending not in (None, receipt):
        raise ValueError("different guest intent still needs readback")
    active = service("is-active", check=False).returncode == 0
    installed = read(APPLIED, 128)
    previous_receipt, desired_receipt = image_receipt(before), image_receipt(after)
    is_before = current == prev and active == (before is not None) and installed == previous_receipt
    is_after = current == wanted and active == (after is not None) and installed == desired_receipt
    if is_after and (pending is not None or prev != wanted):
        if after is not None:
            verify_serving(after, certificate(after))
        if command["mode"] == "apply" and pending is not None:
            persist(PROGRESS, None)
        return "after"
    if not is_before and (
        pending is None or installed not in (previous_receipt, desired_receipt)
        or any(got not in (a, b) for got, a, b in zip(current, prev, wanted))
    ):
        raise ValueError("guest files match neither authorized image")
    if command["mode"] == "observe":
        if after is not None:
            certificate(after)
        return "before" if is_before else "staged"
    if command["mode"] != "apply":
        raise ValueError("invalid guest command")
    try:
        persist(PROGRESS, receipt, 0o600)
        apply(after, current)
    except (OSError, ValueError, subprocess.SubprocessError):
        observed = tuple(read(path, MAX_CONFIG) for path in CASES)
        if all(got in (a, b) for got, a, b in zip(observed, prev, wanted)):
            apply(before, observed)
            persist(PROGRESS, None)
        raise
    persist(PROGRESS, None)
    return "after"


if __name__ == "__main__":
    try:
        raw = sys.stdin.buffer.read((2 << 20) + 1)
        if len(raw) > 2 << 20:
            raise ValueError("request exceeds bound")
        print(json.dumps({"state": run(json.loads(raw))}))
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        sys.exit(1)
