"""Read-only server identity checks for the stable Antigravity SSH Hub."""
from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct


WORKSPACE_ID = "agy-hub-ssh"
APP_DIR = "antigravity"
DISCOVERY_NAME = "ls_" + hashlib.sha256(WORKSPACE_ID.encode()).hexdigest()[:16] + ".json"


class AntigravityProbeError(Exception):
    """Unknown or unsafe state. Messages contain no response or credential data."""


@dataclass(frozen=True)
class AntigravityServer:
    home: Path
    pid: int
    start_time: str
    exe: str
    version: str
    http_port: int
    _csrf_token: str = field(repr=False)


def _is_private_group(gid, uid):
    try:
        import grp
        import pwd
    except ImportError:
        return False
    try:
        user = pwd.getpwuid(uid)
        if gid != user.pw_gid:
            return False
        group = grp.getgrgid(gid)
        if group.gr_name != user.pw_name or any(member != user.pw_name for member in group.gr_mem):
            return False
        return not any(entry.pw_uid != uid and entry.pw_gid == gid for entry in pwd.getpwall())
    except KeyError:
        return False


def _writable_by_others(st):
    if st.st_mode & 0o002:
        return True
    if st.st_mode & 0o020:
        return not _is_private_group(st.st_gid, os.getuid())
    return False


def _trusted(path, directory=False):
    st = path.lstat()
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    if not kind(st.st_mode) or st.st_uid != os.getuid() or _writable_by_others(st):
        raise AntigravityProbeError("ANTIGRAVITY_UNTRUSTED_PATH")
    return st


def _read_owned_file(path, limit):
    st = _trusted(path)
    if st.st_size > limit:
        raise AntigravityProbeError("ANTIGRAVITY_DISCOVERY_INVALID")
    fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        if not os.path.samestat(os.fstat(f.fileno()), st):
            raise AntigravityProbeError("ANTIGRAVITY_DISCOVERY_CHANGED")
        value = f.read(limit + 1)
    if len(value) > limit:
        raise AntigravityProbeError("ANTIGRAVITY_DISCOVERY_INVALID")
    return value


def _json_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate JSON field")
    return result


def _birth(proc):
    fields = (proc / "stat").read_text().rsplit(") ", 1)[1].split()
    if fields[0] in ("Z", "X"):
        raise AntigravityProbeError("ANTIGRAVITY_PROCESS_CHANGED")
    return fields[19]


def _valid_argv(argv, exe, version, token):
    # Match the shipped Hub's remoteLsArgs, regardless of option ordering.
    # The bootstrap may put its token in the environment or in an argv pair.
    expected = {
        "--standalone": None, "--persistent_mode": None, "--enable_sidecars": None,
        "--app_data_dir": APP_DIR, "--workspace_id": WORKSPACE_ID,
        "--override_ide_name": "antigravity", "--subclient_type": "hub",
        "--override_ide_version": version, "--override_user_agent_name": "antigravity",
        "--https_server_port": "0", "--api_server_url": "https://generativelanguage.googleapis.com",
        "--cloud_code_endpoint": "https://daily-cloudcode-pa.googleapis.com",
    }
    # Hub 2.42.0 explicitly requests an ephemeral HTTP port. Older builds omit it.
    if "--http_server_port" in argv:
        expected["--http_server_port"] = "0"
    if "--csrf_token" in argv:
        expected["--csrf_token"] = token
    if not argv or argv[0] != exe:
        return False
    args = iter(argv[1:])
    for name in args:
        if name not in expected:
            return False
        value = expected.pop(name)
        if value is not None and next(args, None) != value:
            return False
    return not expected


def _socket_inodes(proc):
    result = set()
    for fd in (proc / "fd").iterdir():
        try:
            target = os.readlink(str(fd))
        except FileNotFoundError:  # An unrelated connection closed during enumeration.
            continue
        if target.startswith("socket:[") and target.endswith("]"):
            result.add(target[8:-1])
    return result


def _owns_listener(server):
    # Only a live listener in the current network namespace can identify this server.
    # Linux encodes each IPv4/IPv6 address word in native byte order.
    ipv4 = b"\x7f\x00\x00\x01"
    mapped = bytes(10) + b"\xff\xff" + ipv4
    selected = []
    for table, addr in (("tcp", ipv4), ("tcp6", mapped)):
        loopback = "".join("%08X" % word[0] for word in struct.iter_unpack("=I", addr))
        local = "%s:%04X" % (loopback, server.http_port)
        remote = "0" * len(loopback) + ":0000"
        try:
            entries = open("/proc/self/net/" + table, encoding="ascii")
        except FileNotFoundError:
            if table == "tcp6":  # A kernel without IPv6 has no such table.
                continue
            raise
        with entries:
            next(entries)
            for row in entries:
                cells = row.split()
                if cells[1:4] == [local, remote, "0A"]:
                    selected.append((int(cells[7]), cells[9]))
    if len(selected) != 1 or selected[0][0] != os.getuid():
        return False
    return selected[0][1] in _socket_inodes(Path("/proc") / str(server.pid))


def inspect_server(home):
    """None only when the stable discovery path is absent; stale records raise."""
    home = Path(home)
    if not home.is_absolute():
        raise AntigravityProbeError("ANTIGRAVITY_HOME_INVALID")
    try:
        _trusted(home, directory=True)
        parent = home
        try:
            for part in (".gemini", APP_DIR, "daemon"):
                parent = parent / part
                _trusted(parent, directory=True)
            record = _read_owned_file(parent / DISCOVERY_NAME, 64 * 1024)
        except FileNotFoundError:
            return None
        data = json.loads(record, object_pairs_hook=_json_object)
        pid, port, version, token = (data[k] for k in ("pid", "httpPort", "lsVersion", "csrfToken"))
        if (type(pid) is not int or pid <= 1 or type(port) is not int or not 0 < port < 65536
                or not isinstance(version, str) or not re.fullmatch(r"[0-9A-Za-z][0-9A-Za-z._-]{0,127}", version)
                or not isinstance(token, str) or not re.fullmatch(r"[!-~]{1,512}", token)):
            raise AntigravityProbeError("ANTIGRAVITY_DISCOVERY_INVALID")
        # A shared/NFS home can contain a discovery record written on another host.
        try:
            owner = _read_owned_file(parent / (DISCOVERY_NAME + ".host"), 1024).decode().split()
            if owner != [os.uname().nodename, str(pid)]:
                raise AntigravityProbeError("ANTIGRAVITY_HOST_MISMATCH")
        except FileNotFoundError:
            pass  # Older versions do not write a host marker.
        proc = Path("/proc") / str(pid)
        birth = _birth(proc)
        uid_line = next(x for x in (proc / "status").read_text().splitlines() if x.startswith("Uid:"))
        if [int(x) for x in uid_line.split()[1:]] != [os.getuid()] * 4:
            raise AntigravityProbeError("ANTIGRAVITY_OWNER_MISMATCH")
        exe = os.readlink(str(proc / "exe"))
        install = home / ".antigravity-hub-server" / "bin"
        candidates = [install / (version + "-" + arch) / "language_server" for arch in ("x64", "arm64")]
        if Path(exe) not in candidates:
            raise AntigravityProbeError("ANTIGRAVITY_EXECUTABLE_MISMATCH")
        for directory in (install.parent, install, Path(exe).parent):
            _trusted(directory, directory=True)
        if not os.path.samestat(_trusted(Path(exe)), (proc / "exe").stat()):
            raise AntigravityProbeError("ANTIGRAVITY_EXECUTABLE_MISMATCH")
        argv = [os.fsdecode(arg) for arg in (proc / "cmdline").read_bytes().rstrip(b"\0").split(b"\0")]
        if not _valid_argv(argv, exe, version, token):
            raise AntigravityProbeError("ANTIGRAVITY_ARGUMENT_MISMATCH")
        server = AntigravityServer(home, pid, birth, exe, version, port, token)
        if not _owns_listener(server) or _birth(proc) != birth:
            raise AntigravityProbeError("ANTIGRAVITY_LISTENER_UNVERIFIED")
        return server
    except (OSError, ValueError, IndexError, KeyError, StopIteration, TypeError, RecursionError):
        raise AntigravityProbeError("ANTIGRAVITY_IDENTITY_UNVERIFIED") from None
