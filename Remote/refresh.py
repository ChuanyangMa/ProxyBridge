"""Refresh an idle user-owned Codex Unix listener."""
import base64
import errno
import hashlib
import json
import os
from pathlib import Path
import signal
import socket
import stat
import struct
import subprocess
import time
from dataclasses import dataclass, field

PROXY_NAMES = ("http_proxy", "https_proxy", "all_proxy", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY")
STOP_REQUESTED = False


class RefreshError(Exception):
    pass


@dataclass(frozen=True)
class ProcessSnapshot:
    pid: int
    uid: int
    start_time: str
    exe: str
    argv: tuple = field(repr=False)
    cwd: str
    env: dict = field(repr=False)
    stdout_log: str
    stderr_log: str
    uids: tuple = ()
    cgroups: tuple = ()


def _process_stat(pid):
    raw = Path("/proc/{}/stat".format(pid)).read_text()
    fields = raw.rsplit(") ", 1)[1].split()
    return fields[19], fields[0]


def _bounded_bytes(path, maximum):
    with open(str(path), "rb") as handle:
        value = handle.read(maximum + 1)
    if len(value) > maximum:
        raise RefreshError("DAEMON_IDENTITY_UNVERIFIED")
    return value


def _old_exited(snapshot):
    """Only positive exit evidence permits a replacement; unreadable is unknown."""
    try:
        birth, state = _process_stat(snapshot.pid)
        return birth != snapshot.start_time or state in ("Z", "X")
    except FileNotFoundError:
        return True
    except (OSError, ValueError, IndexError):
        raise RefreshError("DAEMON_EXIT_UNVERIFIED")


def default_socket_path():
    return Path.home() / ".codex/app-server-control/app-server-control.sock"


def read_process(pid):
    try:
        root = Path("/proc") / str(pid)
        before, state = _process_stat(pid)
        if state in ("Z", "X"):
            raise RefreshError("DAEMON_CHANGED")
        status = (root / "status").read_text()
        uid_line = next(line for line in status.splitlines() if line.startswith("Uid:"))
        uids = tuple(int(value) for value in uid_line.split()[1:])
        cmd = _bounded_bytes(root / "cmdline", 1024 * 1024)
        environ = _bounded_bytes(root / "environ", 4 * 1024 * 1024)
        cgroups = tuple(line.split(":", 2)[-1] for line in (root / "cgroup").read_text().splitlines())
        argv = tuple(os.fsdecode(value) for value in cmd.split(b"\0") if value)
        env = {}
        for item in environ.split(b"\0"):
            if not item:
                continue
            if b"=" not in item:
                raise RefreshError("DAEMON_ENV_UNVERIFIED")
            name, value = os.fsdecode(item).split("=", 1)
            if not name or name in env:
                raise RefreshError("DAEMON_ENV_UNVERIFIED")
            env[name] = value
        snapshot = ProcessSnapshot(pid, uids[0], before, os.readlink(str(root / "exe")), argv,
                                   os.readlink(str(root / "cwd")), env,
                                   os.readlink(str(root / "fd/1")), os.readlink(str(root / "fd/2")), uids, cgroups)
        if _process_stat(pid)[0] != before:
            raise RefreshError("DAEMON_CHANGED")
        return snapshot
    except RefreshError:
        raise
    except (OSError, ValueError, IndexError, StopIteration):
        raise RefreshError("DAEMON_IDENTITY_UNVERIFIED")


def validate_daemon(snapshot, peer_uid):
    uid = os.getuid()
    if snapshot.pid <= 1 or peer_uid != uid or snapshot.uid != uid or (snapshot.uids and any(value != uid for value in snapshot.uids)):
        raise RefreshError("DAEMON_OWNER_MISMATCH")
    if Path(snapshot.exe).name != "codex" or not snapshot.argv or Path(snapshot.argv[0]).name != "codex":
        raise RefreshError("DAEMON_IDENTITY_UNVERIFIED")
    args = list(snapshot.argv[1:])
    try:
        command = args.index("app-server")
    except ValueError:
        raise RefreshError("DAEMON_IDENTITY_UNVERIFIED")
    prefix = args[:command]
    while prefix:
        option = prefix.pop(0)
        if option in ("-c", "--config", "--enable", "--disable") and prefix:
            prefix.pop(0)
        elif option.startswith("--config=") or option.startswith("--enable=") or option.startswith("--disable="):
            continue
        else:
            raise RefreshError("DAEMON_IDENTITY_UNVERIFIED")
    suffix = args[command + 1:]
    if any(value in ("proxy", "daemon", "generate-ts", "generate-json-schema", "--stdio") for value in suffix):
        raise RefreshError("DAEMON_NOT_UNIX_LISTENER")
    listens = []
    for index, value in enumerate(suffix):
        if value == "--listen" and index + 1 < len(suffix):
            listens.append(suffix[index + 1])
        elif value.startswith("--listen="):
            listens.append(value.split("=", 1)[1])
    if len(listens) != 1 or listens[0] not in ("unix://", "unix://" + str(default_socket_path())):
        raise RefreshError("DAEMON_NOT_UNIX_LISTENER")
    if not os.path.isabs(snapshot.exe) or not os.path.isabs(snapshot.cwd) or snapshot.exe.endswith(" (deleted)") or snapshot.cwd.endswith(" (deleted)"):
        raise RefreshError("DAEMON_IDENTITY_UNVERIFIED")
    # A service supervisor may restart the process independently; do not compete.
    supervised = ("INVOCATION_ID", "SYSTEMD_EXEC_PID", "NOTIFY_SOCKET", "SUPERVISOR_ENABLED",
                  "SUPERVISOR_PROCESS_NAME", "S6_SERVICE_NAME", "S6_NOTIFICATION_FD", "RUNIT_SERVICE")
    if any(Path(group).name.endswith(".service") for group in snapshot.cgroups) or any(snapshot.env.get(name) for name in supervised):
        raise RefreshError("DAEMON_SUPERVISED")


def same_process(snapshot):
    try:
        now = read_process(snapshot.pid)
        return (now.pid, now.uid, now.uids, now.start_time, now.exe, now.argv, now.cwd) == (snapshot.pid, snapshot.uid, snapshot.uids, snapshot.start_time, snapshot.exe, snapshot.argv, snapshot.cwd)
    except RefreshError:
        return False


class RpcClient:
    def __init__(self, path, expected=None):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(5)
        self.buffer = b""
        self.identity = 0
        self.deadline = time.monotonic() + 5
        try:
            self.sock.connect(str(path))
            self.pid, self.uid, _ = struct.unpack("3i", self.sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            if self.uid != os.getuid():
                raise RefreshError("DAEMON_OWNER_MISMATCH")
            snapshot = read_process(self.pid)
            validate_daemon(snapshot, self.uid)
            if expected is not None and (snapshot.pid != expected.pid or snapshot.start_time != expected.start_time or not same_process(expected)):
                raise RefreshError("DAEMON_CHANGED")
            key = base64.b64encode(os.urandom(16)).decode("ascii")
            self.sock.sendall(("GET / HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: " + key + "\r\nSec-WebSocket-Version: 13\r\n\r\n").encode("ascii"))
            while b"\r\n\r\n" not in self.buffer:
                chunk = self._recv(4096)
                if not chunk or len(self.buffer) + len(chunk) > 65536:
                    raise RefreshError("STATE_UNKNOWN")
                self.buffer += chunk
            header, self.buffer = self.buffer.split(b"\r\n\r\n", 1)
            lines = header.decode("latin1").split("\r\n")
            headers = {key.lower(): value.strip() for key, value in (line.split(":", 1) for line in lines[1:] if ":" in line)}
            accepted = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")).digest()).decode("ascii")
            if " 101 " not in lines[0] or headers.get("sec-websocket-accept") != accepted:
                raise RefreshError("STATE_UNKNOWN")
            self.request("initialize", {"clientInfo": {"name": "ProxyBridge", "version": ""}, "capabilities": {"experimentalApi": True}})
            self.send({"method": "initialized", "params": {}})
        except Exception:
            self.close()
            raise

    def _remaining(self):
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise RefreshError("STATE_UNKNOWN")
        self.sock.settimeout(remaining)

    def _recv(self, size):
        self._remaining()
        return self.sock.recv(size)

    def read_exact(self, size):
        while len(self.buffer) < size:
            chunk = self._recv(max(4096, size - len(self.buffer)))
            if not chunk:
                raise RefreshError("STATE_UNKNOWN")
            self.buffer += chunk
        result, self.buffer = self.buffer[:size], self.buffer[size:]
        return result

    def frame(self, payload, opcode=1):
        length = len(payload)
        if length < 126:
            header = bytes([0x80 | opcode, 0x80 | length])
        elif length < 65536:
            header = bytes([0x80 | opcode, 0x80 | 126]) + struct.pack("!H", length)
        else:
            header = bytes([0x80 | opcode, 0x80 | 127]) + struct.pack("!Q", length)
        mask = os.urandom(4)
        self._remaining()
        self.sock.sendall(header + mask + bytes(value ^ mask[index % 4] for index, value in enumerate(payload)))

    def send(self, packet):
        self.frame(json.dumps(packet, separators=(",", ":")).encode("utf8"))

    def receive(self):
        chunks, total = [], 0
        while True:
            self._remaining()
            first, second = self.read_exact(2)
            opcode, length = first & 15, second & 127
            if first & 0x70 or second & 0x80:
                raise RefreshError("STATE_UNKNOWN")
            if length == 126:
                length = struct.unpack("!H", self.read_exact(2))[0]
            elif length == 127:
                length = struct.unpack("!Q", self.read_exact(8))[0]
            if length > 8 * 1024 * 1024:
                raise RefreshError("STATE_UNKNOWN")
            payload = self.read_exact(length)
            if opcode == 9:
                self.frame(payload, 10)
                continue
            if opcode == 10:
                continue
            if opcode not in (0, 1):
                raise RefreshError("STATE_UNKNOWN")
            chunks.append(payload)
            total += length
            if total > 8 * 1024 * 1024:
                raise RefreshError("STATE_UNKNOWN")
            if first & 0x80:
                return json.loads(b"".join(chunks))

    def request(self, method, params):
        if method not in ("initialize", "thread/loaded/list", "thread/read"):
            raise RefreshError("RPC_NOT_ALLOWED")
        self.identity += 1
        identity = self.identity
        self.deadline = time.monotonic() + 8
        self.send({"id": identity, "method": method, "params": params})
        while time.monotonic() < self.deadline:
            packet = self.receive()
            if "method" in packet and "id" in packet:
                raise RefreshError("STATE_UNKNOWN")
            if packet.get("id") == identity:
                if "error" in packet or not isinstance(packet.get("result"), dict):
                    raise RefreshError("STATE_UNKNOWN")
                return packet["result"]
        raise RefreshError("STATE_UNKNOWN")

    def close(self):
        self.sock.close()


def _loaded_ids(client):
    cursor, result, seen = None, [], set()
    for unused in range(100):
        response = client.request("thread/loaded/list", {"cursor": cursor, "limit": 100})
        data = response.get("data")
        if not isinstance(data, list) or any(not isinstance(value, str) for value in data):
            raise RefreshError("STATE_UNKNOWN")
        result.extend(data)
        cursor = response.get("nextCursor")
        if cursor is None:
            return set(result)
        if not isinstance(cursor, str) or cursor in seen:
            raise RefreshError("STATE_UNKNOWN")
        seen.add(cursor)
    raise RefreshError("STATE_UNKNOWN")


def probe_idle(client):
    before = _loaded_ids(client)
    for thread_id in before:
        result = client.request("thread/read", {"threadId": thread_id, "includeTurns": False})
        thread = result.get("thread", {})
        if not isinstance(thread, dict) or thread.get("id") != thread_id or not isinstance(thread.get("status"), dict):
            raise RefreshError("STATE_UNKNOWN")
        status = thread.get("status", {}).get("type")
        if status == "active":
            return False
        if status not in ("idle", "notLoaded"):
            raise RefreshError("STATE_UNKNOWN")
    return before == _loaded_ids(client)


def _proxy_matches(snapshot, proxy_env):
    return all(snapshot.env.get(name) == proxy_env[name] for name in PROXY_NAMES)


def _log_fd(path):
    if not path or not os.path.isabs(path) or path.endswith(" (deleted)"):
        raise RefreshError("DAEMON_LOG_UNVERIFIED")
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW | os.O_CLOEXEC)
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid():
        os.close(fd)
        raise RefreshError("DAEMON_LOG_UNVERIFIED")
    return fd


def _current_listener(socket_path):
    probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    probe.settimeout(2)
    try:
        probe.connect(str(socket_path))
        pid, uid, unused = struct.unpack("3i", probe.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        if uid != os.getuid():
            raise RefreshError("DAEMON_OWNER_MISMATCH")
        snapshot = read_process(pid)
        validate_daemon(snapshot, uid)
        return snapshot
    except OSError as error:
        if error.errno in (errno.ENOENT, errno.ECONNREFUSED):
            return None
        raise RefreshError("DAEMON_SOCKET_UNVERIFIED")
    finally:
        probe.close()


def _launch(snapshot, environment, stdout_fd, stderr_fd):
    return subprocess.Popen(list(snapshot.argv), executable=snapshot.exe, cwd=snapshot.cwd, env=environment,
                            stdin=subprocess.DEVNULL, stdout=stdout_fd, stderr=stderr_fd,
                            close_fds=True, start_new_session=True)


def restart_daemon(snapshot, proxy_env, live, socket_path):
    """Commit phase: signals are deferred until a stopped service is recovered."""
    stdout_fd = stderr_fd = process_fd = None
    terminated = False
    replacement = None
    try:
        process_fd = os.pidfd_open(snapshot.pid)
        stdout_fd = _log_fd(snapshot.stdout_log)
        stderr_fd = _log_fd(snapshot.stderr_log)
        for fd, index in ((stdout_fd, 1), (stderr_fd, 2)):
            if not os.path.samestat(os.fstat(fd), os.stat("/proc/%s/fd/%s" % (snapshot.pid, index))):
                raise RefreshError("DAEMON_LOG_UNVERIFIED")
        final = RpcClient(socket_path, snapshot)
        try:
            if not probe_idle(final):
                raise RefreshError("DAEMON_BECAME_BUSY")
            if STOP_REQUESTED or not live() or not same_process(snapshot):
                raise RefreshError("SESSION_CHANGED")
            validate_daemon(read_process(snapshot.pid), final.uid)
            if not same_process(snapshot):
                raise RefreshError("DAEMON_CHANGED")
            signal.pidfd_send_signal(process_fd, signal.SIGTERM)
            terminated = True
        finally:
            final.close()
        deadline = time.monotonic() + 10
        while not _old_exited(snapshot) and time.monotonic() < deadline:
            time.sleep(0.1)
        if not _old_exited(snapshot):
            raise RefreshError("DAEMON_DID_NOT_EXIT")
        # Never start a duplicate if the desktop or another owner already replaced it.
        existing = _current_listener(socket_path)
        if existing is not None:
            return
        environment = dict(snapshot.env)
        use_new = False
        try:
            use_new = not STOP_REQUESTED and live()
        except Exception:
            pass
        if use_new:
            environment.update(proxy_env)
        replacement = _launch(snapshot, environment, stdout_fd, stderr_fd)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            listener = _current_listener(socket_path)
            if listener is not None:
                if listener.pid == replacement.pid and use_new and not _proxy_matches(listener, proxy_env):
                    raise RefreshError("DAEMON_PROXY_MISMATCH")
                return
            if replacement.poll() is not None:
                raise RefreshError("DAEMON_START_FAILED")
            time.sleep(0.2)
        raise RefreshError("DAEMON_START_UNCONFIRMED")
    except Exception:
        # Restore the original environment if replacement failed after termination.
        if terminated and (replacement is None or replacement.poll() is not None):
            try:
                if _old_exited(snapshot) and _current_listener(socket_path) is None and stdout_fd is not None and stderr_fd is not None:
                    _launch(snapshot, dict(snapshot.env), stdout_fd, stderr_fd)
            except Exception:
                pass
        raise
    finally:
        for fd in (stdout_fd, stderr_fd, process_fd):
            if fd is not None:
                os.close(fd)


def refresh(live, proxy_url, timeout=600, interval=5):
    if not hasattr(os, "pidfd_open") or not hasattr(signal, "pidfd_send_signal"):
        return
    proxy_env = dict.fromkeys(PROXY_NAMES, proxy_url)
    socket_path = default_socket_path()
    deadline = time.monotonic() + timeout
    while True:
        if STOP_REQUESTED or not live():
            raise RefreshError("REFRESH_CANCELLED")
        try:
            client = RpcClient(socket_path)
        except OSError as error:
            if error.errno == errno.ENOENT:
                return
            raise RefreshError("STATE_UNKNOWN")
        try:
            snapshot = read_process(client.pid)
            validate_daemon(snapshot, client.uid)
            if _proxy_matches(snapshot, proxy_env):
                return
            idle = probe_idle(client)
        finally:
            client.close()
        if idle:
            try:
                restart_daemon(snapshot, proxy_env, live, socket_path)
                return
            except RefreshError as error:
                if str(error) != "DAEMON_BECAME_BUSY":
                    raise
        if time.monotonic() >= deadline:
            raise RefreshError("DAEMON_BUSY_TIMEOUT")
        time.sleep(interval)
