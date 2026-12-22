"""Switch an identified Antigravity SSH hub to the current proxy under its native install lock."""
import contextlib
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import select
import signal
import socket
import stat
import subprocess
import tempfile
import time


class RestartError(Exception):
    pass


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


def _writable_by_others(info):
    if info.st_mode & 0o002:
        return True
    if info.st_mode & 0o020:
        return not _is_private_group(info.st_gid, os.getuid())
    return False


# SHA-256 of the Hub 2.37/2.38 bootstrapScript.js keeper.
KEEPER_SHA256 = "f6e3afcfbec5cab205f31e7f1545d7bc9f98012728f4c21385b700dc2360bb15"


def _private_text(path):
    fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as handle:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise RestartError("ANTIGRAVITY_UNVERIFIED_NOTE")
        value = handle.read(2049)
        if len(value) > 2048:
            raise RestartError("ANTIGRAVITY_UNVERIFIED_NOTE")
        return value.decode().strip()


def _write_note(path, text):
    fd, tmp = tempfile.mkstemp(prefix=path.name + ".", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w") as handle:
            handle.write(text + "\n")
        os.replace(tmp, str(path))
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp)


@contextlib.contextmanager
def _install_lock(root, common):
    lock = root / "install.lock.d"
    try:
        lock.mkdir(mode=0o700)
    except FileExistsError:
        yield False
        return
    pidfile = lock / "pid"
    try:
        # Native bootstrap only breaks locks with a demonstrably exited PID/start pair.
        start, _ = common._process_stat(os.getpid())
        _write_note(pidfile, "%s %s %s" % (socket.gethostname(), os.getpid(), start))
        yield True
    finally:
        with contextlib.suppress(FileNotFoundError):
            pidfile.unlink()
        lock.rmdir()


def _keeper_spec(disc, server, common):
    host = socket.gethostname()
    if _private_text(Path(str(disc) + ".host")) != "%s %s" % (host, server.pid):
        raise RestartError("ANTIGRAVITY_HOST_MISMATCH")
    fields = _private_text(Path(str(disc) + ".keeper")).split()
    if len(fields) != 4 or fields[0] != host or fields[3] != str(server.pid):
        raise RestartError("ANTIGRAVITY_KEEPER_UNVERIFIED")
    keeper = common.read_process(int(fields[1]))
    args = keeper.argv
    program = keeper.env.get("AGY_KEEPER", "")
    if (keeper.uid != os.getuid() or any(uid != os.getuid() for uid in keeper.uids)
            or keeper.exe != os.path.realpath("/bin/sh") or keeper.start_time != fields[2]
            or len(args) != 11 or tuple(args[:7]) != ("/bin/sh", "-c", 'eval "$AGY_KEEPER"',
                                                      "agy-keeper", str(disc), host, str(server.pid))
            or not all(value.isascii() and value.isdigit() and 0 < int(value) <= 3600 for value in args[7:10])
            or hashlib.sha256(program.encode()).hexdigest() != KEEPER_SHA256):
        raise RestartError("ANTIGRAVITY_KEEPER_UNVERIFIED")
    return keeper


def _start_keeper(keeper, new_pid, home):
    args = list(keeper.argv)
    args[6] = str(new_pid)
    env = {"AGY_KEEPER": keeper.env["AGY_KEEPER"], "HOME": str(home), "PATH": "/usr/bin:/bin", "LC_ALL": "C"}
    return subprocess.Popen(args, executable=keeper.exe, cwd=str(home), env=env, stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, close_fds=True,
                            start_new_session=True, umask=0o077)


def _open_log(path, number, snapshot, resources, common):
    if str(path) != (snapshot.stdout_log if number == 1 else snapshot.stderr_log):
        raise RestartError("ANTIGRAVITY_LOG_CHANGED")
    fd = common._log_fd(str(path))
    resources.callback(os.close, fd)
    if not os.path.samestat(os.fstat(fd), os.stat("/proc/%d/fd/%d" % (snapshot.pid, number))):
        raise RestartError("ANTIGRAVITY_LOG_CHANGED")
    return fd


def _validate_token_source(snapshot, token):
    env_token = snapshot.env.get("ANTIGRAVITY_SERVER_CSRF_TOKEN")
    if "--csrf_token" in snapshot.argv:
        i = snapshot.argv.index("--csrf_token")
        valid = (snapshot.argv.count("--csrf_token") == 1 and i + 1 < len(snapshot.argv)
                 and snapshot.argv[i + 1] == token and env_token in (None, token))
    else:
        valid = env_token == token
    if not token or not valid:
        raise RestartError("ANTIGRAVITY_AUTH_SOURCE_UNKNOWN")


def _prepare(home, server, root, disc, resources, common):
    snapshot = common.read_process(server.pid)
    if ((snapshot.exe, snapshot.start_time) != (server.exe, server.start_time)
            or snapshot.cwd != str(home) or snapshot.uid != os.getuid()
            or any(uid != os.getuid() for uid in snapshot.uids)
            or any(Path(g).name.endswith(".service") for g in snapshot.cgroups)
            or any(snapshot.env.get(k) for k in ("INVOCATION_ID", "SYSTEMD_EXEC_PID", "NOTIFY_SOCKET",
                                                 "SUPERVISOR_ENABLED", "SUPERVISOR_PROCESS_NAME",
                                                 "S6_SERVICE_NAME", "S6_NOTIFICATION_FD", "RUNIT_SERVICE"))
            or os.readlink("/proc/%d/fd/0" % server.pid) != "/dev/null"):
        raise RestartError("ANTIGRAVITY_PROCESS_CHANGED")
    _validate_token_source(snapshot, server._csrf_token)
    keeper = _keeper_spec(disc, server, common)
    native = Path(snapshot.exe)
    binary = os.open(str(native), os.O_RDONLY | os.O_NOFOLLOW)
    resources.callback(os.close, binary)
    if not os.path.samestat(os.stat("/proc/%s/exe" % server.pid), os.fstat(binary)):
        raise RestartError("ANTIGRAVITY_BINARY_CHANGED")
    status = Path("/proc/%d/status" % server.pid).read_text()
    mask = re.search(r"(?m)^Umask:\s*([0-7]{4})$", status)
    if not mask:
        raise RestartError("ANTIGRAVITY_UMASK_UNKNOWN")
    log = root / "data" / ("ls-%s.log" % server.version)
    log_dir = log.parent.lstat()
    if not stat.S_ISDIR(log_dir.st_mode) or log_dir.st_uid != os.getuid() or _writable_by_others(log_dir):
        raise RestartError("ANTIGRAVITY_LOG_CHANGED")
    stdout = _open_log(log, 1, snapshot, resources, common)
    stderr = _open_log(log, 2, snapshot, resources, common)
    pidfd = os.pidfd_open(server.pid)
    resources.callback(os.close, pidfd)
    return snapshot, keeper, binary, int(mask.group(1), 8), stdout, stderr, pidfd


def _wait_exit(pidfd, timeout_ms):
    poller = select.poll()
    poller.register(pidfd, select.POLLIN)
    return any(events & select.POLLIN for _, events in poller.poll(timeout_ms))


def _start(home, disc, snapshot, keeper, binary, mask, stdout, stderr, environment, probe, stopped_pids):
    token = (snapshot.argv[snapshot.argv.index("--csrf_token") + 1] if "--csrf_token" in snapshot.argv
             else environment["ANTIGRAVITY_SERVER_CSRF_TOKEN"])
    # An install can replace the binary at its original path.
    child = subprocess.Popen(snapshot.argv, executable="/proc/self/fd/%d" % binary,
                             pass_fds=(binary,), cwd=snapshot.cwd, env=environment,
                             stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
                             start_new_session=True, umask=mask)
    try:
        # The native keeper uses this PID to claim its discovery record.
        _write_note(Path(str(disc) + ".host"), "%s %d" % (socket.gethostname(), child.pid))
        guardian = _start_keeper(keeper, child.pid, home)
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            if child.poll() is not None:
                raise RestartError("ANTIGRAVITY_START_FAILED")
            try:
                found = probe.inspect_server(home)
                mark = _private_text(Path(str(disc) + ".keeper")).split()
                if (found is not None and found.pid == child.pid and found.exe == snapshot.exe
                        and found._csrf_token == token
                        and len(mark) == 4 and mark[0] == socket.gethostname() and mark[3] == str(child.pid)
                        and (int(mark[1]) == guardian.pid or guardian.poll() == 0)):
                    return found
            except (probe.AntigravityProbeError, FileNotFoundError):
                pass
            time.sleep(0.2)
        raise RestartError("ANTIGRAVITY_START_UNCONFIRMED")
    except Exception:
        # A client may already have attached to a live replacement.
        if child.poll() is None:
            raise RestartError("ANTIGRAVITY_REPLACEMENT_RUNNING")
        stopped_pids.add(child.pid)
        raise


def _still_live(live):
    try:
        return live()
    except Exception:
        return False


def _vacant(disc, stopped_pids, probe):
    # Stale records must belong to one of the exited processes.
    try:
        record = json.loads(probe._read_owned_file(disc, 65536))
        if not isinstance(record, dict) or record.get("pid") not in stopped_pids:
            return False
    except FileNotFoundError:
        pass
    try:
        mark = _private_text(Path(str(disc) + ".host")).split()
        return len(mark) == 2 and mark[0] == socket.gethostname() and int(mark[1]) in stopped_pids
    except FileNotFoundError:
        return True


def _replace(home, server, url, live, probe, common, root, disc, resources):
    if probe.inspect_server(home) != server:
        return "CHANGED"
    snapshot, keeper, binary, mask, stdout, stderr, pidfd = _prepare(home, server, root, disc, resources, common)
    if all(snapshot.env.get(k) == url for k in common.PROXY_NAMES):
        return "CURRENT"
    target_env = dict(snapshot.env)
    target_env.update(dict.fromkeys(common.PROXY_NAMES, url))
    if "PROXYBRIDGE_INHERITED" in target_env:
        target_env["PROXYBRIDGE_INHERITED"] = url
    if target_env.get("ANTIGRAVITY_SERVER_CSRF_TOKEN") == server._csrf_token and "--csrf_token" not in snapshot.argv:
        target_env["ANTIGRAVITY_SERVER_CSRF_TOKEN"] = secrets.token_urlsafe(32)
    if not _still_live(live) or probe.inspect_server(home) != server or not common.same_process(snapshot):
        return "CHANGED"
    signal.pidfd_send_signal(pidfd, signal.SIGTERM)
    if not _wait_exit(pidfd, 20000):
        raise RestartError("ANTIGRAVITY_DID_NOT_EXIT")
    # Give the old keeper one polling interval to release its lease.
    for _ in range(min(int(keeper.argv[8]) + 2, 22) * 5):
        try:
            exited = common._old_exited(keeper)
        except (OSError, common.RefreshError):
            # Its cleanup is PID-scoped, so an unreadable keeper can time out.
            exited = False
        if exited:
            break
        time.sleep(0.2)
    stopped_pids = {server.pid}
    def launch(env):
        if not _vacant(disc, stopped_pids, probe):
            raise RestartError("ANTIGRAVITY_OTHER_SERVER")
        return _start(home, disc, snapshot, keeper, binary, mask, stdout, stderr, env, probe, stopped_pids)

    use_new = _still_live(live)
    try:
        found = launch(target_env if use_new else snapshot.env)
    except Exception as exc:
        # Roll back only when a concurrent or unconfirmed server cannot be running.
        if str(exc) not in ("ANTIGRAVITY_REPLACEMENT_RUNNING", "ANTIGRAVITY_OTHER_SERVER") and use_new:
            launch(snapshot.env)
        raise
    env = common.read_process(found.pid).env
    if use_new and all(env.get(k) == url for k in common.PROXY_NAMES):
        return "UPDATED"
    return "CHANGED"


def restart(home, server, url, live, probe, common):
    if not hasattr(os, "pidfd_open") or not hasattr(signal, "pidfd_send_signal"):
        return "UNSUPPORTED"
    root = Path(home) / ".antigravity-hub-server"
    disc = Path(home) / ".gemini" / "antigravity" / "daemon" / probe.DISCOVERY_NAME
    root_info = root.lstat()
    if not stat.S_ISDIR(root_info.st_mode) or root_info.st_uid != os.getuid() or _writable_by_others(root_info):
        raise RestartError("ANTIGRAVITY_ROOT_UNVERIFIED")
    with _install_lock(root, common) as acquired, contextlib.ExitStack() as resources:
        if not acquired or not _still_live(live):
            return "CHANGED"
        return _replace(home, server, url, live, probe, common, root, disc, resources)
