import contextlib
import fcntl
import os
from pathlib import Path
import re
import select
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
import types


class SetupError(Exception):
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


def listeners():
    for table in (Path("/proc/net/tcp"), Path("/proc/net/tcp6")):
        if table.name == "tcp6" and not table.exists():
            continue
        for line in table.read_text().splitlines()[1:]:
            row = line.split()
            if row[3] == "0A":
                yield row[1], row[9]


def listener(port):
    address = "0100007F:%04X" % port
    matches = [(addr, inode) for addr, inode in listeners() if addr.endswith(address[8:])]
    if not matches:
        raise SetupError("转发连接已结束")
    if len(matches) != 1 or matches[0][0] != address or not matches[0][1].isdigit() or matches[0][1] == "0":
        raise SetupError("转发端口未独占绑定到 127.0.0.1，请检查 sshd 的 GatewayPorts")
    return matches[0]


def probe(port, username, password):
    binary = shutil.which("curl")
    if not binary:
        raise SetupError("服务器需要安装 curl")
    config = ('proxy = "http://127.0.0.1:%d"\nproxy-user = "%s:%s"\n' % (port, username, password))
    try:
        result = subprocess.run([binary, "-q", "--config", "-", "--noproxy", "", "--connect-timeout", "8",
                                 "--max-time", "20", "-s", "-o", "/dev/null", "-w", "%{http_code}", "https://example.com/"],
                                input=config.encode(), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=22)
    except subprocess.TimeoutExpired:
        raise SetupError("代理连通性验证超时") from None
    code = result.stdout.decode("ascii", errors="replace")
    if result.returncode or not re.fullmatch(r"[23][0-9]{2}", code):
        raise SetupError("代理连通性验证失败，请检查本机代理能否访问 https://example.com")
    return code


def safe_target(home, path, directory=False):
    target = path.resolve(strict=False)
    if target == home or home not in target.parents:
        raise SetupError("配置路径指向其他目录，请检查主目录中的符号链接")
    private_parent = not (home.stat().st_mode & 0o011)
    parent = home
    for part in target.relative_to(home).parts:
        parent /= part
        if parent.exists():
            info = parent.stat()
            required = stat.S_ISDIR if parent != target or directory else stat.S_ISREG
            if (not required(info.st_mode) or info.st_uid != os.getuid() or
                    (not private_parent and _writable_by_others(info))):
                raise SetupError("配置路径权限不安全，请检查文件的所有者和写权限")
            private_parent = private_parent or (stat.S_ISDIR(info.st_mode) and not info.st_mode & 0o011)
    return target


def replace_file(path, data, mode, metadata=None):
    fd, name = tempfile.mkstemp(prefix=".proxybridge-", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        if metadata is not None:
            shutil.copystat(str(metadata), name)
        os.chmod(name, mode)
        os.replace(name, str(path))
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(name)


def private_dir(path):
    path.mkdir(mode=0o700, exist_ok=True)
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise SetupError("ProxyBridge 用户配置目录需要由本人拥有且权限为 700")


def owned_file(path):
    if path.is_symlink():
        raise SetupError("ProxyBridge 配置文件的符号链接无效")
    if path.exists():
        info = path.stat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise SetupError("ProxyBridge 用户文件需要由本人拥有且权限为 600")
        return path.read_bytes()
    return None


def legacy_endpoint(env):
    pattern = rb"export ([a-zA-Z_]+)='http://([a-zA-Z0-9_]+:[a-zA-Z0-9_]+)@127\.0\.0\.1:([0-9]{1,5})'"
    entries = [re.fullmatch(pattern, line) for line in (env or b"").splitlines()]
    names = {b"http_proxy", b"https_proxy", b"all_proxy", b"HTTP_PROXY", b"HTTPS_PROXY", b"ALL_PROXY"}
    if (len(entries) == 6 and all(entries) and {item[1] for item in entries} == names and
            len({(item[2], item[3]) for item in entries}) == 1):
        return entries[0][2], int(entries[0][3])
    return None


def retired_files(base):
    lease = owned_file(base / "lease")
    data = re.fullmatch(rb"(0100007F:[0-9A-F]{4}) ([0-9]+) ([A-Za-z0-9_]{1,256})\n?", lease or b"")
    directories = [p for p in base.glob("session-PB_*") if re.fullmatch(r"session-PB_[a-zA-Z0-9_]+", p.name)
                   and not p.is_symlink() and p.is_dir()]
    staging = [p for p in base.glob("env.PB_*") if re.fullmatch(r"env\.PB_[a-zA-Z0-9_]+", p.name)]
    if not (data or directories or staging or (base / "env").exists()):
        return {}
    live = list(listeners())
    if data and (data[1].decode(), data[2].decode()) in live:
        raise SetupError("此账号仍有旧代理会话，请先断开原连接")
    obsolete = {}
    for directory in directories:
        private_dir(directory)
    for path in [base / "env"] + staging + [d / "env" for d in directories]:
        env = owned_file(path)
        endpoint = legacy_endpoint(env)
        probe_file = path.parent / "probe.curl"
        probe_data = owned_file(probe_file) if path.parent != base else None
        probe_match = re.match(rb'proxy = "http://127\.0\.0\.1:([0-9]{1,5})"\nproxy-user = "([A-Za-z0-9_]+:[A-Za-z0-9_]+)"\nnoproxy = ""\n', probe_data or b"")
        if not endpoint and not probe_match:
            continue
        credentials, port = endpoint or (probe_match[2], int(probe_match[1]))
        marker = path.parent.name[8:] if path.parent != base else path.name.partition(".")[2]
        same_lease = data and int(data[1][9:], 16) == port and (not marker or data[3].decode() == marker)
        if not same_lease and any(addr.endswith(":%04X" % port) for addr, _ in live):
            raise SetupError("此账号仍有旧代理会话，请先断开原连接")
        if path.parent != base:
            if probe_match and (probe_match[2], int(probe_match[1])) == (credentials, port):
                obsolete[probe_file] = probe_data
            error_file = path.parent / "probe.err"
            error_data = owned_file(error_file)
            if error_data is not None:
                obsolete[error_file] = error_data
        if endpoint:
            obsolete[path] = env
    if data:
        auto = owned_file(base / "auto")
        if auto and auto.strip() == data[3]:
            obsolete[base / "auto"] = auto
        obsolete[base / "lease"] = lease
    return obsolete


HELPER = b'[ ! -r "$HOME/.config/proxybridge/shell.sh" ] || . "$HOME/.config/proxybridge/shell.sh"'
EARLY = b'if [ -n "${BASH_VERSION:-}" ] && [ -n "${SSH_CONNECTION:-}" ]; then case $- in *i*) ;; *) ' + HELPER + b';; esac; fi # ProxyBridge'
SHELL = b'if [ -n "${BASH_VERSION:-}" ]; then ' + HELPER + b'; fi # ProxyBridge'
OLD_MARKS = (b" # ProxyBridge managed shell integration", b" # ProxyBridge managed SSH integration",
             b" # ProxyBridge manual commands")


def already_sources_rc(content):
    # Recognize standard Ubuntu login files and the usual one-line source guard.
    path = rb"""["']?(?:\$HOME/|\$\{HOME\}/|~/)\.bashrc["']?"""
    source = rb"(?:\.|source)\s+" + path
    guarded = rb'if\s+\[\s+-[fr]\s+' + path + rb'\s+\];?\s+then\s+' + source
    simple = rb"(?m)^(?:[ \t]*\[\s+-[fr]\s+" + path + rb"\s+\]\s*&&\s*)?" + source + rb"[ \t]*(?:#.*)?$"
    return bool(re.search(guarded, content) or re.search(simple, content))


def without_hooks(content):
    return b"".join(line for line in content.splitlines(keepends=True)
                    if line.rstrip(b"\r\n") not in (EARLY, SHELL) and
                    not (b"$HOME/.config/proxybridge/shell.sh" in line and line.rstrip().endswith(OLD_MARKS)))


def install_shell(home, base, helper):
    login = next((home / name for name in (".bash_profile", ".bash_login", ".profile")
                  if (home / name).is_file()), home / ".bash_profile")
    rc = safe_target(home, home / ".bashrc")
    profile = safe_target(home, login)
    updates = []
    for path, is_rc, name in [(rc, True, "bashrc"), (profile, False, login.name[1:])]:
        if not is_rc and path == rc:
            continue
        original = path.read_bytes() if path.exists() else None
        body = without_hooks(original or b"")
        if is_rc:
            body = EARLY + b"\n" + body
        if is_rc or not already_sources_rc(body):
            if body and not body.endswith(b"\n"):
                body += b"\n"
            body += SHELL + b"\n"
        if body != original:
            mode = stat.S_IMODE(path.stat().st_mode) if original is not None else 0o600
            updates.append((path, original, body, mode, name))

    helper_path = base / "shell.sh"
    old_helper = owned_file(helper_path)
    changed = []
    try:
        for path, original, _, _, name in updates:
            if original is not None:
                backups = base / "backups"
                private_dir(backups)
                backup = backups / name
                if owned_file(backup) is None:
                    replace_file(backup, original, 0o600)
        if helper != old_helper:
            replace_file(helper_path, helper, 0o600)
            changed.append((helper_path, old_helper, 0o600))
        for path, original, body, mode, _ in updates:
            replace_file(path, body, mode, path if original is not None else None)
            changed.append((path, original, mode))
    except BaseException:
        for path, original, mode in reversed(changed):
            if original is None:
                path.unlink()
            else:
                replace_file(path, original, mode, path)
        raise


def load_component(name, source):
    module = types.ModuleType("_proxybridge_" + name)
    sys.modules[module.__name__] = module
    exec(compile(source, "ProxyBridge/" + name + ".py", "exec"), module.__dict__)
    return module


def _antigravity_error_status(error):
    name = type(error).__name__
    code = str(error)
    if name in ("AntigravityProbeError", "RestartError") and re.fullmatch(r"ANTIGRAVITY_[A-Z0-9_]{1,48}", code):
        return "ERROR:" + code
    return "UNKNOWN"


def refresh_antigravity(home, url, live, stop, probe, lifecycle, common, report, timeout=600, interval=5):
    deadline = time.monotonic() + timeout
    switching = False
    while not stop.is_set() and live():
        server = probe.inspect_server(home)
        if server is None:
            return
        process = common.read_process(server.pid)
        if (process.start_time, process.exe) == (server.start_time, server.exe):
            if all(process.env.get(k) == url for k in common.PROXY_NAMES):
                report("CURRENT")
                return
            if not switching:
                report("SWITCHING")
                switching = True
            result = lifecycle.restart(home, server, url, lambda: not stop.is_set() and live(), probe, common)
            if result != "CHANGED":
                report(result if result in ("UPDATED", "CURRENT", "UNSUPPORTED") else "UNKNOWN")
                return
        # Only retry when a concurrent operation owns the install lock or changed the service.
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            report("UNKNOWN")
            return
        stop.wait(min(interval, remaining))


def launch_refresh(home, source, ag_source, restart_source, check, stop, url, report):
    codex = (home / ".codex/app-server-control/app-server-control.sock").is_socket()
    hub = (home / ".gemini/antigravity/daemon").is_dir()
    if not codex and not hub:
        return None
    common = load_component("refresh", source)
    if codex:
        def update_codex():
            try:
                common.refresh(check, url)
            except Exception:
                pass
        threading.Thread(target=update_codex, name="proxybridge-codex").start()
    if hub:
        def update_hub():
            try:
                probe = load_component("antigravity", ag_source)
                lifecycle = load_component("antigravity_restart", restart_source)
                refresh_antigravity(home, url, check, stop, probe, lifecycle, common, report)
            except Exception as error:
                if not stop.is_set():
                    report(_antigravity_error_status(error))
        threading.Thread(target=update_hub, name="proxybridge-antigravity").start()
    return common


# OpenSSH may keep the server-side stdin and reverse listener open for many
# minutes after a network partition. Each helper expires only its own lease.
HEARTBEAT_TIMEOUT = 60


def monitor_client(marker):
    deadline = time.monotonic() + HEARTBEAT_TIMEOUT
    while not STOP.is_set():
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return
        if select.select([3], [], [], min(remaining, 1))[0]:
            data = os.read(3, 4096)
            if not data or data.strip(b"."):
                return
            deadline = time.monotonic() + HEARTBEAT_TIMEOUT
            print(marker + ":PONG", flush=True)


def acquire_session(lock, active, marker):
    # Only retries of the same desktop session share a marker. Always take
    # the kernel lock, even when the old connection looks dead.
    deadline = time.monotonic() + HEARTBEAT_TIMEOUT + 5
    waited = False
    while not STOP.is_set():
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return waited
        except BlockingIOError:
            try:
                state = owned_file(active)
            except FileNotFoundError:  # owner unlinked active during shutdown
                state = None
            if state and not state.startswith((marker + " ").encode()):
                raise SetupError("此服务器账号已有活动连接，请先断开原连接")
            if time.monotonic() >= deadline:
                raise SetupError("等待旧连接释放超时")
            waited = True
            # The desktop sends no heartbeat before READY. Readability here
            # means the pending connection was cancelled or interrupted.
            if select.select([3], [], [], 0.25)[0]:
                return None
    return None


def manage(port, username, password, marker, helper, refresh, ag_source, restart_source):
    if sys.platform != "linux" or sys.version_info < (3, 8):
        raise SetupError("服务器需要 Linux 和 Python 3.8 或更高版本")
    home = Path(os.environ["HOME"]).resolve(strict=True)
    info = home.stat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or _writable_by_others(info):
        raise SetupError("主目录需要由本人拥有且不对其他用户开放写权限")
    address, inode = listener(port)
    code = probe(port, username, password)
    config = safe_target(home, home / ".config", directory=True)
    config.mkdir(mode=0o700, exist_ok=True)
    base = config / "proxybridge"
    private_dir(base)
    lock = os.open(str(base), os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY)
    try:
        active = base / "active"
        waited = acquire_session(lock, active, marker)
        if waited is None:
            return
        if waited:
            if listener(port) != (address, inode):
                raise SetupError("转发连接已结束")
            code = probe(port, username, password)
        if STOP.is_set() or select.select([3], [], [], 0)[0]:
            return
        owned_file(active)
        obsolete = retired_files(base)
        install_shell(home, base, helper.encode())
        url = "http://%s:%s@127.0.0.1:%d" % (username, password, port)
        state = ("%s %s %s %s\n" % (marker, address, inode, url)).encode()
        def live():
            return not STOP.is_set() and owned_file(active) == state and listener(port) == (address, inode)
        if listener(port) != (address, inode):
            raise SetupError("转发连接已结束")
        replace_file(active, state, 0o600)
        module = None
        stop_refresh = threading.Event()
        try:
            for path, retired in obsolete.items():
                if owned_file(path) == retired:
                    path.unlink()
            for directory in {p.parent for p in obsolete if p.parent != base}:
                with contextlib.suppress(OSError):
                    directory.rmdir()
            print(marker + ":READY:" + code, flush=True)
            def report(status):
                print(marker + ":ANTIGRAVITY:" + status, flush=True)
            try:
                module = launch_refresh(home, refresh, ag_source, restart_source,
                                        live, stop_refresh, url, report)
            except Exception:
                if (home / ".gemini/antigravity/daemon").is_dir():
                    report("UNKNOWN")
            monitor_client(marker)
        finally:
            stop_refresh.set()
            if module:
                module.STOP_REQUESTED = True
            if owned_file(active) == state:
                active.unlink()
    finally:
        os.close(lock)


STOP = threading.Event()


def run(port, username, password, marker, helper, refresh, ag_source, restart_source):
    os.umask(0o077)
    for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
        signal.signal(sig, lambda *_: STOP.set())
    try:
        manage(port, username, password, marker, helper, refresh, ag_source, restart_source)
    except (SetupError, OSError, KeyError, RuntimeError, subprocess.TimeoutExpired) as error:
        message = str(error) if isinstance(error, SetupError) else "远端会话初始化失败，请检查主目录权限和网络"
        print(marker + ":ERROR:" + message, flush=True)
        sys.exit(1)
