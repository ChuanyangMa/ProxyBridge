"""Linux integration checks. All accounts, sockets and shell files use a temporary HOME."""
import contextlib
import json
import os
from pathlib import Path
import select
import socket
import subprocess
import sys
import tempfile
import unittest


REMOTE = Path(__file__).resolve().parents[2] / "Remote"
HELPER = (REMOTE / "shell.sh").read_text()
SOURCE = (REMOTE / "session.py").read_text()
ORIGINAL_RC = b'case $- in *i*) ;; *) return ;; esac\nexport FROM_BASHRC=yes\n'
UBUNTU_PROFILE = b'if [ -n "$BASH_VERSION" ]; then\n    if [ -f "$HOME/.bashrc" ]; then\n        . "$HOME/.bashrc"\n    fi\nfi\n'


@unittest.skipUnless(sys.platform == "linux", "requires Linux procfs and Bash")
class SessionTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="proxybridge-")
        self.addCleanup(temporary.cleanup)
        self.home = Path(temporary.name) / "home"
        self.home.mkdir(mode=0o700)
        self.base = self.home / ".config/proxybridge"
        self.rc = self.home / ".bashrc"
        self.rc.write_bytes(ORIGINAL_RC)
        self.rc.chmod(0o664)
        self.profile = self.home / ".profile"
        self.profile.write_bytes(UBUNTU_PROFILE)
        binary = self.home / "bin"
        binary.mkdir()
        self.curl = binary / "curl"
        self.curl.write_text("#!/bin/sh\ncat >/dev/null\nprintf 200\n")
        self.curl.chmod(0o700)
        self.env = {"HOME": str(self.home), "PATH": str(binary) + ":/usr/bin:/bin", "LANG": "C.UTF-8"}
        self.listener = self.listen()
        self.port = self.listener.getsockname()[1]

    def listen(self, host="127.0.0.1"):
        sock = socket.socket()
        self.addCleanup(sock.close)
        sock.bind((host, 0))
        sock.listen(1)
        return sock

    def launch(self, name="one", port=None, environment=None, heartbeat_timeout=None):
        # The fixture cannot inspect or refresh a real Codex process, even on test failure.
        unused = "raise AssertionError('unexpected daemon')"
        args = [port or self.port, "tester", "secret", name, HELPER, unused, unused, unused]
        script = "exec 3<&0\nexec python3 -I - <<'PB_TEST'\n" + SOURCE
        if heartbeat_timeout is not None:
            script += "\nHEARTBEAT_TIMEOUT = %d" % heartbeat_timeout
        script += "\nrun(" + ", ".join(map(json.dumps, args)) + ")\nPB_TEST\n"
        process = subprocess.Popen(["sh", "-s"], env=environment or self.env, stdin=subprocess.PIPE,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.addCleanup(self.stop, process)
        process.stdin.write(script.encode())
        process.stdin.flush()
        return process

    def read_status(self, process):
        self.assertTrue(select.select([process.stdout], [], [], 8)[0], "session response timed out")
        return process.stdout.readline().decode().strip()

    def start(self, *args, **kwargs):
        process = self.launch(*args, **kwargs)
        return process, self.read_status(process)

    def heartbeat(self, process, name="one"):
        process.stdin.write(b".")
        process.stdin.flush()
        self.assertEqual(self.read_status(process), name + ":PONG")

    def stop(self, process):
        if not process.stdin.closed:
            with contextlib.suppress(BrokenPipeError):
                process.stdin.close()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)
        process.stdout.close()
        process.stderr.close()

    def bash(self, command, **environ):
        return subprocess.check_output(["bash", "--noprofile", "--norc", "-c", command],
                                       env=dict(self.env, **environ), text=True).strip()

    def test_reconnect_and_ubuntu_profile(self):
        proc, status = self.start()
        self.assertEqual(status, "one:READY:200")
        self.assertEqual(self.profile.read_bytes(), UBUNTU_PROFILE)
        self.assertEqual((self.base / "backups/bashrc").read_bytes(), ORIGINAL_RC)
        self.assertEqual((self.base / "active").stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.bash('. ~/.bashrc; echo "$https_proxy"', SSH_CONNECTION="test"),
                         "http://tester:secret@127.0.0.1:%s" % self.port)
        before = self.rc.stat().st_mtime_ns
        backup = (self.base / "backups/bashrc").stat().st_mtime_ns
        self.stop(proc)
        self.assertFalse((self.base / "active").exists())
        self.assertEqual(self.bash('. ~/.bashrc; echo "${https_proxy-unset}"', SSH_CONNECTION="test"), "unset")
        proc, status = self.start("two")
        self.assertEqual(status, "two:READY:200")
        self.assertEqual(self.rc.stat().st_mtime_ns, before)
        self.assertEqual((self.base / "backups/bashrc").stat().st_mtime_ns, backup)

    def test_heartbeat_extends_session_then_silent_tunnel_releases_lock(self):
        owner, result = self.start(heartbeat_timeout=2)
        self.assertEqual(result, "one:READY:200")
        active = self.base / "active"
        state = active.read_bytes()
        for _ in range(3):
            self.assertFalse(select.select([owner.stdout], [], [], 0.8)[0])
            self.heartbeat(owner)
        self.assertEqual(active.read_bytes(), state)

        # A lost SSH client may leave both the input pipe and forwarded socket open.
        self.assertEqual(owner.wait(timeout=5), 0)
        self.assertFalse(active.exists())
        _, result = self.start("two", self.listen().getsockname()[1])
        self.assertEqual(result, "two:READY:200")

    def test_same_marker_waits_for_silent_owner_before_reconnecting(self):
        owner, result = self.start(heartbeat_timeout=2)
        self.assertEqual(result, "one:READY:200")
        new_port = self.listen().getsockname()[1]
        pending = self.launch("one", new_port)
        self.assertFalse(select.select([pending.stdout], [], [], 0.4)[0])
        self.heartbeat(owner)
        self.assertFalse(select.select([pending.stdout], [], [], 1)[0])
        self.assertEqual(self.read_status(pending), "one:READY:200")
        self.assertEqual(owner.wait(timeout=3), 0)
        self.heartbeat(pending)
        self.assertEqual(self.bash('. ~/.bashrc; echo "$http_proxy"', SSH_CONNECTION="test"),
                         "http://tester:secret@127.0.0.1:%s" % new_port)

    def test_cancelled_retry_does_not_take_over_after_owner_exits(self):
        owner, result = self.start()
        self.assertEqual(result, "one:READY:200")
        pending = self.launch("one", self.listen().getsockname()[1])
        self.assertFalse(select.select([pending.stdout], [], [], 0.4)[0])
        self.stop(pending)
        self.assertEqual(pending.returncode, 0)
        self.heartbeat(owner)
        self.stop(owner)
        self.assertFalse((self.base / "active").exists())

    def test_disappearing_port_is_retryable_but_exposed_listener_is_not(self):
        self.listener.close()
        self.assertEqual(self.start()[1], "one:ERROR:转发连接已结束")
        port = self.listen("0.0.0.0").getsockname()[1]
        self.assertIn("GatewayPorts", self.start(port=port)[1])

    def test_existing_session_recovers_after_disconnect_and_crash(self):
        old, result = self.start()
        self.assertEqual(result, "one:READY:200")
        other, result = self.start("two", self.listen().getsockname()[1])
        self.assertEqual(result, "two:ERROR:此服务器账号已有活动连接，请先断开原连接")
        self.stop(other)
        self.heartbeat(old)
        self.assertTrue((self.base / "active").read_text().startswith("one "))
        old.kill()
        self.stop(old)
        self.listener.close()
        self.assertEqual(self.bash('. ~/.bashrc; echo "${http_proxy-unset}"', SSH_CONNECTION="test"), "unset")
        third = self.listen().getsockname()[1]
        _, result = self.start("three", third)
        self.assertEqual(result, "three:READY:200")

    def test_concurrent_homes_keep_independent_tunnels(self):
        other_home = self.home.parent / "other"
        other_home.mkdir(mode=0o700)
        binary = other_home / "bin"
        binary.mkdir()
        curl = binary / "curl"
        curl.write_bytes(self.curl.read_bytes())
        curl.chmod(0o700)
        other_environment = dict(self.env, HOME=str(other_home), PATH=str(binary) + ":/usr/bin:/bin")
        first, one = self.start("first")
        second_port = self.listen().getsockname()[1]
        second, two = self.start("second", second_port, other_environment)
        self.assertEqual((one, two), ("first:READY:200", "second:READY:200"))
        state = other_home / ".config/proxybridge/active"
        self.assertTrue(state.read_text().startswith("second "))
        query = '. ~/.bashrc; echo "${http_proxy-unset}"'
        self.assertEqual(self.bash(query, SSH_CONNECTION="test"), "http://tester:secret@127.0.0.1:%s" % self.port)
        self.stop(first)
        self.assertFalse((self.base / "active").exists())
        self.assertEqual(self.bash(query, **dict(other_environment, SSH_CONNECTION="test")),
                         "http://tester:secret@127.0.0.1:%s" % second_port)
        self.stop(second)
        self.assertFalse(state.exists())

    def test_private_symlink_targets_and_login_precedence(self):
        file = self.home / "dotfiles/rc"
        file.parent.mkdir()
        self.rc.rename(file)
        self.rc.symlink_to(file)
        login = self.home / ".bash_login"
        login.write_text("export MY_LOGIN=1\n")
        _, result = self.start()
        self.assertEqual(result, "one:READY:200")
        self.assertTrue(self.rc.is_symlink())
        self.assertEqual(file.read_text().count("# ProxyBridge"), 2)
        self.assertEqual(self.profile.read_bytes(), UBUNTU_PROFILE)
        self.assertEqual(login.read_text().count("# ProxyBridge"), 1)

    def test_refuses_escaping_symlink(self):
        outside = self.home.parent / "outside"
        outside.write_text("untouched")
        self.rc.unlink()
        self.rc.symlink_to(outside)
        _, result = self.start()
        self.assertIn(":ERROR:", result)
        self.assertFalse((self.base / "active").exists())
        self.assertEqual(outside.read_text(), "untouched")

    def test_live_legacy_refused_and_stale_credentials_removed(self):
        self.base.mkdir(parents=True, mode=0o700)
        variables = ("http_proxy", "https_proxy", "all_proxy", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY")
        endpoint = "http://old:old@127.0.0.1:%s" % self.port
        exported = "".join("export %s='%s'\n" % (name, endpoint) for name in variables)
        (self.base / "session-PB_old").mkdir(mode=0o700)
        files = {"active": "PB_old\n", "auto": "PB_old\n",
                 "lease": "0100007F:%04X %s PB_old\n" % (self.port, os.fstat(self.listener.fileno()).st_ino),
                 "env": exported, "env.PB_old": exported, "session-PB_old/env": exported,
                 "session-PB_old/probe.curl": 'proxy = "http://127.0.0.1:%d"\nproxy-user = "old:old"\nnoproxy = ""\n' % self.port,
                 "session-PB_old/probe.err": ""}
        for name, content in files.items():
            (self.base / name).write_text(content)
            (self.base / name).chmod(0o600)
        self.assertIn(":ERROR:", self.start()[1])
        self.assertEqual((self.base / "active").read_text(), files["active"])
        self.listener.close()
        new_port = self.listen().getsockname()[1]
        proc, result = self.start("new", new_port)
        self.assertEqual(result, "new:READY:200")
        for name in set(files) - {"active"}:
            self.assertFalse((self.base / name).exists())
        self.assertFalse((self.base / "session-PB_old").exists())
        self.stop(proc)
        self.assertFalse((self.base / "active").exists())

    def test_refuses_wildcard_and_probe_failure_before_editing(self):
        port = self.listen("0.0.0.0").getsockname()[1]
        _, result = self.start(port=port)
        self.assertIn(":ERROR:", result)
        self.curl.write_text("#!/bin/sh\ncat >/dev/null\nprintf 407\n")
        _, result = self.start("two")
        self.assertIn(":ERROR:", result)
        self.assertFalse(self.base.exists())
        self.assertEqual(self.rc.read_bytes(), ORIGINAL_RC)

    def test_world_writable_home_refused_and_private_group_allowed(self):
        self.home.chmod(0o777)
        _, result = self.start("world")
        self.assertIn(":ERROR:", result)
        self.home.chmod(0o775)
        sys.path.insert(0, str(REMOTE))
        import session as session_mod
        if session_mod._is_private_group(self.home.stat().st_gid, os.getuid()):
            _, result = self.start("upg")
            self.assertEqual(result, "upg:READY:200")
        self.home.chmod(0o700)

    def test_interactive_restores_original_and_prompt(self):
        process, result = self.start()
        self.assertEqual(result, "one:READY:200")
        bash = subprocess.Popen(["bash", "--noprofile", "--norc", "-i"], env=self.env,
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        self.addCleanup(lambda: bash.kill() if bash.poll() is None else None)
        def command(source):
            bash.stdin.write(source + "\n")
            bash.stdin.flush()
            self.assertTrue(select.select([bash.stdout], [], [], 3)[0])
            return bash.stdout.readline().strip()
        self.assertEqual(command('http_proxy=local; PROMPT_COMMAND=(true); . ~/.bashrc; echo "$http_proxy ${PROMPT_COMMAND[*]}"'),
                         "http://tester:secret@127.0.0.1:%s true _proxybridge_sync" % self.port)
        self.stop(process)
        self.assertEqual(command('_proxybridge_sync; echo "$http_proxy ${https_proxy-unset} $(declare -p http_proxy)"'),
                         'local unset declare -- http_proxy="local"')
        bash.stdin.close()
        bash.wait(timeout=3)
        bash.stdout.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
