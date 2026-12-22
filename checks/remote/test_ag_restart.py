"""Antigravity commit boundaries, native lock, and recovery without a live backend."""
import contextlib
from pathlib import Path
import socket
import stat
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "Remote"))
import antigravity_restart as restart


class RestartTests(unittest.TestCase):
    def setUp(self):
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.home = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.root = self.home / ".antigravity-hub-server"
        self.root.mkdir()
        self.disc = self.home / "ls.json"
        self.server = SimpleNamespace(pid=123, _csrf_token="old")
        self.snapshot = SimpleNamespace(env={"HTTP_PROXY": "stale", "PROXYBRIDGE_INHERITED": "stale",
                                            "ANTIGRAVITY_SERVER_CSRF_TOKEN": "old"}, argv=(), pid=123)
        self.common = mock.Mock(PROXY_NAMES=("HTTP_PROXY", "HTTPS_PROXY"))
        self.common._old_exited.return_value = True
        self.common.same_process.return_value = True
        self.common.read_process.return_value.env = {"HTTP_PROXY": "proxy", "HTTPS_PROXY": "proxy"}
        self.probe = mock.Mock()
        self.probe.inspect_server.return_value = self.server
        self.keeper = mock.Mock(argv=[""] * 8 + ["1"])
        self.prepare = self.patch(restart, "_prepare", return_value=(
            self.snapshot, self.keeper, 91, 0o022, 20, 21, 22))
        self.sig = self.patch(restart.signal, "pidfd_send_signal", create=True)
        self.exit = self.patch(restart, "_wait_exit", return_value=True)
        self.vacant = self.patch(restart, "_vacant", return_value=True)
        self.start = self.patch(restart, "_start", return_value=SimpleNamespace(pid=124))

    def patch(self, obj, name, **kwargs):
        return self.stack.enter_context(mock.patch.object(obj, name, **kwargs))

    def replace(self, live=lambda: True):
        return restart._replace(self.home, self.server, "proxy", live, self.probe,
                                self.common, self.root, self.disc, self.stack)

    def test_switches_busy_server_without_an_activity_rpc(self):
        self.probe.is_idle.return_value = False
        self.assertEqual(self.replace(), "UPDATED")
        self.probe.is_idle.assert_not_called()
        self.sig.assert_called_once_with(22, restart.signal.SIGTERM)
        self.exit.assert_called_once_with(22, 20000)
        env = self.start.call_args[0][8]
        self.assertEqual(env["HTTP_PROXY"], "proxy")
        self.assertEqual(env["HTTPS_PROXY"], "proxy")
        self.assertEqual(env["PROXYBRIDGE_INHERITED"], "proxy")
        self.assertNotEqual(env["ANTIGRAVITY_SERVER_CSRF_TOKEN"], "old")

    def test_current_proxy_after_acquiring_lock_skips_restart(self):
        self.snapshot.env.update({"HTTP_PROXY": "proxy", "HTTPS_PROXY": "proxy"})
        self.assertEqual(self.replace(), "CURRENT")
        self.probe.is_idle.assert_not_called()
        self.sig.assert_not_called()
        self.start.assert_not_called()

    def test_precommit_cancel_leaves_process_running(self):
        self.assertEqual(self.replace(live=lambda: False), "CHANGED")
        self.sig.assert_not_called()
        self.start.assert_not_called()

    def test_changed_identity_leaves_process_running(self):
        self.probe.inspect_server.side_effect = [self.server, mock.Mock()]
        self.assertEqual(self.replace(), "CHANGED")
        self.sig.assert_not_called()

    def test_wait_for_exit_never_force_kills_or_duplicates(self):
        self.exit.return_value = False
        with self.assertRaisesRegex(restart.RestartError, "DID_NOT_EXIT"):
            self.replace()
        self.sig.assert_called_once()
        self.start.assert_not_called()

    def test_restore_original_configuration_if_connection_ends_after_stop(self):
        self.assertEqual(self.replace(live=mock.Mock(side_effect=[True, False])), "CHANGED")
        self.assertIs(self.start.call_args[0][8], self.snapshot.env)
        self.assertEqual(self.replace(live=mock.Mock(side_effect=[True, RuntimeError("tunnel closed")])), "CHANGED")
        self.assertIs(self.start.call_args[0][8], self.snapshot.env)

    def test_keeper_read_error_after_exit_cannot_strand_stopped_service(self):
        self.common.RefreshError = RuntimeError
        self.common._old_exited.side_effect = [RuntimeError("unreadable"), True]
        self.patch(restart.time, "sleep")
        self.assertEqual(self.replace(), "UPDATED")
        self.start.assert_called_once()

    def test_token_sources_require_agreement_with_discovery(self):
        key = "ANTIGRAVITY_SERVER_CSRF_TOKEN"
        for args, env in [((), {key: "old"}), (("--csrf_token", "old"), {})]:
            restart._validate_token_source(SimpleNamespace(argv=args, env=env), "old")
        for args, env in [((), {}), ((), {key: "invalid"}), (("--csrf_token",), {}),
                          (("--csrf_token", "different"), {}), (("--csrf_token", "old"), {key: "other"}),
                          (("--csrf_token", "old", "--csrf_token", "old"), {})]:
            with self.assertRaisesRegex(restart.RestartError, "AUTH_SOURCE_UNKNOWN"):
                restart._validate_token_source(SimpleNamespace(argv=args, env=env), "old")

    def test_dead_replacement_recovers_once_running_or_foreign_never_duplicated(self):
        self.start.side_effect = [restart.RestartError("ANTIGRAVITY_START_FAILED"), SimpleNamespace(pid=222)]
        with self.assertRaisesRegex(restart.RestartError, "START_FAILED"):
            self.replace()
        self.assertIs(self.start.call_args[0][8], self.snapshot.env)
        self.start.reset_mock()
        self.start.side_effect = restart.RestartError("ANTIGRAVITY_REPLACEMENT_RUNNING")
        with self.assertRaisesRegex(restart.RestartError, "REPLACEMENT_RUNNING"):
            self.replace()
        self.start.assert_called_once()
        self.start.reset_mock()
        self.vacant.return_value = False
        with self.assertRaisesRegex(restart.RestartError, "OTHER_SERVER"):
            self.replace()
        self.start.assert_not_called()

    def test_native_lock_is_exclusive_and_removed_on_error(self):
        self.common._process_stat.return_value = ("1000", "R")
        with self.assertRaisesRegex(RuntimeError, "fixture"):
            with restart._install_lock(self.root, self.common) as ours:
                self.assertTrue(ours)
                record = (self.root / "install.lock.d" / "pid").read_text().split()
                self.assertEqual(record, [socket.gethostname(), str(restart.os.getpid()), "1000"])
                with restart._install_lock(self.root, self.common) as theirs:
                    self.assertFalse(theirs)
                raise RuntimeError("fixture")
        self.assertFalse((self.root / "install.lock.d").exists())

    def test_foreign_owned_server_is_not_stopped(self):
        host_note = self.patch(restart, "_private_text", return_value="other-host 123")
        with self.assertRaisesRegex(restart.RestartError, "HOST_MISMATCH"):
            restart._keeper_spec(self.disc, self.server, self.common)
        host_note.assert_called_once()
        self.sig.assert_not_called()

    def test_upg_private_group_write_check(self):
        uid, gid = 1000, 1000
        user = SimpleNamespace(pw_name="alice", pw_uid=uid, pw_gid=gid)
        private_grp = SimpleNamespace(gr_name="alice", gr_gid=gid, gr_mem=[])
        shared_grp = SimpleNamespace(gr_name="alice", gr_gid=gid, gr_mem=["bob"])
        with mock.patch.object(restart.os, "getuid", create=True, return_value=uid):
            fake_pwd = SimpleNamespace(getpwuid=lambda _: user, getpwall=lambda: [user])
            with mock.patch.dict(sys.modules, {"pwd": fake_pwd, "grp": SimpleNamespace(getgrgid=lambda _: private_grp)}):
                self.assertFalse(restart._writable_by_others(SimpleNamespace(st_mode=stat.S_IFDIR | 0o775, st_gid=gid)))
                self.assertTrue(restart._writable_by_others(SimpleNamespace(st_mode=stat.S_IFDIR | 0o777, st_gid=gid)))
            with mock.patch.dict(sys.modules, {"pwd": fake_pwd, "grp": SimpleNamespace(getgrgid=lambda _: shared_grp)}):
                self.assertTrue(restart._writable_by_others(SimpleNamespace(st_mode=stat.S_IFDIR | 0o775, st_gid=gid)))


if __name__ == "__main__":
    unittest.main()
