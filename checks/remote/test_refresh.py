"""Isolated refresh decisions using an in-memory RPC fixture."""
import contextlib
import errno
import os
from pathlib import Path
import signal
import sys
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "Remote"))
import refresh


class FakeRpc:
    def __init__(self, statuses):
        self.statuses = statuses

    def request(self, method, args):
        if method == "thread/loaded/list":
            return {"data": list(self.statuses), "nextCursor": None}
        if method == "thread/read" and args["includeTurns"] is False:
            target = args["threadId"]
            return {"thread": {"id": target, "status": {"type": self.statuses[target]}}}
        raise AssertionError("unexpected RPC")


class RefreshTests(unittest.TestCase):
    def test_snapshot_hides_arguments_and_environment(self):
        snapshot = refresh.ProcessSnapshot(123, 1000, "1", "/fixture", ("secret-argument",),
                                           "/", {"TOKEN": "secret-environment"}, "", "")
        self.assertNotIn("secret-argument", repr(snapshot))
        self.assertNotIn("secret-environment", repr(snapshot))

    def test_idle_busy_and_unknown(self):
        self.assertTrue(refresh.probe_idle(FakeRpc({})))
        self.assertTrue(refresh.probe_idle(FakeRpc({"a": "idle", "b": "notLoaded"})))
        self.assertFalse(refresh.probe_idle(FakeRpc({"a": "idle", "b": "active"})))
        with self.assertRaises(refresh.RefreshError):
            refresh.probe_idle(FakeRpc({"a": "unknown"}))

    def test_only_verified_idle_calls_restart(self):
        for state in ("active", "idle", "unknown", None):
            with self.subTest(state=state), contextlib.ExitStack() as patches:
                def patch(target, name, **options):
                    return patches.enter_context(mock.patch.object(target, name, **options))
                patch(os, "pidfd_open", create=True, side_effect=AssertionError("no processes"))
                patch(signal, "pidfd_send_signal", create=True, side_effect=AssertionError("no signals"))
                client = patch(refresh, "RpcClient")
                if state is None:
                    client.side_effect = FileNotFoundError(errno.ENOENT, "missing fixture")
                else:
                    client.return_value.request.side_effect = FakeRpc({"test": state}).request
                patch(refresh, "read_process", return_value=mock.Mock(env={}))
                patch(refresh, "validate_daemon")
                restart = patch(refresh, "restart_daemon")
                if state in ("active", "unknown"):
                    with self.assertRaises(refresh.RefreshError):
                        refresh.refresh(lambda: True, "fixture", timeout=0)
                else:
                    refresh.refresh(lambda: True, "fixture", timeout=0)
                self.assertEqual(restart.call_count, int(state == "idle"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
