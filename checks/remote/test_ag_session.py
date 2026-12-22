"""Connection decisions use in-memory services; these checks cannot restart a daemon."""
from pathlib import Path
import sys
import threading
import unittest
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "Remote"))
import session
import refresh


class AntigravitySessionTests(unittest.TestCase):
    def setUp(self):
        self.probe, self.lifecycle, self.common = Mock(), Mock(), Mock()
        self.server = self.probe.inspect_server.return_value
        self.proc = self.common.read_process.return_value
        self.proc.exe, self.proc.start_time = self.server.exe, self.server.start_time
        self.proc.env = {}
        self.common.PROXY_NAMES = refresh.PROXY_NAMES
        self.live, self.stop, self.reports = Mock(return_value=True), threading.Event(), []

    def run_refresh(self, timeout=0):
        session.refresh_antigravity(Path("/fixture"), "test-proxy", self.live, self.stop,
                                    self.probe, self.lifecycle, self.common, self.reports.append,
                                    timeout=timeout, interval=0)

    def test_absent_or_disconnected(self):
        self.probe.inspect_server.return_value = None
        self.run_refresh()
        self.probe.inspect_server.reset_mock()
        self.stop.set()
        self.run_refresh()
        self.probe.inspect_server.assert_not_called()
        self.lifecycle.restart.assert_not_called()

    def test_same_port_and_credentials(self):
        self.proc.env = dict.fromkeys(refresh.PROXY_NAMES, "test-proxy")
        self.run_refresh()
        self.assertEqual(self.reports, ["CURRENT"])
        self.lifecycle.restart.assert_not_called()

    def test_rotated_credentials_restart_immediately(self):
        self.proc.env = dict.fromkeys(refresh.PROXY_NAMES, "previous-credentials")
        self.probe.is_idle.side_effect = AssertionError("Must not query activity")
        self.lifecycle.restart.return_value = "UPDATED"
        self.run_refresh()
        self.assertEqual(self.reports, ["SWITCHING", "UPDATED"])
        self.lifecycle.restart.assert_called_once()

    def test_concurrent_replacement_already_applied_proxy(self):
        self.lifecycle.restart.side_effect = ["CHANGED", "CURRENT"]
        self.run_refresh(timeout=5)
        self.assertEqual(self.reports, ["SWITCHING", "CURRENT"])

    def test_process_replaced_before_env_read(self):
        self.proc.start_time = "another process"
        self.run_refresh()
        self.assertEqual(self.reports, ["UNKNOWN"])
        self.lifecycle.restart.assert_not_called()

    def test_disconnected_during_concurrent_change(self):
        self.live.side_effect = [True, False]
        self.lifecycle.restart.return_value = "CHANGED"
        self.run_refresh(timeout=5)
        self.assertEqual(self.reports, ["SWITCHING"])
        self.lifecycle.restart.assert_called_once()

    def test_unsupported_kernel_reported_explicitly(self):
        self.lifecycle.restart.return_value = "UNSUPPORTED"
        self.run_refresh()
        self.assertEqual(self.reports, ["SWITCHING", "UNSUPPORTED"])

    def test_antigravity_error_codes_filtered_by_allowlist(self):
        class AntigravityProbeError(Exception):
            pass

        class RestartError(Exception):
            pass

        self.assertEqual(session._antigravity_error_status(AntigravityProbeError("ANTIGRAVITY_UNTRUSTED_PATH")),
                         "ERROR:ANTIGRAVITY_UNTRUSTED_PATH")
        self.assertEqual(session._antigravity_error_status(RestartError("ANTIGRAVITY_LOG_CHANGED")),
                         "ERROR:ANTIGRAVITY_LOG_CHANGED")
        self.assertEqual(session._antigravity_error_status(AntigravityProbeError("unsafe /home/user path")), "UNKNOWN")
        self.assertEqual(session._antigravity_error_status(RuntimeError("ANTIGRAVITY_UNTRUSTED_PATH")), "UNKNOWN")
