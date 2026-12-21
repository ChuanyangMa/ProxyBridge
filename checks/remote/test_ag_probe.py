"""Focused checks for stable Hub discovery, listener ownership and process identity."""
from dataclasses import replace
import socket
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "Remote"))
import antigravity as ag


class ProbeTests(unittest.TestCase):
    def setUp(self):
        self.server = ag.AntigravityServer(Path("/home/test"), 123, "2", "/fixture/language_server",
                                           "2.37.0", 3000, "fixture-value")

    def test_identity_argv_and_private_repr(self):
        s = self.server
        self.assertNotIn(s._csrf_token, repr(s))
        self.assertEqual(ag.DISCOVERY_NAME, "ls_14b5b8b4e06bc747.json")
        argv = [
            s.exe, "--standalone", "--override_ide_name", "antigravity", "--subclient_type", "hub",
            "--override_ide_version", s.version, "--override_user_agent_name", "antigravity",
            "--https_server_port", "0", "--app_data_dir", "antigravity",
            "--api_server_url", "https://generativelanguage.googleapis.com",
            "--cloud_code_endpoint", "https://daily-cloudcode-pa.googleapis.com",
            "--enable_sidecars", "--persistent_mode", "--workspace_id", "agy-hub-ssh",
        ]
        def valid(args):
            return ag._valid_argv(args, s.exe, s.version, s._csrf_token)
        self.assertTrue(valid(argv))
        self.assertTrue(valid(argv + ["--csrf_token", s._csrf_token]))
        # Hub 2.42.0 requests a dynamically assigned HTTP port alongside HTTPS.
        port = ["--http_server_port", "0"]
        index = argv.index("--app_data_dir")
        current = argv[:index] + port + argv[index:]
        current[current.index("--override_ide_version") + 1] = "2.42.0"
        self.assertTrue(ag._valid_argv(current, s.exe, "2.42.0", s._csrf_token))
        self.assertTrue(valid(argv + port + ["--csrf_token", s._csrf_token]))
        for suffix in (port[:1], port + port, ["--http_server_port", "8080"], port + ["--unknown"]):
            with self.subTest(suffix=suffix):
                self.assertFalse(valid(argv + suffix))
        for altered in (argv[1:], argv[:-1], argv + ["--app_data_dir", "other"],
                        argv + ["--csrf_token", "wrong"], argv + ["--unknown"]):
            self.assertFalse(valid(altered))

    @unittest.skipUnless(sys.platform == "linux", "requires Linux permissions")
    def test_absent_foreign_and_stale_discovery(self):
        with tempfile.TemporaryDirectory() as home:
            home = Path(home)
            self.assertIsNone(ag.inspect_server(home))
            # Keep all trusted directories private even with a group-writable umask.
            (home / ".gemini").mkdir(mode=0o700)
            (home / ".gemini" / ag.APP_DIR).mkdir(mode=0o700)
            directory = home / ".gemini" / ag.APP_DIR / "daemon"
            directory.mkdir(mode=0o700)
            path = directory / ag.DISCOVERY_NAME
            path.write_text(json.dumps({"pid": 2147483647, "lsVersion": "2.37.0", "httpPort": 3023,
                                        "csrfToken": "fixture"}))
            path.chmod(0o600)
            with self.assertRaises(ag.AntigravityProbeError):
                ag.inspect_server(home)
            marker = directory / (ag.DISCOVERY_NAME + ".host")
            marker.write_text("other-host.invalid 2147483647")
            marker.chmod(0o600)
            with self.assertRaisesRegex(ag.AntigravityProbeError, "HOST_MISMATCH"):
                ag.inspect_server(home)
            path.chmod(0o666)
            with self.assertRaisesRegex(ag.AntigravityProbeError, "UNTRUSTED_PATH"):
                ag.inspect_server(home)

    @unittest.skipUnless(sys.platform == "linux", "requires Linux TCP ownership data")
    def test_only_matching_process_and_listening_socket(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.bind(("127.0.0.1", 0))
            server = replace(self.server, pid=os.getpid(), http_port=listener.getsockname()[1])
            self.assertFalse(ag._owns_listener(server))
            listener.listen()
            self.assertTrue(ag._owns_listener(server))
            with subprocess.Popen([sys.executable, "-B", "-c", "import sys; sys.stdin.read()"],
                                  stdin=subprocess.PIPE) as unrelated:
                try:
                    self.assertFalse(ag._owns_listener(replace(server, pid=unrelated.pid)))
                finally:
                    unrelated.stdin.close()


if __name__ == "__main__":
    unittest.main()
