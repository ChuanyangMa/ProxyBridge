"""Disposable loopback password SSH server for the native OpenSSH integration check."""

import logging
import re
import socket
import sys
import threading
import time

import paramiko

logging.getLogger("paramiko.transport").disabled = True


class Server(paramiko.ServerInterface):
    def __init__(self, password, remote_port):
        self.password = password
        self.remote_port = remote_port
        self.ready = threading.Event()

    def check_auth_password(self, username, password):
        valid = username == "probe" and password == self.password
        return paramiko.AUTH_SUCCESSFUL if valid else paramiko.AUTH_FAILED

    def get_allowed_auths(self, username):
        return "password"

    def check_port_forward_request(self, address, port):
        return self.remote_port if address == "127.0.0.1" and port == 0 else False

    def check_channel_request(self, kind, chanid):
        if kind == "session":
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_exec_request(self, channel, command):
        if command != b"sh -s":
            return False
        self.ready.set()
        return True


password = sys.stdin.buffer.readline().strip().decode("utf-8")
key = paramiko.ECDSAKey.generate()
with socket.create_server(("127.0.0.1", 0)) as listener:
    print(listener.getsockname()[1], flush=True)
    listener.settimeout(30)
    previous = None
    for attempt in range(4):
        conn, _ = listener.accept()
        with paramiko.Transport(conn) as transport:
            try:
                transport.add_server_key(key)
                server = Server(password, 40001 if attempt == 3 else 40000)
                transport.start_server(server=server)
                channel = transport.accept(8)
                if channel and server.ready.wait(8):
                    if attempt >= 2:
                        # Inspect, never execute, the remote setup. Simulate a
                        # lost transport after the first successful heartbeat.
                        channel.settimeout(15)
                        script = bytearray()
                        while not script.endswith(b"\nPROXYBRIDGE_PYTHON\n"):
                            chunk = channel.recv(65536)
                            if not chunk or len(script) > 1024 * 1024:
                                raise RuntimeError("invalid session bootstrap")
                            script.extend(chunk)
                        match = re.search(rb'\nrun\(\d+, "(pb[A-F0-9]+)", "([A-F0-9]+)", "(PB_[A-F0-9]+)"', script)
                        user, secret, marker = match.groups()
                        if previous and (marker != previous[2] or user == previous[0] or secret == previous[1]):
                            raise RuntimeError("session marker or credential rotation failed")
                        previous = user, secret, marker
                        channel.sendall(marker + b":READY:200\n")
                        if attempt == 2:
                            if channel.recv(1) != b".":
                                raise RuntimeError("missing heartbeat")
                            channel.sendall(marker + b":PONG\n")
                        else:
                            channel.recv(1)  # wait for manual stop
                        continue
                    channel.sendall(b"authenticated\n")
                    channel.send_exit_status(0)
                    channel.close()
                    time.sleep(0.15)
            except (EOFError, OSError, paramiko.SSHException):
                pass
