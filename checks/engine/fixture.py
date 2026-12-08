"""Disposable loopback password SSH server for the native OpenSSH integration check."""

import logging
import socket
import sys
import threading
import time

import paramiko

logging.getLogger("paramiko.transport").disabled = True


class Server(paramiko.ServerInterface):
    def __init__(self, password):
        self.password = password
        self.ready = threading.Event()

    def check_auth_password(self, username, password):
        valid = username == "probe" and password == self.password
        return paramiko.AUTH_SUCCESSFUL if valid else paramiko.AUTH_FAILED

    def get_allowed_auths(self, username):
        return "password"

    def check_port_forward_request(self, address, port):
        return 40000 if address == "127.0.0.1" and port == 0 else False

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
    for _ in range(2):
        conn, _ = listener.accept()
        with paramiko.Transport(conn) as transport:
            try:
                transport.add_server_key(key)
                server = Server(password)
                transport.start_server(server=server)
                channel = transport.accept(8)
                if channel and server.ready.wait(8):
                    channel.sendall(b"authenticated\n")
                    channel.send_exit_status(0)
                    channel.close()
                    time.sleep(0.15)
            except (EOFError, OSError, paramiko.SSHException):
                pass
