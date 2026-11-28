#!/usr/bin/env python3
"""
local_test_ssh_server.py - A minimal, disposable SSH server bound to
127.0.0.1 for practicing ssh_credential_tester.py safely, with a deliberately
weak password you set yourself for the exercise.

This server:
  - Only binds to 127.0.0.1 (never your real network interface)
  - Accepts exactly one configured username/password
  - Is for local learning only - do not expose it beyond loopback

Usage:
    python3 src/local_test_ssh_server.py --port 2222 --user testuser --password hunter2
"""
import argparse
import socket
import threading

import paramiko

HOST_KEY = paramiko.RSAKey.generate(2048)


class LabServer(paramiko.ServerInterface):
    def __init__(self, username, password):
        self.username = username
        self.password = password
        self.event = threading.Event()

    def check_auth_password(self, username, password):
        if username == self.username and password == self.password:
            return paramiko.AUTH_SUCCESSFUL
        return paramiko.AUTH_FAILED

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_SUCCEEDED

    def get_allowed_auths(self, username):
        return "password"


def serve_once(sock, username, password):
    client_sock, addr = sock.accept()
    transport = paramiko.Transport(client_sock)
    transport.add_server_key(HOST_KEY)
    server = LabServer(username, password)
    try:
        transport.start_server(server=server)
        chan = transport.accept(5)
        if chan is not None:
            chan.close()
    except Exception:
        pass
    finally:
        transport.close()


def main():
    parser = argparse.ArgumentParser(description="Local-only disposable SSH server for lab practice")
    parser.add_argument("--port", type=int, default=2222)
    parser.add_argument("--user", default="testuser")
    parser.add_argument("--password", default="password123", help="Deliberately set this weak for the exercise")
    args = parser.parse_args()

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", args.port))  # loopback ONLY, intentionally
    sock.listen(5)
    print(f"[*] Lab SSH server listening on 127.0.0.1:{args.port}")
    print(f"[*] Valid credentials for this exercise: {args.user} / {args.password}")
    print("[*] Press Ctrl+C to stop.")
    try:
        while True:
            serve_once(sock, args.user, args.password)
    except KeyboardInterrupt:
        print("\n[*] Shutting down.")
    finally:
        sock.close()


if __name__ == "__main__":
    main()
