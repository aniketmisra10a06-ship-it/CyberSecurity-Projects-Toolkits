#!/usr/bin/env python3
"""
honeypot.py - A simple multi-service honeypot that mimics an SSH banner and
a basic HTTP server, logging every connection attempt (source IP, port,
timestamp, and anything the client sends) without granting any real access.

A honeypot is a decoy service designed to attract and record unauthorized
access attempts, for monitoring, research, and early-warning purposes - it
never grants real functionality.

Usage:
    python3 src/honeypot.py --services ssh:2222 http:8080
    python3 src/honeypot.py --services ssh:2222 http:8080 --bind 0.0.0.0

By default this binds to 127.0.0.1 (safe to run anywhere). Only bind to
0.0.0.0 / a real interface on a network you control and intend to monitor -
see SECURITY.md.
"""
import argparse
import json
import socket
import threading
from datetime import datetime
from pathlib import Path

LOG_PATH = Path(__file__).parent.parent / "logs" / "honeypot.log"
LOG_PATH.parent.mkdir(exist_ok=True)
_log_lock = threading.Lock()


def log_event(service: str, addr, data: bytes = b""):
    entry = {
        "timestamp": datetime.now().isoformat(),
        "service": service,
        "src_ip": addr[0],
        "src_port": addr[1],
        "data_preview": data[:200].decode("utf-8", errors="replace"),
    }
    line = json.dumps(entry)
    with _log_lock:
        print(f"[{service}] connection from {addr[0]}:{addr[1]}")
        with open(LOG_PATH, "a", encoding="utf-8") as f:
            f.write(line + "\n")


def handle_ssh(conn, addr):
    try:
        conn.sendall(b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3\r\n")
        conn.settimeout(5)
        data = conn.recv(1024)
        log_event("ssh", addr, data)
    except (socket.timeout, ConnectionResetError, OSError):
        log_event("ssh", addr)
    finally:
        conn.close()


def handle_http(conn, addr):
    try:
        conn.settimeout(5)
        data = conn.recv(4096)
        log_event("http", addr, data)
        body = b"<h1>It works!</h1>"
        response = (
            b"HTTP/1.1 200 OK\r\n"
            b"Server: Apache/2.4.41 (Ubuntu)\r\n"
            b"Content-Type: text/html\r\n"
            b"Content-Length: " + str(len(body)).encode() + b"\r\n"
            b"Connection: close\r\n\r\n" + body
        )
        conn.sendall(response)
    except (socket.timeout, ConnectionResetError, OSError):
        log_event("http", addr)
    finally:
        conn.close()


SERVICE_HANDLERS = {"ssh": handle_ssh, "http": handle_http}


def run_service(name: str, port: int, bind: str):
    handler = SERVICE_HANDLERS[name]
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((bind, port))
    sock.listen(20)
    print(f"[*] {name} honeypot listening on {bind}:{port}")
    while True:
        conn, addr = sock.accept()
        threading.Thread(target=handler, args=(conn, addr), daemon=True).start()


def main():
    parser = argparse.ArgumentParser(description="Simple multi-service honeypot")
    parser.add_argument("--services", nargs="+", required=True,
                         help="service:port pairs, e.g. ssh:2222 http:8080")
    parser.add_argument("--bind", default="127.0.0.1",
                         help="Interface to bind to (default 127.0.0.1 - see SECURITY.md before changing)")
    args = parser.parse_args()

    threads = []
    for spec in args.services:
        name, port_str = spec.split(":")
        if name not in SERVICE_HANDLERS:
            print(f"[!] Unknown service '{name}'. Supported: {list(SERVICE_HANDLERS)}")
            continue
        t = threading.Thread(target=run_service, args=(name, int(port_str), args.bind), daemon=True)
        t.start()
        threads.append(t)

    if not threads:
        print("[!] No valid services started.")
        return

    print("[*] Honeypot running. Press Ctrl+C to stop.")
    try:
        for t in threads:
            t.join()
    except KeyboardInterrupt:
        print("\n[*] Shutting down.")


if __name__ == "__main__":
    main()
