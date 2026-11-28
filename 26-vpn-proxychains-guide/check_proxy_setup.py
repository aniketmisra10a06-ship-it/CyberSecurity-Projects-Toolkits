#!/usr/bin/env python3
"""
check_proxy_setup.py
=====================

Small, dependency-light helper for verifying a LOCAL proxychains-style
testing setup, as described in this project's README.

It does exactly two unoriginal, well-understood things:

  1. TCP reachability check
     Tries to open a plain TCP connection to a given host:port (e.g.
     127.0.0.1:9050, the default local Tor SOCKS5 listener address) to
     confirm something is actually listening there. This is just a
     socket.connect_ex() call -- nothing novel.

  2. "What's my IP" check
     Makes an HTTP GET request to a configurable "what is my IP" style
     URL, once WITHOUT a proxy and (optionally) once again routed THROUGH
     a SOCKS5/HTTP proxy via the `requests` library's built-in proxy
     support, so you can see your apparent public IP change between the
     two requests -- demonstrating that traffic is really being routed
     through the proxy.

IMPORTANT / PREREQUISITES:
  - This script does NOT start, configure, or manage Tor or any proxy for
    you. For the Tor example to succeed, you must separately install and
    run a Tor daemon locally (e.g. `sudo apt install tor && sudo systemctl
    start tor`) so that something is actually listening on 127.0.0.1:9050.
  - The "what's my IP" check requires outbound internet access and a
    working internet connection; it will fail gracefully (and say so) if
    the network is unreachable, blocked by sandbox/firewall policy, or if
    the proxy you asked it to use is not actually running.
  - For SOCKS5 proxy support, `requests` needs the optional
    `PySocks` dependency (installed by requirements.txt as
    `requests[socks]`/`pysocks`). If it's missing, the script reports a
    clear error rather than crashing with a confusing traceback.

This is an educational tool for lab/CTF/authorized-engagement use only.
See the project's README.md and SECURITY.md for the full legal/ethical
use notes.
"""

import argparse
import socket
import sys


def check_tcp_reachable(host: str, port: int, timeout: float) -> bool:
    """Try to open a plain TCP connection to host:port.

    Returns True if a connection was established (something is
    listening and accepting connections), False otherwise. Never raises;
    all expected failure modes (timeout, connection refused, DNS
    failure, etc.) are caught and reported as "not reachable".
    """
    print(f"[*] Checking TCP reachability of {host}:{port} "
          f"(timeout={timeout}s)...")
    try:
        # socket.create_connection() resolves the hostname (if any) and
        # attempts a TCP connect, raising on failure/timeout. Using a
        # single call keeps DNS resolution and the connect attempt both
        # covered by the same try/except and the same timeout.
        with socket.create_connection((host, port), timeout=timeout):
            print(f"[+] {host}:{port} is REACHABLE (connection succeeded).")
            return True
    except socket.timeout:
        print(f"[-] {host}:{port} is NOT reachable: connection timed out "
              f"after {timeout}s. Nothing appears to be listening, or it "
              f"is being filtered.")
    except ConnectionRefusedError:
        print(f"[-] {host}:{port} is NOT reachable: connection refused. "
              f"No service is listening on that port (is Tor/your proxy "
              f"actually running?).")
    except socket.gaierror as exc:
        print(f"[-] {host}:{port} is NOT reachable: could not resolve "
              f"host ({exc}).")
    except OSError as exc:
        # Catches a broad set of remaining low-level network errors
        # (e.g. network unreachable, no route to host, permission
        # denied by sandbox/firewall policy) without crashing the script.
        print(f"[-] {host}:{port} is NOT reachable: {exc}.")
    return False


def fetch_ip(url: str, timeout: float, proxy_url: str | None = None):
    """GET `url` (expected to return the caller's apparent public IP as
    plain text or small JSON) either directly or through `proxy_url`.

    Returns the response body text (stripped) on success, or None on any
    failure -- every failure path prints a clear, specific reason instead
    of letting an exception propagate.
    """
    try:
        import requests
    except ImportError:
        print("[-] The 'requests' library is not installed. Install "
              "project dependencies first:\n"
              "        pip install -r requirements.txt")
        return None

    proxies = None
    label = "DIRECT (no proxy)"
    if proxy_url:
        proxies = {"http": proxy_url, "https": proxy_url}
        label = f"via proxy {proxy_url}"

    print(f"[*] Fetching {url} [{label}] (timeout={timeout}s)...")
    try:
        resp = requests.get(url, timeout=timeout, proxies=proxies)
        resp.raise_for_status()
        body = resp.text.strip()
        print(f"[+] Success [{label}]: {body}")
        return body
    except requests.exceptions.MissingSchema as exc:
        print(f"[-] Invalid URL '{url}': {exc}")
    except requests.exceptions.ProxyError as exc:
        # Note: this can fire even on a "direct" (proxy_url=None) request
        # if an environment-level proxy (HTTP_PROXY/HTTPS_PROXY, e.g. a
        # sandboxed network policy) is rejecting the connection -- not
        # necessarily the --proxy value you passed to this script.
        print(f"[-] Proxy connection failed [{label}]: {exc}\n"
              f"    (If you specified --proxy, is it actually running "
              f"and listening? For SOCKS5 proxies, is PySocks installed? "
              f"`pip install 'requests[socks]'`. If you did NOT specify "
              f"--proxy, this likely means an environment/sandbox-level "
              f"proxy or firewall policy is blocking outbound access.)")
    except requests.exceptions.ConnectTimeout:
        print(f"[-] Connection timed out [{label}] after {timeout}s.")
    except requests.exceptions.ConnectionError as exc:
        print(f"[-] Connection failed [{label}]: {exc}\n"
              f"    (This is expected if outbound internet access is "
              f"blocked by sandbox/network policy, or the proxy is down.)")
    except requests.exceptions.RequestException as exc:
        # Catch-all for any other requests-library error (bad status
        # code via raise_for_status(), malformed response, SSL error,
        # etc.) so the script always exits gracefully.
        print(f"[-] Request failed [{label}]: {exc}")
    return None


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="check_proxy_setup.py",
        description=(
            "Validate a local proxychains-style testing setup: check "
            "whether a host:port (e.g. a local Tor SOCKS5 listener) is "
            "reachable, and optionally compare your apparent public IP "
            "fetched directly vs. through a proxy, to confirm traffic "
            "is really being routed through it."
        ),
        epilog=(
            "Examples:\n"
            "  # Just check if local Tor's SOCKS5 port is up:\n"
            "  python3 check_proxy_setup.py --host 127.0.0.1 --port 9050\n\n"
            "  # Also compare your IP direct vs. through that Tor proxy:\n"
            "  python3 check_proxy_setup.py --host 127.0.0.1 --port 9050 "
            "--check-ip --proxy socks5h://127.0.0.1:9050\n\n"
            "  # Use a different 'what is my IP' endpoint:\n"
            "  python3 check_proxy_setup.py --host 127.0.0.1 --port 9050 "
            "--ip-url https://ifconfig.me/ip\n\n"
            "Note: this script only checks reachability and makes HTTP "
            "requests via `requests`'s proxy support -- it does not "
            "install, start, or configure Tor/proxychains/any proxy for "
            "you. See README.md for the full setup walkthrough."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--host", default="127.0.0.1",
        help="Proxy host to TCP-check (default: 127.0.0.1).",
    )
    parser.add_argument(
        "--port", type=int, default=9050,
        help="Proxy port to TCP-check (default: 9050, Tor's default "
             "local SOCKS5 port).",
    )
    parser.add_argument(
        "--timeout", type=float, default=5.0,
        help="Timeout in seconds for the TCP reachability check "
             "(default: 5.0).",
    )
    parser.add_argument(
        "--check-ip", action="store_true",
        help="Also perform the 'what's my IP' HTTP check(s). Off by "
             "default since it requires outbound internet access.",
    )
    parser.add_argument(
        "--ip-url", default="https://api.ipify.org",
        help="URL to GET for the 'what is my IP' check (default: "
             "https://api.ipify.org, which returns your public IP as "
             "plain text).",
    )
    parser.add_argument(
        "--proxy",
        help="Proxy URL to use for the proxied IP check, e.g. "
             "'socks5h://127.0.0.1:9050' for Tor, or "
             "'socks5://127.0.0.1:1080' / 'http://127.0.0.1:8080' for "
             "other proxies. ('socks5h' resolves DNS through the proxy "
             "too, avoiding DNS leaks -- see README.) If omitted, "
             "defaults to socks5h://<host>:<port> from --host/--port "
             "when --check-ip is used.",
    )
    parser.add_argument(
        "--http-timeout", type=float, default=10.0,
        help="Timeout in seconds for each HTTP 'what is my IP' request "
             "(default: 10.0).",
    )
    return parser


def main(argv=None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    print("=" * 72)
    print(" Proxy setup check")
    print("=" * 72)

    tcp_ok = check_tcp_reachable(args.host, args.port, args.timeout)

    if not args.check_ip:
        print("\n[*] Skipping IP check (pass --check-ip to enable it).")
        return 0 if tcp_ok else 1

    exit_code = 0 if tcp_ok else 1
    print()
    print("-" * 72)
    print(" IP check: direct vs. proxied")
    print("-" * 72)

    direct_ip = fetch_ip(args.ip_url, args.http_timeout, proxy_url=None)

    proxy_url = args.proxy or f"socks5h://{args.host}:{args.port}"
    if not tcp_ok:
        print(f"\n[!] Skipping proxied IP check: {args.host}:{args.port} "
              f"was not reachable above, so a request through "
              f"{proxy_url} would just fail too. Start your proxy/Tor "
              f"first, then re-run with --check-ip.")
        proxied_ip = None
    else:
        proxied_ip = fetch_ip(args.ip_url, args.http_timeout,
                               proxy_url=proxy_url)

    print()
    print("-" * 72)
    print(" Summary")
    print("-" * 72)
    print(f" TCP {args.host}:{args.port} reachable : {tcp_ok}")
    print(f" Direct apparent IP          : {direct_ip or '(unavailable)'}")
    print(f" Proxied apparent IP          : {proxied_ip or '(unavailable)'}")

    if direct_ip and proxied_ip:
        if direct_ip != proxied_ip:
            print("\n[+] Apparent IP CHANGED when proxied -- traffic does "
                  "appear to be routed through the proxy.")
        else:
            print("\n[!] Apparent IP was THE SAME with and without the "
                  "proxy -- the proxy may not actually be in effect.")
    else:
        print("\n[!] Could not compare IPs (one or both checks failed "
              "above -- see messages for the specific reason).")
        exit_code = 1

    return exit_code


if __name__ == "__main__":
    sys.exit(main())
