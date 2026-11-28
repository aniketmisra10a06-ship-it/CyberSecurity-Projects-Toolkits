#!/usr/bin/env python3
"""
dns_enum.py - A beginner-friendly DNS enumeration tool for ethical hacking education.

Project #17 in a beginner "ethical hacking" curriculum: DNS Enumeration.

WHAT THIS TOOL DOES
--------------------
DNS enumeration is one of the very first steps in the reconnaissance ("recon")
phase of a penetration test. Before you can attack anything you need to map
out what exists: which hosts, which mail servers, which name servers, and
which subdomains belong to the target organization. This script automates
the standard, well-known DNS enumeration techniques taught in every
introductory pentesting course:

    1. Standard record lookups  (A, AAAA, MX, NS, TXT, SOA, CNAME)
    2. Zone transfer (AXFR) attempts against every discovered name server
    3. Subdomain brute forcing using a wordlist, with concurrent lookups

IMPORTANT - LEGAL & ETHICAL USE
--------------------------------
Only run this tool against domains you own or have explicit, documented
authorization to test. Zone transfer attempts and subdomain brute forcing
generate a lot of DNS traffic that is frequently logged/alerted on by the
target, and running this against systems you do not have permission to test
may violate terms of service, acceptable use policies, or computer-crime
laws (e.g. the CFAA in the US, the Computer Misuse Act in the UK). See
README.md and SECURITY.md for more detail.

USAGE
-----
    python3 dns_enum.py example.com
    python3 dns_enum.py example.com --wordlist wordlists/subdomains_small.txt
    python3 dns_enum.py example.com --output results.json --format json
    python3 dns_enum.py --help
"""

import argparse
import csv
import json
import socket
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

# ---------------------------------------------------------------------------
# dnspython is the de-facto standard Python DNS toolkit. It is lightweight,
# pure network-layer (no heavy dependencies) and does the heavy lifting of
# speaking the DNS protocol correctly (including AXFR zone transfers, which
# the standard library's `socket` module cannot do on its own).
#
# We import it defensively so that if a learner hasn't installed it yet,
# the script prints clear installation instructions instead of an ugly
# traceback.
# ---------------------------------------------------------------------------
try:
    import dns.resolver
    import dns.query
    import dns.zone
    import dns.exception
    DNSPYTHON_AVAILABLE = True
except ImportError:
    DNSPYTHON_AVAILABLE = False


RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "SOA", "CNAME"]

DEFAULT_THREADS = 20
DEFAULT_TIMEOUT = 3.0


def require_dnspython():
    """Print a friendly error + install instructions and exit if dnspython
    is missing. Called before any code path that actually needs it, so the
    script never crashes with a raw ImportError/traceback."""
    if not DNSPYTHON_AVAILABLE:
        print("=" * 70)
        print("ERROR: The 'dnspython' package is required but is not installed.")
        print()
        print("Install it with:")
        print("    python3 -m venv venv")
        print("    source venv/bin/activate   # On Windows: venv\\Scripts\\activate")
        print("    pip install -r requirements.txt")
        print()
        print("Or directly:")
        print("    pip install dnspython")
        print("=" * 70)
        sys.exit(1)


def banner(domain):
    print("=" * 70)
    print(f" DNS Enumeration Report for: {domain}")
    print(f" Generated: {time.strftime('%Y-%m-%d %H:%M:%S')}")
    print("=" * 70)


# ---------------------------------------------------------------------------
# 1. Standard record lookups
# ---------------------------------------------------------------------------
def lookup_records(domain, record_types, timeout=DEFAULT_TIMEOUT):
    """
    Query the domain for each requested DNS record type.

    How it works internally: for each record type, dnspython's resolver
    sends a DNS query to the system's configured recursive resolver (or a
    custom one, if configured), which in turn walks the DNS hierarchy
    (root -> TLD -> authoritative server) on our behalf if the answer isn't
    already cached, and returns the matching resource records.

    Returns a dict: {record_type: [list_of_answers]} (empty list if none
    found / NXDOMAIN / timeout, so the caller can keep going gracefully).
    """
    resolver = dns.resolver.Resolver()
    resolver.timeout = timeout
    resolver.lifetime = timeout

    results = {}
    for rtype in record_types:
        try:
            answers = resolver.resolve(domain, rtype)
            results[rtype] = sorted(str(r).rstrip(".") for r in answers)
        except dns.resolver.NoAnswer:
            results[rtype] = []
        except dns.resolver.NXDOMAIN:
            results[rtype] = ["<NXDOMAIN: domain does not exist>"]
        except dns.exception.Timeout:
            results[rtype] = ["<timeout: no response from resolver>"]
        except Exception as exc:  # noqa: BLE001 - want to surface *any* DNS lib error gracefully
            results[rtype] = [f"<error: {exc}>"]
    return results


# ---------------------------------------------------------------------------
# 2. Zone transfer (AXFR) attempts
# ---------------------------------------------------------------------------
def attempt_zone_transfers(domain, nameservers, timeout=DEFAULT_TIMEOUT):
    """
    For each authoritative name server of the domain, attempt a full zone
    transfer (AXFR).

    BACKGROUND: AXFR is the mechanism secondary (backup) name servers use to
    replicate an entire zone from the primary name server. A *correctly*
    configured name server will only allow AXFR from pre-authorized
    secondary servers' IP addresses. A *misconfigured* one will hand the
    entire zone -- every record in the domain -- to anyone who asks. This is
    a classic, very old but still occasionally-found misconfiguration, which
    is why zone-transfer testing is part of standard DNS recon methodology.

    Most servers you test against will (correctly) refuse the transfer, so
    this function treats failure as the expected, normal case and reports it
    without raising.
    """
    results = {}
    for ns in nameservers:
        ns_clean = ns.rstrip(".")
        try:
            # Resolve the nameserver's hostname to an IP first, since
            # dns.query.xfr needs an address to connect to.
            ns_ip = socket.gethostbyname(ns_clean)
        except socket.gaierror as exc:
            results[ns_clean] = {"success": False, "reason": f"could not resolve NS hostname ({exc})"}
            continue

        try:
            zone = dns.zone.from_xfr(dns.query.xfr(ns_ip, domain, timeout=timeout, lifetime=timeout))
            records = []
            for name, node in zone.nodes.items():
                for rdataset in node.rdatasets:
                    records.append(f"{name}  {rdataset}")
            results[ns_clean] = {"success": True, "ip": ns_ip, "record_count": len(records), "records": records}
        except (dns.exception.FormError, ConnectionRefusedError, OSError, EOFError) as exc:
            # FormError is what dnspython raises when the server refuses
            # the transfer (the normal, expected, "secure" outcome).
            results[ns_clean] = {"success": False, "ip": ns_ip, "reason": f"transfer refused/failed ({exc})"}
        except dns.exception.Timeout:
            results[ns_clean] = {"success": False, "ip": ns_ip, "reason": "timed out (likely refused/filtered)"}
        except Exception as exc:  # noqa: BLE001
            results[ns_clean] = {"success": False, "ip": ns_ip, "reason": f"unexpected error ({exc})"}
    return results


# ---------------------------------------------------------------------------
# 3. Subdomain brute forcing (concurrent)
# ---------------------------------------------------------------------------
def _check_subdomain(subdomain, domain, timeout):
    """Worker function run in a thread pool: resolve one candidate FQDN."""
    fqdn = f"{subdomain}.{domain}"
    resolver = dns.resolver.Resolver()
    resolver.timeout = timeout
    resolver.lifetime = timeout
    try:
        answers = resolver.resolve(fqdn, "A")
        ips = sorted(str(r) for r in answers)
        return fqdn, ips
    except Exception:  # noqa: BLE001 - NXDOMAIN/NoAnswer/timeout all just mean "not found"
        return fqdn, None


def brute_force_subdomains(domain, wordlist_path, threads=DEFAULT_THREADS, timeout=DEFAULT_TIMEOUT):
    """
    Brute force subdomains by trying every word in `wordlist_path` as a
    prefix to `domain` (e.g. "www" -> "www.example.com") and attempting to
    resolve it to an A record.

    HOW IT WORKS INTERNALLY: DNS has no "list all subdomains" query for a
    random stranger to use (that's effectively what a zone transfer is, and
    it's normally locked down - see attempt_zone_transfers above). So instead
    we *guess* likely subdomain names from a wordlist and simply ask the DNS
    resolver "does this hostname resolve?" one at a time. Because each
    lookup is an independent, blocking network round-trip, we use a
    ThreadPoolExecutor to run many lookups concurrently -- this is I/O bound
    work (waiting on network responses), so threads (not processes) are the
    right tool, and it turns what could be a slow, serial scan into a fast
    parallel one.
    """
    try:
        with open(wordlist_path, "r", encoding="utf-8") as f:
            words = [line.strip() for line in f if line.strip() and not line.startswith("#")]
    except FileNotFoundError:
        print(f"[!] Wordlist not found: {wordlist_path}")
        return {}

    found = {}
    total = len(words)
    completed = 0

    with ThreadPoolExecutor(max_workers=threads) as executor:
        futures = {executor.submit(_check_subdomain, w, domain, timeout): w for w in words}
        for future in as_completed(futures):
            completed += 1
            fqdn, ips = future.result()
            if ips:
                found[fqdn] = ips
            # Lightweight progress indicator so learners can see concurrency happening.
            print(f"\r[*] Brute forcing subdomains... {completed}/{total} checked, {len(found)} found", end="", flush=True)
    print()  # newline after progress line
    return found


# ---------------------------------------------------------------------------
# Output / reporting
# ---------------------------------------------------------------------------
def print_records_table(records):
    print("\n[+] DNS Records")
    print("-" * 70)
    for rtype, values in records.items():
        if not values:
            print(f"  {rtype:<8} (no records found)")
        else:
            for v in values:
                print(f"  {rtype:<8} {v}")
    print("-" * 70)


def print_zone_transfer_results(zt_results):
    print("\n[+] Zone Transfer (AXFR) Attempts")
    print("-" * 70)
    if not zt_results:
        print("  (no name servers to test)")
    for ns, info in zt_results.items():
        if info.get("success"):
            print(f"  {ns:<30} VULNERABLE - zone transfer succeeded! ({info['record_count']} records)")
        else:
            print(f"  {ns:<30} refused/failed - {info.get('reason', 'unknown')}")
    print("-" * 70)


def print_subdomain_results(found):
    print("\n[+] Subdomain Brute Force Results")
    print("-" * 70)
    if not found:
        print("  (no subdomains found from the supplied wordlist)")
    else:
        for fqdn, ips in sorted(found.items()):
            print(f"  {fqdn:<35} {', '.join(ips)}")
    print("-" * 70)


def save_results(path, fmt, domain, records, zt_results, subdomains):
    data = {
        "domain": domain,
        "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "records": records,
        "zone_transfers": zt_results,
        "subdomains": subdomains,
    }

    if fmt == "json":
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
    elif fmt == "csv":
        with open(path, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(["category", "key", "value"])
            for rtype, values in records.items():
                if values:
                    for v in values:
                        writer.writerow(["record", rtype, v])
                else:
                    writer.writerow(["record", rtype, ""])
            for ns, info in zt_results.items():
                writer.writerow([
                    "zone_transfer",
                    ns,
                    "SUCCESS" if info.get("success") else f"failed: {info.get('reason')}",
                ])
            for fqdn, ips in subdomains.items():
                writer.writerow(["subdomain", fqdn, "; ".join(ips)])
    print(f"\n[+] Results written to {path} ({fmt.upper()} format)")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def build_arg_parser():
    parser = argparse.ArgumentParser(
        prog="dns_enum.py",
        description=(
            "DNS Enumeration tool for ethical hacking education. "
            "Performs standard record lookups, zone transfer attempts, and "
            "wordlist-based subdomain brute forcing against a target domain."
        ),
        epilog=(
            "Example:\n"
            "  python3 dns_enum.py example.com\n"
            "  python3 dns_enum.py example.org --wordlist wordlists/subdomains_small.txt "
            "--threads 30 --output results.json --format json\n\n"
            "LEGAL: Only run this against domains you own or are explicitly authorized "
            "to test. See README.md and SECURITY.md."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "domain",
        nargs="?",
        default="example.com",
        help="Target domain to enumerate (default: %(default)s - IANA reserved test domain)",
    )
    parser.add_argument(
        "--wordlist",
        default=None,
        help="Path to a subdomain wordlist file (one name per line). "
             "If omitted, subdomain brute forcing is skipped. "
             "Sample: wordlists/subdomains_small.txt",
    )
    parser.add_argument(
        "--threads",
        type=int,
        default=DEFAULT_THREADS,
        help=f"Number of concurrent threads for subdomain brute forcing (default: {DEFAULT_THREADS}). "
             "Keep this reasonable to avoid hammering the target's DNS infrastructure.",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT,
        help=f"Per-query timeout in seconds (default: {DEFAULT_TIMEOUT})",
    )
    parser.add_argument(
        "--no-zone-transfer",
        action="store_true",
        help="Skip zone transfer (AXFR) attempts entirely.",
    )
    parser.add_argument(
        "--output",
        default=None,
        help="File path to write results to (combine with --format).",
    )
    parser.add_argument(
        "--format",
        choices=["json", "csv"],
        default="json",
        help="Output file format when --output is given (default: %(default)s).",
    )
    return parser


def main():
    parser = build_arg_parser()
    args = parser.parse_args()

    # dnspython is required for everything this tool does. Fail gracefully
    # with install instructions rather than crashing on first use.
    require_dnspython()

    domain = args.domain.strip().strip(".")

    banner(domain)

    # 1. Standard record lookups
    records = lookup_records(domain, RECORD_TYPES, timeout=args.timeout)
    print_records_table(records)

    # 2. Zone transfer attempts (against every NS we found above)
    zt_results = {}
    if not args.no_zone_transfer:
        nameservers = records.get("NS", [])
        nameservers = [ns for ns in nameservers if not ns.startswith("<")]
        zt_results = attempt_zone_transfers(domain, nameservers, timeout=args.timeout)
        print_zone_transfer_results(zt_results)
    else:
        print("\n[+] Zone transfer attempts skipped (--no-zone-transfer)")

    # 3. Subdomain brute forcing
    subdomains = {}
    if args.wordlist:
        print(f"\n[+] Starting subdomain brute force using '{args.wordlist}' with {args.threads} threads...")
        subdomains = brute_force_subdomains(domain, args.wordlist, threads=args.threads, timeout=args.timeout)
        print_subdomain_results(subdomains)
    else:
        print("\n[+] Subdomain brute force skipped (no --wordlist supplied)")

    # Optional file output
    if args.output:
        save_results(args.output, args.format, domain, records, zt_results, subdomains)

    print("\n[+] Done.")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[!] Interrupted by user. Exiting.")
        sys.exit(130)
