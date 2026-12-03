"""
scanner.py
----------
Orchestrates ZAP scan workflows: "baseline" (spider + passive scan only,
non-intrusive) and "full" (baseline + active scan, which sends attack
payloads and IS intrusive). Mirrors the spirit of OWASP's own
`zap-baseline.py` / `zap-full-scan.py` helper scripts, reimplemented here
as a small library + CLI for transparency and easy customization.
"""

from __future__ import annotations

import sys
from dataclasses import dataclass, field
from typing import Optional

from .zap_client import ZapClient


@dataclass
class ScanOutcome:
    target: str
    mode: str
    alerts: list[dict] = field(default_factory=list)
    summary: dict = field(default_factory=dict)


def run_baseline(client: ZapClient, target_url: str, verbose: bool = True) -> ScanOutcome:
    """
    Non-intrusive scan: crawl the target (spider) and let ZAP's passive
    scanner analyze traffic as it goes. No attack payloads are sent.
    Equivalent in spirit to OWASP's own zap-baseline.py.
    """
    if verbose:
        print(f"[baseline] Spidering {target_url} ...")
    scan_id = client.start_spider(target_url)
    client.wait_for_spider(scan_id, on_progress=(
        (lambda s: print(f"  spider progress: {s}%", end="\r")) if verbose else None))

    if verbose:
        print("\n[baseline] Waiting for passive scan to finish analyzing collected traffic ...")
    client.wait_for_passive_scan(on_progress=(
        (lambda n: print(f"  records remaining: {n}", end="\r")) if verbose else None))

    alerts = client.alerts(base_url=target_url)
    summary = client.alerts_summary(base_url=target_url)
    if verbose:
        print(f"\n[baseline] Done. {len(alerts)} alert(s) found.")
    return ScanOutcome(target=target_url, mode="baseline", alerts=alerts, summary=summary)


def run_full_scan(client: ZapClient, target_url: str, verbose: bool = True) -> ScanOutcome:
    """
    Intrusive scan: baseline, THEN an active scan that sends crafted
    requests (e.g. SQLi/XSS test payloads) to find vulnerabilities.
    This can modify data on the target application and generate
    significant traffic/load - only run it against systems you are
    explicitly authorized to actively test (see cli.py's confirmation
    gate and README.md / SECURITY.md).
    """
    outcome = run_baseline(client, target_url, verbose=verbose)

    if verbose:
        print(f"\n[full] Starting ACTIVE scan against {target_url} (this sends attack payloads)...")
    scan_id = client.start_active_scan(target_url)
    client.wait_for_active_scan(scan_id, on_progress=(
        (lambda s: print(f"  active scan progress: {s}%", end="\r")) if verbose else None))

    alerts = client.alerts(base_url=target_url)
    summary = client.alerts_summary(base_url=target_url)
    if verbose:
        print(f"\n[full] Done. {len(alerts)} alert(s) found.")
    return ScanOutcome(target=target_url, mode="full", alerts=alerts, summary=summary)
