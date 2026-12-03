"""
zap_client.py
-------------
A small, dependency-light HTTP client for the OWASP ZAP REST API.

This module talks only to a ZAP instance's own local API (ZAP must be
running with its API enabled, typically on 127.0.0.1:8080). It does not
implement any scanning logic itself - all spidering/scanning is
performed by ZAP, a well-established, purpose-built open-source security
testing tool (https://www.zaproxy.org/). This wrapper just automates
driving ZAP's API: starting a spider, starting a passive or active scan,
polling progress, and pulling the resulting alerts/report.

Authorization: `run_baseline()` / `run_full_scan()` in `scanner.py`
require the caller to have already confirmed authorization to test the
target (see cli.py). This module itself does not enforce that - it is a
thin API client.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any, Optional

import requests


@dataclass
class ZapConfig:
    api_url: str = "http://127.0.0.1:8080"
    api_key: Optional[str] = None
    timeout: float = 30.0


class ZapClient:
    def __init__(self, config: ZapConfig):
        self.config = config
        self.session = requests.Session()

    def _get(self, path: str, params: Optional[dict[str, Any]] = None) -> dict:
        params = dict(params or {})
        if self.config.api_key:
            params["apikey"] = self.config.api_key
        url = f"{self.config.api_url}{path}"
        resp = self.session.get(url, params=params, timeout=self.config.timeout)
        resp.raise_for_status()
        return resp.json()

    # ---- Health / version -------------------------------------------------

    def version(self) -> str:
        data = self._get("/JSON/core/view/version/")
        return data.get("version", "unknown")

    def ping(self) -> bool:
        try:
            self.version()
            return True
        except requests.RequestException:
            return False

    # ---- Spidering ----------------------------------------------------------

    def start_spider(self, target_url: str, max_children: int = 0) -> str:
        data = self._get("/JSON/spider/action/scan/", {
            "url": target_url,
            "maxChildren": max_children,
            "recurse": "true",
        })
        return data["scan"]  # scan id

    def spider_status(self, scan_id: str) -> int:
        data = self._get("/JSON/spider/view/status/", {"scanId": scan_id})
        return int(data["status"])

    def wait_for_spider(self, scan_id: str, poll_interval: float = 2.0,
                         on_progress=None) -> None:
        while True:
            status = self.spider_status(scan_id)
            if on_progress:
                on_progress(status)
            if status >= 100:
                return
            time.sleep(poll_interval)

    # ---- Passive scan (runs automatically as the spider finds pages) -------

    def passive_scan_records_to_scan(self) -> int:
        data = self._get("/JSON/pscan/view/recordsToScan/")
        return int(data["recordsToScan"])

    def wait_for_passive_scan(self, poll_interval: float = 2.0, on_progress=None) -> None:
        while True:
            remaining = self.passive_scan_records_to_scan()
            if on_progress:
                on_progress(remaining)
            if remaining == 0:
                return
            time.sleep(poll_interval)

    # ---- Active scan (intrusive - only ever call this against authorized,
    #      already-spidered targets; see scanner.run_full_scan) -------------

    def start_active_scan(self, target_url: str) -> str:
        data = self._get("/JSON/ascan/action/scan/", {
            "url": target_url,
            "recurse": "true",
            "inScopeOnly": "false",
        })
        return data["scan"]

    def active_scan_status(self, scan_id: str) -> int:
        data = self._get("/JSON/ascan/view/status/", {"scanId": scan_id})
        return int(data["status"])

    def wait_for_active_scan(self, scan_id: str, poll_interval: float = 5.0,
                              on_progress=None) -> None:
        while True:
            status = self.active_scan_status(scan_id)
            if on_progress:
                on_progress(status)
            if status >= 100:
                return
            time.sleep(poll_interval)

    # ---- Alerts / reporting -------------------------------------------------

    def alerts(self, base_url: Optional[str] = None) -> list[dict]:
        params = {"baseurl": base_url} if base_url else {}
        data = self._get("/JSON/core/view/alerts/", params)
        return data.get("alerts", [])

    def alerts_summary(self, base_url: Optional[str] = None) -> dict[str, int]:
        params = {"baseurl": base_url} if base_url else {}
        data = self._get("/JSON/core/view/alertsSummary/", params)
        return data.get("alertsSummary", data)

    def html_report(self) -> str:
        """Fetch ZAP's own built-in HTML report (requires apikey if set)."""
        params = {"apikey": self.config.api_key} if self.config.api_key else {}
        url = f"{self.config.api_url}/OTHER/core/other/htmlreport/"
        resp = self.session.get(url, params=params, timeout=self.config.timeout)
        resp.raise_for_status()
        return resp.text

    def new_session(self) -> None:
        """Start a fresh ZAP session so results from a previous scan don't mix in."""
        self._get("/JSON/core/action/newSession/", {"overwrite": "true"})
