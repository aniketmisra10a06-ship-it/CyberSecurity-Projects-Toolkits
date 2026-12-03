"""
automation.py
-------------
Scan orchestration logic for OpenVAS / GVM via an already-authenticated
GMP client object (see connection.py for how to obtain one).

Functions here take `gmp` as their first argument rather than creating
their own connection, so this module stays easy to unit test with a
mocked GMP client (see tests/test_automation.py) and so callers control
the connection lifecycle explicitly.

All functions are thin, readable wrappers around standard GMP calls
(create_target, create_task, start_task, get_task, get_report) - no
scanning logic is implemented here; OpenVAS/gvmd does all actual
vulnerability detection.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Optional


class GvmAutomationError(RuntimeError):
    pass


def _find_id_by_name(response, tag: str, name: str) -> Optional[str]:
    """Search a GMP list response (e.g. get_scan_configs()) for an
    element of `tag` whose <name> matches `name` (case-insensitive),
    returning its `id` attribute."""
    for el in response.findall(tag):
        name_el = el.find("name")
        if name_el is not None and (name_el.text or "").strip().lower() == name.strip().lower():
            return el.get("id")
    return None


def find_scan_config_id(gmp, config_name: str = "Full and fast") -> str:
    response = gmp.get_scan_configs()
    config_id = _find_id_by_name(response, "config", config_name)
    if not config_id:
        raise GvmAutomationError(
            f"Scan config '{config_name}' not found. Run `gmp.get_scan_configs()` "
            "to see what's available on your GVM instance."
        )
    return config_id


def find_scanner_id(gmp, scanner_name: str = "OpenVAS Default") -> str:
    response = gmp.get_scanners()
    scanner_id = _find_id_by_name(response, "scanner", scanner_name)
    if not scanner_id:
        raise GvmAutomationError(
            f"Scanner '{scanner_name}' not found. Run `gmp.get_scanners()` "
            "to see what's available on your GVM instance."
        )
    return scanner_id


def find_report_format_id(gmp, format_name: str = "PDF") -> str:
    response = gmp.get_report_formats()
    format_id = _find_id_by_name(response, "report_format", format_name)
    if not format_id:
        raise GvmAutomationError(
            f"Report format '{format_name}' not found/enabled on this GVM instance."
        )
    return format_id


def create_target(gmp, name: str, hosts: list[str], port_list_id: Optional[str] = None) -> str:
    """
    Create (or reuse) a GVM target. `hosts` is a list of IPs/hostnames/
    CIDR ranges you are authorized to scan.
    """
    response = gmp.create_target(name=name, hosts=hosts, port_list_id=port_list_id)
    target_id = response.get("id")
    if not target_id:
        raise GvmAutomationError(f"Failed to create target '{name}': {response}")
    return target_id


def create_and_start_task(
    gmp,
    task_name: str,
    target_id: str,
    config_id: str,
    scanner_id: str,
) -> tuple[str, str]:
    """Create a scan task and start it. Returns (task_id, started_report_id)."""
    task_response = gmp.create_task(
        name=task_name, config_id=config_id, target_id=target_id, scanner_id=scanner_id,
    )
    task_id = task_response.get("id")
    if not task_id:
        raise GvmAutomationError(f"Failed to create task '{task_name}': {task_response}")

    start_response = gmp.start_task(task_id)
    # start_task's success response nests the new report id, e.g.
    # <start_task_response><report_id>...</report_id></start_task_response>
    report_id_el = start_response.find("report_id")
    report_id = report_id_el.text if report_id_el is not None else None
    return task_id, report_id


@dataclass
class TaskStatus:
    task_id: str
    status: str
    progress: int


def get_task_status(gmp, task_id: str) -> TaskStatus:
    response = gmp.get_task(task_id)
    task_el = response.find("task")
    if task_el is None:
        raise GvmAutomationError(f"Task {task_id} not found.")
    status = (task_el.findtext("status") or "Unknown").strip()
    progress_text = task_el.findtext("progress") or "0"
    try:
        progress = int(float(progress_text))
    except ValueError:
        progress = 0
    return TaskStatus(task_id=task_id, status=status, progress=progress)


def wait_for_task(gmp, task_id: str, poll_interval: float = 10.0, on_progress=None) -> TaskStatus:
    """Poll a running task until it reaches a terminal status (Done,
    Stopped, or an error/failure state)."""
    terminal_statuses = {"Done", "Stopped", "Internal Error"}
    while True:
        status = get_task_status(gmp, task_id)
        if on_progress:
            on_progress(status)
        if status.status in terminal_statuses:
            return status
        time.sleep(poll_interval)


def get_report_xml(gmp, report_id: str) -> str:
    """Return the raw results report as an XML string (always available,
    no extra report format needed)."""
    response = gmp.get_report(report_id, report_format_id=None, details=True)
    return _tostring(response)


def export_report(gmp, report_id: str, report_format_id: str) -> bytes:
    """Export a report in a specific registered format (e.g. PDF, CSV).
    Use find_report_format_id() to resolve a format name to an id first."""
    response = gmp.get_report(report_id, report_format_id=report_format_id, details=True)
    report_el = response.find("report")
    if report_el is None or report_el.text is None:
        raise GvmAutomationError(f"No exportable content returned for report {report_id}.")
    import base64
    return base64.b64decode(report_el.text)


def _tostring(element) -> str:
    try:
        from lxml import etree
        return etree.tostring(element, pretty_print=True).decode("utf-8")
    except ImportError:
        import xml.etree.ElementTree as ET
        return ET.tostring(element, encoding="unicode")
