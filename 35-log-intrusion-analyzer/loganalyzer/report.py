"""
report.py
---------
Renders detector Findings as console output, JSON, or a styled HTML
report, matching the pattern used by the other tools in this project set.
"""

from __future__ import annotations

import html
import json
from datetime import datetime, timezone
from typing import Any

from .detectors import Finding

SEVERITY_COLORS = {"high": "#f85149", "medium": "#d29922", "low": "#58a6ff"}


def to_report_dict(source_description: str, findings: list[Finding], total_events: int) -> dict[str, Any]:
    by_severity: dict[str, int] = {}
    for f in findings:
        by_severity[f.severity] = by_severity.get(f.severity, 0) + 1
    return {
        "tool": "network-log-intrusion-analyzer",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "source": source_description,
        "total_events_parsed": total_events,
        "finding_count": len(findings),
        "summary_by_severity": by_severity,
        "findings": [f.__dict__ for f in findings],
        "disclaimer": (
            "These are heuristic findings from pattern-matching and "
            "threshold rules, not confirmed incidents. Investigate each "
            "one manually before taking action (e.g. blocking an IP)."
        ),
    }


def print_console(source_description: str, findings: list[Finding], total_events: int) -> None:
    data = to_report_dict(source_description, findings, total_events)
    print(f"\n=== Log analysis report: {source_description} ===")
    print(f"Generated: {data['generated_at']}")
    print(f"Events parsed: {total_events}")
    print(f"Findings: {data['finding_count']}")
    if data["summary_by_severity"]:
        print(f"By severity: {data['summary_by_severity']}")
    for f in findings:
        print(f"\n[{f.severity.upper()}] {f.rule} — {f.source_ip}")
        print(f"  {f.summary}")
        for sample in f.sample_lines[:3]:
            print(f"    > {sample[:160]}")
    print(f"\n{data['disclaimer']}\n")


def write_json(source_description: str, findings: list[Finding], total_events: int, path: str) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump(to_report_dict(source_description, findings, total_events), f, indent=2)


def write_html(source_description: str, findings: list[Finding], total_events: int, path: str) -> None:
    data = to_report_dict(source_description, findings, total_events)
    rows = []
    for f in findings:
        color = SEVERITY_COLORS.get(f.severity, "#8b949e")
        samples_html = "".join(f"<li><code>{html.escape(s[:200])}</code></li>" for s in f.sample_lines[:5])
        rows.append(f"""
        <tr>
          <td><span class="badge" style="background:{color}">{html.escape(f.severity.upper())}</span></td>
          <td>{html.escape(f.rule)}</td>
          <td>{html.escape(f.source_ip)}</td>
          <td>{f.count}</td>
          <td>{html.escape(f.summary)}</td>
          <td><ul>{samples_html}</ul></td>
        </tr>""")

    doc = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Log Intrusion Analysis - {html.escape(source_description)}</title>
<style>
  body {{ font-family: -apple-system, Segoe UI, Roboto, sans-serif; margin: 2rem; background:#0b0f14; color:#e6edf3; }}
  h1 {{ font-size: 1.4rem; }}
  table {{ border-collapse: collapse; width: 100%; margin-top: 1rem; }}
  th, td {{ border: 1px solid #30363d; padding: 0.5rem 0.75rem; text-align: left; vertical-align: top; }}
  th {{ background: #161b22; }}
  tr:nth-child(even) {{ background: #10151c; }}
  .badge {{ color: #0b0f14; font-weight: 600; padding: 0.15rem 0.5rem; border-radius: 4px; font-size: 0.85rem; }}
  .disclaimer {{ margin-top: 1.5rem; padding: 1rem; border-left: 4px solid #d29922; background: #161b22; }}
  code {{ color: #79c0ff; font-size: 0.85rem; }}
  ul {{ margin: 0; padding-left: 1.1rem; }}
</style>
</head>
<body>
  <h1>Network Log Intrusion Analysis</h1>
  <p><strong>Source:</strong> {html.escape(source_description)}<br>
     <strong>Generated:</strong> {html.escape(data['generated_at'])}<br>
     <strong>Events parsed:</strong> {data['total_events_parsed']}<br>
     <strong>Findings:</strong> {data['finding_count']}</p>
  <table>
    <thead><tr><th>Severity</th><th>Rule</th><th>Source IP</th><th>Count</th><th>Summary</th><th>Samples</th></tr></thead>
    <tbody>{''.join(rows) if rows else '<tr><td colspan="6">No suspicious patterns detected.</td></tr>'}</tbody>
  </table>
  <div class="disclaimer">{html.escape(data['disclaimer'])}</div>
</body>
</html>"""
    with open(path, "w", encoding="utf-8") as f:
        f.write(doc)
