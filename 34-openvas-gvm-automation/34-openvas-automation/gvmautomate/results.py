"""
results.py
----------
Parses a GMP "get_report" XML response into a simple, JSON-friendly
structure of vulnerability results, and renders console/JSON/HTML
reports, mirroring the pattern used by the other scanner projects in
this set.
"""

from __future__ import annotations

import html
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


@dataclass
class Finding:
    name: str
    severity: float
    threat: str
    host: str
    port: str
    description: str = ""


def parse_results(report_response) -> list[Finding]:
    """
    `report_response` is the Element returned by gmp.get_report(...).
    GMP's report XML nests individual findings under
    report/report/results/result.
    """
    findings: list[Finding] = []
    for result_el in report_response.findall(".//results/result"):
        name = result_el.findtext("name") or "Unnamed finding"
        severity_text = result_el.findtext("severity") or "0.0"
        try:
            severity = float(severity_text)
        except ValueError:
            severity = 0.0
        threat = result_el.findtext("threat") or "Log"
        host = result_el.findtext("host") or ""
        port = result_el.findtext("port") or ""
        description = result_el.findtext("description") or ""
        findings.append(Finding(name=name, severity=severity, threat=threat,
                                 host=host, port=port, description=description))
    findings.sort(key=lambda f: f.severity, reverse=True)
    return findings


def to_report_dict(target: str, findings: list[Finding]) -> dict[str, Any]:
    by_threat: dict[str, int] = {}
    for f in findings:
        by_threat[f.threat] = by_threat.get(f.threat, 0) + 1
    return {
        "tool": "openvas-gvm-automation",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "target": target,
        "finding_count": len(findings),
        "summary_by_threat": by_threat,
        "findings": [f.__dict__ for f in findings],
        "disclaimer": (
            "Findings come directly from your OpenVAS/GVM scan engine. "
            "Review and validate before remediation or disclosure."
        ),
    }


def write_json(target: str, findings: list[Finding], path: str) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump(to_report_dict(target, findings), f, indent=2)


def print_console(target: str, findings: list[Finding]) -> None:
    data = to_report_dict(target, findings)
    print(f"\n=== OpenVAS/GVM scan report: {target} ===")
    print(f"Generated: {data['generated_at']}")
    print(f"Total findings: {data['finding_count']}")
    if data["summary_by_threat"]:
        print(f"By threat level: {data['summary_by_threat']}")
    for finding in findings[:50]:
        print(f"\n[{finding.threat} | CVSS {finding.severity}] {finding.name}")
        print(f"  Host: {finding.host}  Port: {finding.port}")
        if finding.description:
            d = finding.description.strip().replace("\n", " ")
            print(f"  {d[:200]}{'...' if len(d) > 200 else ''}")
    if len(findings) > 50:
        print(f"\n... and {len(findings) - 50} more. See the JSON/HTML report for the full list.")
    print(f"\n{data['disclaimer']}\n")


def write_html(target: str, findings: list[Finding], path: str) -> None:
    data = to_report_dict(target, findings)
    threat_colors = {"Critical": "#f85149", "High": "#f85149", "Medium": "#d29922",
                      "Low": "#58a6ff", "Log": "#8b949e"}
    rows = []
    for f in findings:
        color = threat_colors.get(f.threat, "#8b949e")
        rows.append(f"""
        <tr>
          <td><span class="badge" style="background:{color}">{html.escape(f.threat)}</span></td>
          <td>{f.severity}</td>
          <td>{html.escape(f.name)}</td>
          <td>{html.escape(f.host)}:{html.escape(f.port)}</td>
          <td>{html.escape((f.description or '')[:300])}</td>
        </tr>""")

    doc = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>OpenVAS/GVM Report - {html.escape(target)}</title>
<style>
  body {{ font-family: -apple-system, Segoe UI, Roboto, sans-serif; margin: 2rem; background:#0b0f14; color:#e6edf3; }}
  h1 {{ font-size: 1.4rem; }}
  table {{ border-collapse: collapse; width: 100%; margin-top: 1rem; }}
  th, td {{ border: 1px solid #30363d; padding: 0.5rem 0.75rem; text-align: left; vertical-align: top; }}
  th {{ background: #161b22; }}
  tr:nth-child(even) {{ background: #10151c; }}
  .badge {{ color: #0b0f14; font-weight: 600; padding: 0.15rem 0.5rem; border-radius: 4px; font-size: 0.85rem; }}
  .disclaimer {{ margin-top: 1.5rem; padding: 1rem; border-left: 4px solid #d29922; background: #161b22; }}
</style>
</head>
<body>
  <h1>OpenVAS / GVM Scan Report</h1>
  <p><strong>Target:</strong> {html.escape(target)}<br>
     <strong>Generated:</strong> {html.escape(data['generated_at'])}<br>
     <strong>Total findings:</strong> {data['finding_count']}</p>
  <table>
    <thead><tr><th>Threat</th><th>CVSS</th><th>Finding</th><th>Host:Port</th><th>Description</th></tr></thead>
    <tbody>{''.join(rows) if rows else '<tr><td colspan="5">No findings.</td></tr>'}</tbody>
  </table>
  <div class="disclaimer">{html.escape(data['disclaimer'])}</div>
</body>
</html>"""
    with open(path, "w", encoding="utf-8") as f:
        f.write(doc)
