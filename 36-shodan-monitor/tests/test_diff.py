from shodanmonitor.client import HostSnapshot
from shodanmonitor.diff import diff_snapshots


def test_diff_new_target_reports_single_info_change():
    current = HostSnapshot(target="host1", ip="1.2.3.4", ports=[22, 80], vulns=[])
    changes = diff_snapshots(None, current)
    assert len(changes) == 1
    assert changes[0].kind == "new_target"
    assert changes[0].severity == "info"


def test_diff_detects_new_open_port():
    previous = HostSnapshot(target="host1", ip="1.2.3.4", ports=[22], products={22: "OpenSSH"})
    current = HostSnapshot(target="host1", ip="1.2.3.4", ports=[22, 3389],
                            products={22: "OpenSSH", 3389: "RDP"})
    changes = diff_snapshots(previous, current)
    new_port_changes = [c for c in changes if c.kind == "new_port"]
    assert len(new_port_changes) == 1
    assert "3389" in new_port_changes[0].summary
    assert new_port_changes[0].severity == "warning"


def test_diff_detects_closed_port():
    previous = HostSnapshot(target="host1", ip="1.2.3.4", ports=[22, 8080])
    current = HostSnapshot(target="host1", ip="1.2.3.4", ports=[22])
    changes = diff_snapshots(previous, current)
    closed = [c for c in changes if c.kind == "closed_port"]
    assert len(closed) == 1
    assert "8080" in closed[0].summary


def test_diff_detects_product_change():
    previous = HostSnapshot(target="host1", ip="1.2.3.4", ports=[80], products={80: "Apache"})
    current = HostSnapshot(target="host1", ip="1.2.3.4", ports=[80], products={80: "nginx"})
    changes = diff_snapshots(previous, current)
    product_changes = [c for c in changes if c.kind == "product_change"]
    assert len(product_changes) == 1
    assert "Apache" in product_changes[0].summary and "nginx" in product_changes[0].summary


def test_diff_detects_new_vuln_as_critical():
    previous = HostSnapshot(target="host1", ip="1.2.3.4", ports=[80], vulns=[])
    current = HostSnapshot(target="host1", ip="1.2.3.4", ports=[80], vulns=["CVE-2024-0001"])
    changes = diff_snapshots(previous, current)
    vuln_changes = [c for c in changes if c.kind == "new_vuln"]
    assert len(vuln_changes) == 1
    assert vuln_changes[0].severity == "critical"
    assert "CVE-2024-0001" in vuln_changes[0].summary


def test_diff_no_changes_when_identical():
    previous = HostSnapshot(target="host1", ip="1.2.3.4", ports=[80], products={80: "nginx"}, vulns=[])
    current = HostSnapshot(target="host1", ip="1.2.3.4", ports=[80], products={80: "nginx"}, vulns=[])
    changes = diff_snapshots(previous, current)
    assert changes == []
