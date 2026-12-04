import os

from shodanmonitor.client import HostSnapshot
from shodanmonitor.state import load_state, save_state


def test_save_and_load_roundtrip(tmp_path):
    path = os.path.join(tmp_path, "state.json")
    snap = HostSnapshot(target="host1", ip="1.2.3.4", ports=[22, 80],
                         products={22: "OpenSSH", 80: "nginx"}, vulns=["CVE-2024-0001"])
    save_state(path, {"host1": snap})

    loaded = load_state(path)
    assert "host1" in loaded
    assert loaded["host1"].ports == [22, 80]
    assert loaded["host1"].products[22] == "OpenSSH"
    assert loaded["host1"].vulns == ["CVE-2024-0001"]


def test_load_state_missing_file_returns_empty_dict(tmp_path):
    path = os.path.join(tmp_path, "does_not_exist.json")
    assert load_state(path) == {}
