from unittest.mock import MagicMock

import pytest
from lxml import etree

from gvmautomate import automation


def xml(s: str):
    return etree.fromstring(s)


def test_find_scan_config_id_matches_by_name():
    gmp = MagicMock()
    gmp.get_scan_configs.return_value = xml(
        '<get_configs_response>'
        '<config id="abc"><name>Full and fast</name></config>'
        '<config id="def"><name>Discovery</name></config>'
        '</get_configs_response>'
    )
    assert automation.find_scan_config_id(gmp, "Full and fast") == "abc"


def test_find_scan_config_id_raises_when_missing():
    gmp = MagicMock()
    gmp.get_scan_configs.return_value = xml('<get_configs_response></get_configs_response>')
    with pytest.raises(automation.GvmAutomationError):
        automation.find_scan_config_id(gmp, "Nonexistent")


def test_find_scanner_id_matches_by_name():
    gmp = MagicMock()
    gmp.get_scanners.return_value = xml(
        '<get_scanners_response>'
        '<scanner id="scn-1"><name>OpenVAS Default</name></scanner>'
        '</get_scanners_response>'
    )
    assert automation.find_scanner_id(gmp, "OpenVAS Default") == "scn-1"


def test_create_target_returns_id():
    gmp = MagicMock()
    gmp.create_target.return_value = xml('<create_target_response id="tgt-1" status="201"/>')
    target_id = automation.create_target(gmp, "my-target", ["192.168.1.50"])
    assert target_id == "tgt-1"
    gmp.create_target.assert_called_once()


def test_create_target_raises_without_id():
    gmp = MagicMock()
    gmp.create_target.return_value = xml('<create_target_response status="400"/>')
    with pytest.raises(automation.GvmAutomationError):
        automation.create_target(gmp, "my-target", ["192.168.1.50"])


def test_create_and_start_task_returns_ids():
    gmp = MagicMock()
    gmp.create_task.return_value = xml('<create_task_response id="task-1" status="201"/>')
    gmp.start_task.return_value = xml(
        '<start_task_response status="202"><report_id>rep-1</report_id></start_task_response>'
    )
    task_id, report_id = automation.create_and_start_task(gmp, "scan-1", "tgt-1", "cfg-1", "scn-1")
    assert task_id == "task-1"
    assert report_id == "rep-1"


def test_get_task_status_parses_progress():
    gmp = MagicMock()
    gmp.get_task.return_value = xml(
        '<get_tasks_response>'
        '<task id="task-1"><status>Running</status><progress>42</progress></task>'
        '</get_tasks_response>'
    )
    status = automation.get_task_status(gmp, "task-1")
    assert status.status == "Running"
    assert status.progress == 42


def test_wait_for_task_returns_on_terminal_status():
    gmp = MagicMock()
    gmp.get_task.return_value = xml(
        '<get_tasks_response>'
        '<task id="task-1"><status>Done</status><progress>100</progress></task>'
        '</get_tasks_response>'
    )
    status = automation.wait_for_task(gmp, "task-1", poll_interval=0.01)
    assert status.status == "Done"
    assert status.progress == 100
