"""Dashboard API routes and request fields use their English names."""
import io
import json
from unittest.mock import Mock
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "architecture" / "dashboard"))
import app


def handler(body=None):
    h = app.Handler.__new__(app.Handler)
    payload = json.dumps(body or {}).encode()
    h.rfile = io.BytesIO(payload)
    h.headers = {"Content-Length": str(len(payload))}
    h._user = {"username": "alice"}
    h._send = Mock(side_effect=lambda status, data: (status, data))
    return h


def test_service_action_uses_english_fields(monkeypatch):
    h = handler()
    h._read_json = Mock(return_value={"service": "hcma-monitor", "action": "restart"})
    service_action = Mock(return_value={"ok": True})
    monkeypatch.setattr(app.hcma_services, "service_action", service_action)
    assert h._service_action()[0] == 200
    service_action.assert_called_once_with("hcma-monitor", "restart")


def test_delete_forwards_english_request_fields(monkeypatch):
    h = handler({"key": "fact:key", "reason": "legal", "category": "legal"})
    h._puede_tocar_key = Mock(return_value=True)
    monkeypatch.setattr(app, "_n_users_active", lambda: 1)
    import sqlite_memory
    monkeypatch.setattr(sqlite_memory, "deletion_route", lambda *args: "direct")
    delete = Mock(return_value={"ok": True})
    monkeypatch.setattr(app, "_delete_fact_via_monitor", delete)
    assert h._memory_delete("delete")[0] == 200
    delete.assert_called_once_with("fact:key", "alice", "legal", "legal")


def test_propose_forwards_english_request_fields(monkeypatch):
    h = handler({"action_type": "test", "target": "x", "reason": "needed", "payload": {}})
    monkeypatch.setattr(app, "_n_users_active", lambda: 2)
    propose = Mock(return_value={"ok": True})
    monkeypatch.setattr(app, "_propose_action_governed_via_monitor", propose)
    assert h._action_propose()[0] == 200
    propose.assert_called_once_with("test", "x", "alice", "needed", {})


def test_post_routes_dispatch_new_names():
    for path, method in [("/api/service/action", "_service_action"),
                         ("/api/actions/propose", "_action_propose"),
                         ("/api/tools/action", "_tool_action")]:
        h = handler()
        h.path = path
        h._authorized = h._origin_ok = h._require_admin = h._can_act = Mock(return_value=True)
        setattr(h, method, Mock(return_value="dispatched"))
        assert h.do_POST() == "dispatched"
        getattr(h, method).assert_called_once_with()


def test_egress_snapshot_uses_english_fields():
    snapshot = app.egress_metrics.snapshot(window_s=60, now=0)
    assert {"window_s", "errors", "error_rate_pct", "by_method", "by_route",
            "by_status", "latency_ms", "series_1m", "recent"} <= snapshot.keys()
    assert "ventana_s" not in snapshot


def test_service_status_uses_english_fields(monkeypatch):
    monkeypatch.setattr(app.hcma_services, "SERVICES", ["example"])
    monkeypatch.setattr(app.hcma_services, "_show_cached", lambda service: {})
    monkeypatch.setattr(app.hcma_services, "_can_read_journal", lambda: False)
    monkeypatch.setattr(app.hcma_services, "_journal_tail", lambda service: [])
    snapshot = app.hcma_services.service_status()
    assert snapshot["services"][0]["service"] == "example"
    assert snapshot["journal_readable"] is False
    assert "servicios" not in snapshot


def test_governance_empty_responses_use_english_fields(monkeypatch):
    monkeypatch.setattr(app, "_memory", lambda: None)
    monkeypatch.setattr(app, "_n_users_active", lambda: 2)
    assert app._incidentes() == {"available": False, "active": [], "history": []}
    assert app._tools() == {"available": False, "tools": []}
    assert app._actions_gobernadas() == {"available": False, "quorum": 1,
                                         "user_count": 2, "pending": []}


def test_inventory_translates_schema_without_rewriting_values(monkeypatch):
    import inventory
    monkeypatch.setattr(inventory, "enumerate_inventory", lambda: {
        "binarios": [{"nombre": "python", "disponible": True, "version": "3"}],
        "mathlib_version": "x", "n_paquetes_python": 4,
        "vulnerabilidades": {"pip_check_roto": ["missing"], "cve_scanner": "none"},
    })
    result = app._inventory()
    assert result["binaries"] == [{"name": "python", "available": True, "version": "3"}]
    assert result["python_package_count"] == 4
    assert result["vulnerabilities"]["broken_dependencies"] == ["missing"]


def test_system_response_uses_english_fields(monkeypatch):
    monkeypatch.setattr(app, "_processes_hcma", lambda: {})
    import psutil
    from types import SimpleNamespace
    monkeypatch.setattr(psutil, "virtual_memory", lambda: SimpleNamespace(total=100, used=40, available=60, percent=40))
    monkeypatch.setattr(psutil, "swap_memory", lambda: SimpleNamespace(total=10, used=2, percent=20))
    system = app._system()
    assert {"memory", "swap", "disk", "processes", "series_1s", "series_1m", "series_1h"} <= system.keys()
    assert {"used", "available"} <= system["memory"].keys()
    assert "used" in system["swap"]
    assert "memoria" not in system


def test_monitor_accepts_english_operations_without_weakening_channels():
    import monitor_facade as facade
    import monitor_channels as channels
    import pytest
    assert facade._validate_op({"operation_type": "quarantine_incident"}) == "quarantine_incident"
    assert channels.allowed_for_channel("gobernanza", "quarantine_incident")
    assert not channels.allowed_for_channel("vsock", "quarantine_incident")
    assert "quarantine_incident" in facade._SAFE_MODE_EXEMPT_OPS
    assert "approve_tool_installation" not in facade._SAFE_MODE_EXEMPT_OPS
    with pytest.raises(facade.OpError):
        facade._validate_op({"operation_type": "quarantine_incident", "tipo": "escribir_hecho"})


def test_english_governance_message_reaches_existing_store_schema():
    import monitor_facade as facade
    monitor = facade.MonitorFacade.__new__(facade.MonitorFacade)
    monitor.memory = Mock()
    monitor.memory.propose_governed_action.return_value = {"hash_propuesta": "h"}
    result = monitor._op_propose_governed_action({
        "operation_type": "propose_governed_action", "action_type": "rehabilitate_incident",
        "target": "incident-1", "author": "alice", "reason": "reviewed", "payload": {},
    })
    assert result["ok"]
    monitor.memory.propose_governed_action.assert_called_once_with(
        "rehabilitate_incident", "incident-1", author="alice", reason="reviewed", payload={})


def test_existing_and_new_governed_actions_both_execute(monkeypatch):
    import monitor_facade as facade
    import incident_lifecycle
    run = Mock(return_value=True)
    monkeypatch.setattr(incident_lifecycle, "rehabilitate", run)
    monitor = facade.MonitorFacade.__new__(facade.MonitorFacade)
    monitor.memory = Mock()
    for action in ("rehabilitar_incidente", "rehabilitate_incident"):
        assert monitor._execute_action_governed(action, "i", "alice") == {"ok": True}
    assert run.call_count == 2


def test_dashboard_sends_english_governance_protocol(monkeypatch):
    send = Mock(return_value={"ok": True})
    monkeypatch.setattr(app, "_incident_op_via_monitor", send)
    app._propose_action_governed_via_monitor("rehabilitate_incident", "i", "alice", "reviewed")
    send.assert_called_once_with({"operation_type": "propose_governed_action",
                                  "action_type": "rehabilitate_incident", "target": "i",
                                  "author": "alice", "reason": "reviewed", "payload": {}})


def test_vote_api_translates_its_request_and_response(monkeypatch):
    h = handler({"proposal_hash": "proposal"})
    vote = Mock(return_value={"ok": True, "ejecutada": True, "tipo_accion": "rehabilitate_incident",
                              "objetivo": "i", "n_votos": 2, "quorum": 2})
    monkeypatch.setattr(app, "_vote_action_governed_via_monitor", vote)
    status, result = h._action_vote()
    assert status == 200
    assert result == {"ok": True, "executed": True, "action_type": "rehabilitate_incident",
                      "target": "i", "vote_count": 2, "quorum": 2}
    vote.assert_called_once_with("proposal", "alice")


def test_monitor_tool_install_uses_english_origin(monkeypatch):
    import monitor_facade as facade
    import tool_lifecycle
    scan = Mock(return_value={"ok": True})
    monkeypatch.setattr(tool_lifecycle, "scan_and_mark_installed", scan)
    monitor = facade.MonitorFacade.__new__(facade.MonitorFacade)
    monitor.memory = Mock()
    result = monitor._op_scan_install_tool({"tool_id": "tool", "path": "/artifact", "origin": "internet"})
    assert result == {"ok": True}
    scan.assert_called_once_with(monitor.memory, "tool", "/artifact", "internet")
