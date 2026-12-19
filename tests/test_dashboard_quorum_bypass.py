"""Regression: las rutas POST directas de incidentes/herramientas NO saltan el quórum (#207).

`POST /api/incidents/{rehabilitate,patch,delete}` y `POST /api/tools/action` deben respetar el
mismo gate que `/api/actions/propose`: en multi-usuario (`_n_users_active() > 1`) las acciones
security-degrading PROPONEN quórum (no ejecutan directo); en mono-usuario ejecutan directo.
`quarantine` y las ops no-degrading de herramientas siguen directas.
"""
import io
import json
import sys
from pathlib import Path
from unittest.mock import Mock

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


# ── incidentes ──────────────────────────────────────────────────────────────
def test_rehabilitate_multi_user_proposes_quorum(monkeypatch):
    h = handler({"id": "i-1", "reason": "revisado"})
    monkeypatch.setattr(app, "_n_users_active", lambda: 2)
    propose = Mock(return_value={"ok": True, "hash_propuesta": "h"})
    monkeypatch.setattr(app, "_propose_action_governed_via_monitor", propose)
    direct = Mock(return_value={"ok": True})
    monkeypatch.setattr(app, "_rehabilitar_directo_via_monitor", direct)
    status, result = h._incident_action("rehabilitate")
    assert status == 200
    propose.assert_called_once_with("rehabilitate_incident", "i-1", "alice", "revisado", {})
    direct.assert_not_called()


def test_delete_multi_user_proposes_quorum_with_reason_payload(monkeypatch):
    h = handler({"id": "i-1", "reason": "terminal"})
    monkeypatch.setattr(app, "_n_users_active", lambda: 2)
    propose = Mock(return_value={"ok": True, "hash_propuesta": "h"})
    monkeypatch.setattr(app, "_propose_action_governed_via_monitor", propose)
    direct = Mock(return_value={"ok": True})
    monkeypatch.setattr(app, "_delete_via_monitor", direct)
    assert h._incident_action("delete")[0] == 200
    propose.assert_called_once_with("delete_incident", "i-1", "alice", "terminal", {"reason": "terminal"})
    direct.assert_not_called()


def test_patch_multi_user_proposes_quorum_with_mitigation_payload(monkeypatch):
    h = handler({"id": "i-1", "reason": "parchado", "mitigation": "quitar binario"})
    monkeypatch.setattr(app, "_n_users_active", lambda: 2)
    propose = Mock(return_value={"ok": True, "hash_propuesta": "h"})
    monkeypatch.setattr(app, "_propose_action_governed_via_monitor", propose)
    assert h._incident_action("patch")[0] == 200
    propose.assert_called_once_with("patch_rehabilitate_incident", "i-1", "alice", "parchado",
                                    {"mitigation": "quitar binario"})


def test_quarantine_stays_direct_in_multi_user(monkeypatch):
    h = handler({"id": "i-1", "reason": "cuarentena"})
    monkeypatch.setattr(app, "_n_users_active", lambda: 2)
    propose = Mock(return_value={"ok": True})
    monkeypatch.setattr(app, "_propose_action_governed_via_monitor", propose)
    direct = Mock(return_value={"ok": True})
    monkeypatch.setattr(app, "_incident_op_via_monitor", direct)
    assert h._incident_action("quarantine")[0] == 200
    propose.assert_not_called()
    direct.assert_called_once()


def test_rehabilitate_multi_user_requires_reason(monkeypatch):
    h = handler({"id": "i-1"})
    monkeypatch.setattr(app, "_n_users_active", lambda: 2)
    propose = Mock(return_value={"ok": True})
    monkeypatch.setattr(app, "_propose_action_governed_via_monitor", propose)
    status, result = h._incident_action("rehabilitate")
    assert status == 400
    propose.assert_not_called()


def test_rehabilitate_single_user_executes_direct(monkeypatch):
    h = handler({"id": "i-1"})
    monkeypatch.setattr(app, "_n_users_active", lambda: 1)
    propose = Mock(return_value={"ok": True})
    monkeypatch.setattr(app, "_propose_action_governed_via_monitor", propose)
    direct = Mock(return_value={"ok": True})
    monkeypatch.setattr(app, "_rehabilitar_directo_via_monitor", direct)
    assert h._incident_action("rehabilitate")[0] == 200
    direct.assert_called_once_with("i-1")
    propose.assert_not_called()


# ── herramientas ────────────────────────────────────────────────────────────
def test_approve_installation_multi_user_proposes_quorum(monkeypatch):
    h = handler({"tool_id": "t-1", "action": "approve_installation", "reason": "revisado"})
    monkeypatch.setattr(app, "_n_users_active", lambda: 2)
    propose = Mock(return_value={"ok": True, "hash_propuesta": "h"})
    monkeypatch.setattr(app, "_propose_action_governed_via_monitor", propose)
    direct = Mock(return_value={"ok": True})
    monkeypatch.setattr(app, "_tool_action_via_monitor", direct)
    assert h._tool_action()[0] == 200
    propose.assert_called_once_with("approve_tool_installation", "t-1", "alice", "revisado", {})
    direct.assert_not_called()


def test_approve_wiring_multi_user_proposes_quorum(monkeypatch):
    h = handler({"tool_id": "t-1", "action": "approve_wiring", "reason": "revisado"})
    monkeypatch.setattr(app, "_n_users_active", lambda: 2)
    propose = Mock(return_value={"ok": True, "hash_propuesta": "h"})
    monkeypatch.setattr(app, "_propose_action_governed_via_monitor", propose)
    assert h._tool_action()[0] == 200
    propose.assert_called_once_with("approve_tool_wiring", "t-1", "alice", "revisado", {})


def test_reject_stays_direct_in_multi_user(monkeypatch):
    h = handler({"tool_id": "t-1", "action": "reject", "reason": "malicioso"})
    monkeypatch.setattr(app, "_n_users_active", lambda: 2)
    propose = Mock(return_value={"ok": True})
    monkeypatch.setattr(app, "_propose_action_governed_via_monitor", propose)
    direct = Mock(return_value={"ok": True})
    monkeypatch.setattr(app, "_tool_action_via_monitor", direct)
    assert h._tool_action()[0] == 200
    propose.assert_not_called()
    direct.assert_called_once_with("t-1", "reject_tool", {"reason": "malicioso"})


def test_approve_installation_single_user_executes_direct(monkeypatch):
    h = handler({"tool_id": "t-1", "action": "approve_installation"})
    monkeypatch.setattr(app, "_n_users_active", lambda: 1)
    propose = Mock(return_value={"ok": True})
    monkeypatch.setattr(app, "_propose_action_governed_via_monitor", propose)
    direct = Mock(return_value={"ok": True})
    monkeypatch.setattr(app, "_tool_action_via_monitor", direct)
    assert h._tool_action()[0] == 200
    direct.assert_called_once_with("t-1", "approve_tool_installation", {})
    propose.assert_not_called()
