"""Regression tests for security checks preserved during merge reconciliation."""
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'architecture' / 'scripts'))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'architecture' / 'dashboard'))
import ablation
import calculator
import canonical_intent
import action_governance
import asymmetric_signature
import sqlite_memory
import monitor_multiplex
import skill_lib
import mcp_egress_daemon
try:
    import app
except ModuleNotFoundError as exc:
    if exc.name != "psutil":
        raise
    app = None


class MergeSecurityGuardsTest(unittest.TestCase):
    def test_signed_epochs_accept_both_formats_without_weakening_binding(self):
        legacy = action_governance._action_payload("need", "tool", {}, 100, "nonce", 4)
        modern = dict(legacy)
        modern["epoch"] = modern.pop("epoca")
        for expected in (legacy, modern):
            with self.subTest(format=list(expected)), patch.object(asymmetric_signature, "verify", side_effect=lambda _d, payload, _sig: payload == expected):
                self.assertTrue(action_governance.verify_action("need", "tool", {}, 100, "signature", "nonce", 4))
                self.assertFalse(action_governance.verify_action("need", "tool", {}, 100, "signature", "nonce", 5))

    def test_existing_english_quorum_prevents_rebootstrap(self):
        m = sqlite_memory.HCMAMemorySQLite(":memory:")
        try:
            m.conn.execute("INSERT INTO hcma_meta(k,v) VALUES('revocation_quorum','3')")
            m.conn.commit()
            self.assertEqual(m.revocation_quorum(), 3)
            with self.assertRaises(ValueError):
                m.set_revocation_quorum(1)
        finally:
            m.close()

    def test_renamed_operations_remain_human_only(self):
        for operation in ("create_alias", "propose_governed_action", "vote_governed_action", "promote_claim"):
            self.assertIn(operation, monitor_multiplex.GOVERNANCE_OPS)
            self.assertNotIn(operation, monitor_multiplex.AGENT_OPS)

    def test_test_mode_uses_real_uid_not_override(self):
        with patch('os.getuid', return_value=999), patch.dict('os.environ', {'HCMA_PRUEBA_OVERRIDE': '1'}):
            self.assertFalse(ablation.test_mode())
        with patch('os.getuid', return_value=1000):
            self.assertTrue(ablation.test_mode())

    def test_intent_rejects_path_and_query_injection(self):
        base = {'schema': 1, 'tipo': 'http', 'metodo': 'GET', 'scheme': 'https',
                'host': 'example.com', 'path': '/v1'}
        for path in ('/a/../b', '/a?b', '/a b'):
            with self.subTest(path=path), self.assertRaises(canonical_intent.InvalidIntentError):
                canonical_intent.validate_http({**base, 'path': path})
        with self.assertRaises(canonical_intent.InvalidIntentError):
            canonical_intent.validate_http({**base, 'query': [{'clave': 'a=1&b', 'valor': 'x'}]})

    def test_skill_rejects_attribute_escape(self):
        with self.assertRaises(ValueError):
            skill_lib._compile_impl('def calcular(x):\n return ().__class__', 'calcular')
        self.assertEqual(skill_lib._compile_impl('def calcular(x):\n return x + 1', 'calcular')(1), 2)

    def test_mcp_dns_rejects_private_address(self):
        answer = [(2, 1, 6, "", ("127.0.0.1", 443))]
        with patch.object(mcp_egress_daemon.socket, "getaddrinfo", return_value=answer):
            with self.assertRaises(mcp_egress_daemon.Bloqueado):
                mcp_egress_daemon.resolver_publico("example.com", 443)

    @unittest.skipIf(app is None, "dashboard dependency psutil is unavailable")
    def test_private_document_never_reaches_shared_chunk_storage(self):
        with patch.object(app, "_incidente_op_via_monitor") as write:
            result = app._ingest_document("note.txt", "", "", "private text", "alice")
        self.assertFalse(result["ok"])
        write.assert_not_called()

    def test_calculator_rejects_complex_result_and_normalizes_units(self):
        with self.assertRaises(calculator.CalcError):
            calculator.evaluate('(-1)**0.5')
        result = calculator.compute({'inputs': {}, 'formulas': [{'name': 'x', 'expr': '2+2', 'unit': 1}]})
        self.assertEqual((result[0]['value'], result[0]['unit']), (4.0, ''))


if __name__ == '__main__':
    unittest.main()
