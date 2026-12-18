"""Check translated Python keywords preserve historical APIs and wire fields."""
import os
import hashlib
import json
import io
import tempfile
import sys
import unittest
from unittest.mock import patch, mock_open

SCRIPTS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'architecture', 'scripts')
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)
import mcp_egress_client as client
import mcp_ingestor as ingestor
import mcp_catalog as catalog
import monitor_channels as channels
import hcma_services as services
import tool_guest as guest
import execution_ledger
import lean_spec_audit as lean_audit
import monitor_multiplex as multiplex
import sign_ratification as signing_cli
import orchestrator
import action_governance
import domain_pipeline
from hcma._core import slug_canon
import audit_observer
import gvisor_monitoring
import px_observer
import incident_lifecycle
import sessions
import block_topology
import provenance
import perplexity_pruning
from hcma._core import agent_policy
from hcma._core import signer_uid
from hcma._core import sqlite_memory as storage
from hcma._core import hcma_recall as recall


class KeywordMigrationTest(unittest.TestCase):
    def test_mcp_request_preserves_wire_fields(self):
        with patch.object(client, '_request', side_effect=lambda meta, body, **kw: (meta, body)):
            old = client.request_mcp({}, epoca=7, hash_accion='a')
            new = client.request_mcp({}, epoch=7, action_hash='a')
            self.assertEqual(old, new)
            # (#184) el envelope v1 emite keys canónicas en inglés (epoch/action_hash).
            self.assertEqual(new[0]['epoch'], 7)
            self.assertEqual(new[0]['action_hash'], 'a')
            with self.assertRaises(TypeError):
                client.request_mcp({}, epoca=7, epoch=7)

    def test_catalog_keeps_historical_author_and_risk_keywords(self):
        self.assertIs(catalog.descubrir_server, catalog.discover_server)
        self.assertIs(catalog.pinear_tool, catalog.pin_tool)
        self.assertIs(catalog.snapshot_recetas, catalog.snapshot_recipes)
        schema = {"type": "object"}
        self.assertEqual(catalog.hash_tool("tool", descripcion="text", input_schema=schema),
                         catalog.hash_tool("tool", description="text", input_schema=schema))
        with self.assertRaises(TypeError):
            catalog.hash_tool("tool", descripcion="old", description="new", input_schema=schema)
        memory = storage.HCMAMemorySQLite(":memory:")
        try:
            catalog.discover_server(memory, "srv", session_id="operator")
            self.assertTrue(catalog.pin_server(memory, "srv", human_author="human"))
            catalog.register_tool(memory, "srv", "one", {"type": "object"}, riesgo=1)
            catalog.register_tool(memory, "srv", "two", {"type": "object"}, risk=1)
            one = catalog._read(memory, catalog._tool_key("srv", "one"))
            two = catalog._read(memory, catalog._tool_key("srv", "two"))
            self.assertEqual(one["riesgo"], two["riesgo"])
            with self.assertRaises(TypeError):
                catalog.pin_server(memory, "srv", autor_humano="a", human_author="b")
        finally:
            memory.close()

    def test_mcp_ingest_preserves_wire_fields(self):
        with patch.object(client, '_request', side_effect=lambda meta, body, **kw: (meta, body)):
            old = client.ingest_mcp(recetas=[], epoca=7, hash_accion='a')
            new = client.ingest_mcp(recipes=[], epoch=7, action_hash='a')
            self.assertEqual(old, new)
            self.assertEqual(new[0]['recetas'], [])

    def test_channels_keep_legacy_and_new_keywords(self):
        old = channels.allowed_for_channel(canal='vsock', tipo='leer_clave')
        new = channels.allowed_for_channel(channel='vsock', operation_type='leer_clave')
        self.assertEqual(old, new)
        with self.assertRaises(TypeError):
            channels.allowed_for_channel(canal='vsock', channel='vsock', tipo='leer_clave')

    def test_service_and_tool_keep_legacy_keywords(self):
        self.assertEqual(services.service_action('bad-service', 'restart', gobernado=True),
                         services.service_action('bad-service', 'restart', governed=True))
        self.assertEqual(guest.run_tool(herramienta='not-a-tool', entrada={}),
                         guest.run_tool(tool='not-a-tool', input_data={}))

    def test_ratification_cli_keeps_existing_flags_and_wire_fields(self):
        output = io.StringIO()
        args = ["--priv", "unused.pem", "--autor", "alice", "--teorema", "example",
                "--estado", "ratificado", "--hash", "abc", "--idioma", "es", "--nota", "ok"]
        with patch("builtins.open", mock_open(read_data=b"private")), \
             patch.object(signing_cli.FM, "sign_ratification", return_value="signed") as sign, \
             patch("sys.stdout", output):
            self.assertEqual(signing_cli.main(args), 0)
        sign.assert_called_once_with("example", "abc", "ratificado", "es", "ok", "alice", b"private")
        message = json.loads(output.getvalue())
        self.assertEqual(message["estado"], "ratificado")
        self.assertEqual(message["teorema"], "example")
        self.assertEqual(message["firma"], "signed")

    def test_lean_declaration_hash_keeps_original_canonical_fields(self):
        payload = {"kind": "def", "nombre": "x", "nl": "description", "tipo": "Nat",
                   "axiomas": ["a", "b"], "cuerpo": "def x : Nat := 1"}
        encoded = json.dumps(payload, ensure_ascii=False, sort_keys=True).encode()
        expected = hashlib.sha256(encoded).hexdigest()
        self.assertEqual(lean_audit._decl_hash("def", "x", "description", "Nat",
                                              ["b", "a"], body="def x : Nat := 1"), expected)

    def test_lean_explanation_alias_and_keywords(self):
        manifest = lean_audit.load_manifest()
        self.assertIs(lean_audit.explicar_teorema, lean_audit.explain_theorem)
        self.assertEqual(lean_audit.explicar_teorema(manifest, nombre="T6_recall_puro_iff"),
                         lean_audit.explain_theorem(manifest, name="T6_recall_puro_iff"))
        self.assertIs(lean_audit.explicar_todos, lean_audit.explain_all)

    def test_ledger_state_keywords_keep_wire_field(self):
        self.assertIs(execution_ledger.ExecutionLedger.leer, execution_ledger.ExecutionLedger.read)
        with tempfile.TemporaryDirectory() as directory:
            ledger = execution_ledger.ExecutionLedger(os.path.join(directory, "ledger.jsonl"))
            ledger.register("tool", "hash", "one", 1, estado="enviado")
            ledger.register("tool", "hash", "two", 1, state="enviado")
            entries, valid = ledger.read()
            self.assertTrue(valid)
            self.assertEqual([entry["estado"] for entry in entries], ["enviado", "enviado"])
            with self.assertRaises(TypeError):
                ledger.register("tool", "hash", "three", 1, estado="enviado", state="enviado")

    def test_explicit_legacy_prefix_names_match_historical_exports(self):
        self.assertIs(orchestrator.legacy_descomponer, orchestrator.descomponer)
        self.assertIs(action_governance.legacy_marcar_usada, action_governance.marcar_usada)
        self.assertIs(recall.legacy_autor_de, recall.autor_de)
        self.assertIs(storage.legacy_dueno_id, storage.dueno_id)
        self.assertIs(storage.HCMAMemorySQLite.legacy_alias_privado,
                      storage.HCMAMemorySQLite.alias_privado)
        self.assertEqual(agent_policy.LEGACY_RESERVADOS_AGENTE,
                         agent_policy.RESERVADOS_AGENTE)
        self.assertIs(signer_uid._legacy_es_signer, signer_uid._es_signer)
        self.assertIs(multiplex.MultiAgentLoop._legacy_leer,
                      multiplex.MultiAgentLoop._leer)
        loop = multiplex.MultiAgentLoop.__new__(multiplex.MultiAgentLoop)
        loop.legacy_n_agentes = 2
        self.assertEqual(loop.agent_count, 2)
        loop._legacy_instancia = "legacy-id"
        self.assertEqual(loop._instance_id, "legacy-id")
        peer = multiplex.Peer(None, "session")
        peer.legacy_saludado = True
        peer.legacy_es_vsock = True
        self.assertTrue(peer.greeted and peer.is_vsock)

    def test_orchestrator_legacy_aliases(self):
        self.assertIs(orchestrator.descomponer, orchestrator.decompose)
        self.assertIs(orchestrator.descomponer_v2, orchestrator.decompose_v2)
        self.assertIs(orchestrator.status_objective_orquestado, orchestrator.orchestrated_objective_status)

    def test_monitor_loop_legacy_aliases(self):
        self.assertIs(multiplex.LoopMultiagente, multiplex.MultiAgentLoop)
        self.assertIs(multiplex.servir, multiplex.serve)
        self.assertIs(multiplex.MultiAgentLoop._leer, multiplex.MultiAgentLoop._read)
        self.assertIs(multiplex.MultiAgentLoop._despachar, multiplex.MultiAgentLoop._dispatch)
        self.assertIs(multiplex.MultiAgentLoop._saludar, multiplex.MultiAgentLoop._greet)
        loop = multiplex.MultiAgentLoop.__new__(multiplex.MultiAgentLoop)
        loop._instancia = "legacy"
        self.assertEqual(loop._instance_id, "legacy")
        loop._instance_id = "modern"
        self.assertEqual(loop._instancia, "modern")
        peer = multiplex.Peer(None, "session")
        peer.saludado = True
        peer.es_vsock = True
        self.assertTrue(peer.greeted)
        self.assertTrue(peer.is_vsock)
        peer.greeted = False
        peer.is_vsock = False
        self.assertFalse(peer.saludado)
        self.assertFalse(peer.es_vsock)

    def test_legacy_constants_keep_serialized_values(self):
        self.assertEqual(catalog.PREFIJO, catalog.MCP_PREFIX)
        self.assertEqual(catalog.T_PINEADA, catalog.TOOL_PINNED)
        self.assertEqual(catalog.PREFIJO_RECETA, catalog.RECIPE_PREFIX)
        self.assertEqual(incident_lifecycle.PARCHEADO, incident_lifecycle.PATCHED)
        self.assertEqual(incident_lifecycle.REHABILITADO, incident_lifecycle.REHABILITATED)
        self.assertEqual(sessions.PREFIJO, sessions.SESSION_PREFIX)

    def test_domain_pipeline_accepts_both_spec_keywords(self):
        candidate = {"nombre": "example"}
        with patch.object(domain_pipeline, "propose_candidate", return_value=("example", 1, candidate)) as propose, \
             patch.object(domain_pipeline, "ratify_and_evaluate", return_value={}):
            old = domain_pipeline.create_domain(m=object(), spec_candidata=candidate)
            new = domain_pipeline.create_domain(m=object(), candidate_spec=candidate)
        self.assertEqual(old, new)
        self.assertEqual(propose.call_args.kwargs["spec"], candidate)
        with self.assertRaises(TypeError):
            domain_pipeline.create_domain(spec_candidata=candidate, candidate_spec=candidate)

    def test_metrics_legacy_names_and_keywords(self):
        self.assertIs(perplexity_pruning.metricas, perplexity_pruning.metrics)
        args = ([-0.2, -0.4], [-0.1, -0.2])
        old = perplexity_pruning.metricas(*args, sobrevive=[True, True])
        new = perplexity_pruning.metrics(*args, survives=[True, True])
        self.assertEqual(old, new)
        self.assertEqual(perplexity_pruning.pruned_perplexity(*args, sobrevive=[True, True]),
                         perplexity_pruning.pruned_perplexity(*args, survives=[True, True]))

    def test_canonical_hash_helpers_keep_legacy_names(self):
        for module in (block_topology, provenance):
            self.assertIs(module.hash_canonico, module.canonical_hash)
            self.assertEqual(module.hash_canonico({"a": 1}), module.canonical_hash({"a": 1}))

    def test_governance_and_language_helper_aliases(self):
        self.assertIs(action_governance.marcar_usada, action_governance.mark_used)
        self.assertIs(domain_pipeline.proponer_candidata, domain_pipeline.propose_candidate)
        self.assertIs(domain_pipeline.ratificar_y_evaluate, domain_pipeline.ratify_and_evaluate)
        self.assertIs(agent_policy._quitar_invisibles, agent_policy._remove_invisibles)
        self.assertIs(slug_canon.contiene_no_latino, slug_canon.contains_non_latin)
        self.assertTrue(slug_canon.contains_non_latin("東京"))

    def test_observer_and_policy_legacy_aliases(self):
        self.assertIs(audit_observer.procesar_audit, audit_observer.process_audit)
        self.assertIs(gvisor_monitoring.procesar_log, gvisor_monitoring.process_log)
        self.assertIs(gvisor_monitoring.procesar_exit, gvisor_monitoring.process_exit)
        self.assertIs(px_observer.procesar_px, px_observer.process_px)
        self.assertIs(agent_policy._es_letra_o_marca, agent_policy._is_letter_or_mark)
        self.assertIs(signer_uid._es_signer, signer_uid._is_signer)
        self.assertIs(signer_uid._uid_actual, signer_uid._current_uid)
        self.assertIs(storage.HCMAMemorySQLite.alias_privado, storage.HCMAMemorySQLite.private_alias)
        self.assertIs(catalog.hash_receta, catalog.hash_recipe)

    def test_recall_helper_legacy_aliases(self):
        self.assertIs(recall.autor_de, recall.author_of)
        self.assertIs(recall.es_propio, recall.is_own_fact)
        self.assertIs(recall._sin_prefijo, recall._strip_private_prefix)
        self.assertEqual(recall._strip_private_prefix("u:alice:favorite"), "favorite")

    def test_memory_helper_legacy_aliases(self):
        self.assertIs(storage.dueno_id, storage.canonical_owner_id)
        self.assertIs(storage.prefijo_privado, storage.private_key_prefix)
        self.assertIs(storage.sin_prefijo, storage.strip_private_prefix)
        self.assertIs(storage.dueno_de, storage.owner_from_key)
        self.assertEqual(storage.strip_private_prefix("u:alice:favorite"), "favorite")
        self.assertEqual(storage.owner_from_key("u:alice:favorite"), "alice")
        self.assertEqual(storage.private_key_prefix(user="alice"), "u:alice:")
        self.assertTrue(storage._es_tombstone_key("u:alice:revocado:favorite"))

    def test_memory_user_keywords_preserve_private_scope(self):
        memory = storage.HCMAMemorySQLite(":memory:")
        try:
            memory.write("u:alice:favorite", "saffron", source="usuario", verified=True)
            memory.write("u:bob:favorite", "indigo", source="usuario", verified=True)
            old = memory.all_current_scoped(usuario="alice")
            new = memory.all_current_scoped(user="alice")
            self.assertEqual(old, new)
            keys = {item["key"] for item in new}
            self.assertIn("u:alice:favorite", keys)
            self.assertNotIn("u:bob:favorite", keys)
            old_recall = recall.resolve("favorite", memory, usuario="alice")
            new_recall = recall.resolve("favorite", memory, user="alice")
            self.assertEqual(old_recall, new_recall)
            self.assertNotIn("u:bob:favorite", {fact["key"] for fact in new_recall["hechos"]})
            old_facts = memory.entity_facts("favorite", usuario="alice")
            self.assertEqual(old_facts, memory.entity_facts("favorite", user="alice"))
            self.assertEqual(memory.entity_facts(entidad="favorite", usuario="alice"),
                             memory.entity_facts(entity="favorite", user="alice"))
            self.assertEqual(memory.entity_properties(entidad="favorite"),
                             memory.entity_properties(entity="favorite"))
            with self.assertRaises(ValueError):
                memory.ratify_spec(teorema="!", estado="ratificado", nota="", idioma="es")
            with self.assertRaises(ValueError):
                memory.ratify_spec(theorem="!", state="ratificado", note="", language="es")
            self.assertEqual(storage.private_key(usuario="alice", key="favorite"),
                             storage.private_key(user="alice", key="favorite"))
            with self.assertRaises(TypeError):
                memory.all_current_scoped(usuario="alice", user="bob")
        finally:
            memory.close()

    def test_ingestor_preserves_empty_result(self):
        self.assertIs(ingestor.ingestar, ingestor.ingest)
        self.assertEqual(ingestor.ingestar(None, contenido=[], recetas_pineadas={}),
                         ingestor.ingestar(None, content=[], pinned_recipes={}))


if __name__ == '__main__':
    unittest.main()
