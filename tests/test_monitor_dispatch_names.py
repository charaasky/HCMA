import sys
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'architecture/scripts'))
import monitor_facade
import monitor_multiplex
from sqlite_memory import HCMAMemorySQLite


class MonitorDispatchTests(unittest.TestCase):
    def test_all_mapped_and_governance_handlers_exist(self):
        for operation, handler in monitor_facade._OPERATION_HANDLERS.items():
            with self.subTest(operation=operation):
                self.assertTrue(callable(getattr(monitor_facade.MonitorFacade, handler, None)))
        for operation in monitor_multiplex.GOVERNANCE_OPS:
            handler = monitor_facade._OPERATION_HANDLERS.get(operation, '_op_' + operation)
            with self.subTest(governance_operation=operation):
                self.assertTrue(callable(getattr(monitor_facade.MonitorFacade, handler, None)))

    def test_read_key_dispatch_and_unknown_operation(self):
        memory = HCMAMemorySQLite(':memory:')
        try:
            facade = monitor_facade.MonitorFacade(memory)
            result = facade.request({'tipo': 'leer_clave', 'key': 'missing'})
            self.assertNotIn('operación desconocida', result.get('detalle', ''))
            unknown = facade.request({'tipo': 'not_a_real_operation'})
            self.assertFalse(unknown['ok'])
            self.assertIn('operación desconocida', unknown['detalle'])
            translated = facade.request({'tipo': 'delete_incident', 'id': 'example'})
            self.assertFalse(translated['ok'])
            self.assertIn('operación desconocida', translated['detalle'])
        finally:
            memory.close()

    def test_self_ratification_exports_resolve(self):
        import self_ratification
        for name in self_ratification.__all__:
            with self.subTest(name=name):
                self.assertTrue(hasattr(self_ratification, name))

    def test_nonce_registry_is_a_singleton(self):
        import nonces_monitor
        from unittest.mock import patch
        with patch.object(nonces_monitor, '_instance', None), patch.object(nonces_monitor, 'NonceRegistry') as factory:
            first = nonces_monitor.registry(current_epoch=3)
            self.assertIs(nonces_monitor.registry(current_epoch=4), first)
            factory.assert_called_once_with(current_epoch=3)

    def test_internal_handler_names_cannot_bypass_operation_allowlists(self):
        memory = HCMAMemorySQLite(':memory:')
        try:
            facade = monitor_facade.MonitorFacade(memory)
            for handler in set(monitor_facade._OPERATION_HANDLERS.values()):
                operation = handler.removeprefix('_op_')
                if operation in monitor_facade._OPERATION_HANDLERS:
                    continue
                with self.subTest(operation=operation):
                    result = facade.request({'tipo': operation})
                    self.assertFalse(result['ok'])
                    self.assertIn('operación desconocida', result.get('detalle', ''))
        finally:
            memory.close()

    def test_existing_fallback_operations_keep_handlers(self):
        for operation in ('promover_claim', 'retirar', 'bloquear_incidente',
                          'revisar_incidente', 'parchear_incidente',
                          'rehabilitar_incidente', 'cuarentenar_incidente',
                          'restaurar_hecho', 'incidentes_activos',
                          'procesar_log_gvisor', 'procesar_log_audit',
                          'procesar_log_px', 'crear_skill'):
            with self.subTest(operation=operation):
                handler = monitor_facade._OPERATION_HANDLERS[operation]
                self.assertTrue(callable(getattr(monitor_facade.MonitorFacade, handler)))


if __name__ == '__main__':
    unittest.main()
