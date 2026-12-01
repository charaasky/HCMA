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
        for operation in monitor_multiplex.GOBERNANZA_OPS:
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


if __name__ == '__main__':
    unittest.main()
