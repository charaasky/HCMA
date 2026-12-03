import sys
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'architecture/scripts'))
from sqlite_memory import HCMAMemorySQLite


class MemoryClassTests(unittest.TestCase):
    def test_memory_initializes(self):
        memory = HCMAMemorySQLite(':memory:')
        try:
            self.assertIsNotNone(memory.conn)
        finally:
            memory.close()

    def test_english_source_parameter_preserves_stored_source(self):
        memory = HCMAMemorySQLite(':memory:')
        try:
            version = memory.write('sample', 'value', source='usuario', verified=True)
            self.assertEqual(memory.current('sample')['fuente'], 'usuario')
            next_version = memory.write_cas('sample', 'next', expected_version=version,
                                            source='modelo')
            row = memory.conn.execute('SELECT fuente FROM facts WHERE version=?',
                                      (next_version,)).fetchone()
            self.assertEqual(row['fuente'], 'modelo')
        finally:
            memory.close()


if __name__ == '__main__':
    unittest.main()
