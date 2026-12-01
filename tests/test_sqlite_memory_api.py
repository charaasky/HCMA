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


if __name__ == '__main__':
    unittest.main()
