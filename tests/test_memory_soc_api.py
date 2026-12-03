from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'architecture/scripts'))
import memory_soc


class MemorySocTests(unittest.TestCase):
    def test_scan_and_coverage(self):
        fact = {'key': 'example', 'value': 'ordinary text', 'meta': {}}
        self.assertIsInstance(memory_soc.coverage(fact), dict)
        self.assertIsInstance(memory_soc.scan(fact), list)


if __name__ == '__main__':
    unittest.main()
