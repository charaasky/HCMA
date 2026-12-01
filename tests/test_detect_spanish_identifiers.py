import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / 'architecture/scripts/detect_spanish_identifiers.py'


class IdentifierDetectionTests(unittest.TestCase):
    def test_find_classes_parameters_and_attributes(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / 'example.py').write_text('class IndiceSkills:\n    def crear_skill(self, tarjetas):\n        self.tarjetas = tarjetas\n')
            result = json.loads(subprocess.check_output([sys.executable, str(SCRIPT), str(root), '--json'], text=True))
            names = {(item['kind'], item['name']) for item in result['matches']}
            self.assertIn(('class', 'IndiceSkills'), names)
            self.assertIn(('function', 'crear_skill'), names)
            self.assertIn(('parameter', 'tarjetas'), names)
            self.assertIn(('attribute', 'tarjetas'), names)
            self.assertEqual(result['errors'], [])

    def test_syntax_error_is_reported(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / 'broken.py').write_text('def broken(:\n')
            result = subprocess.run([sys.executable, str(SCRIPT), str(root), '--json'], capture_output=True, text=True)
            self.assertEqual(result.returncode, 1)
            self.assertTrue(json.loads(result.stdout)['errors'])


if __name__ == '__main__':
    unittest.main()
