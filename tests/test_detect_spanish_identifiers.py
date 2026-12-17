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

    def test_detects_extensionless_python_shebang(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / 'control').write_text('#!/usr/bin/env python3\ndef crear_tarea():\n    pass\n')
            (root / 'notes').write_text('not Python')
            result = json.loads(subprocess.check_output([sys.executable, str(SCRIPT), str(root), '--json'], text=True))
            self.assertTrue(any(item['path'] == 'control' and item['name'] == 'crear_tarea'
                                for item in result['matches']))
            self.assertEqual(result['errors'], [])

    def test_english_resolver_is_not_flagged(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / 'example.py').write_text(
                'def _failing_resolver(resolver):\n    return resolver\n'
                'def resolver_calculo(valor):\n    return valor\n')
            result = json.loads(subprocess.check_output([sys.executable, str(SCRIPT), str(root), '--json'], text=True))
            names = {item['name'] for item in result['matches']}
            self.assertNotIn('_failing_resolver', names)
            self.assertNotIn('resolver', names)
            self.assertIn('resolver_calculo', names)

    def test_syntax_error_is_reported(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / 'broken.py').write_text('def broken(:\n')
            result = subprocess.run([sys.executable, str(SCRIPT), str(root), '--json'], capture_output=True, text=True)
            self.assertEqual(result.returncode, 1)
            self.assertTrue(json.loads(result.stdout)['errors'])


if __name__ == '__main__':
    unittest.main()
