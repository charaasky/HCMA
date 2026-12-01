import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / 'architecture/scripts/detect_spanish_names.py'
spec = importlib.util.spec_from_file_location('detect_spanish_names', SCRIPT)
detector = importlib.util.module_from_spec(spec)
spec.loader.exec_module(detector)


class NameDetectionTests(unittest.TestCase):
    def test_component_matching_and_accent_normalization(self):
        words = {detector.normalize(word) for word in detector.SPANISH_WORDS}
        self.assertIn('sesion', set(detector.tokens('testSesión.py')) & words)
        self.assertNotIn('escala', detector.tokens('test_no_escalation.py'))
        self.assertNotIn('extractor', words)
        self.assertIn('frontera', set(detector.tokens('test_frontera.py')) & words)

    def test_scan_directories_files_and_excluded_caches(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / 'sesiones').mkdir()
            (root / 'sesiones' / 'test_accion.py').touch()
            (root / '.git').mkdir()
            (root / '.git' / 'errores.py').touch()
            result = json.loads(subprocess.check_output(
                [sys.executable, str(SCRIPT), str(root), '--json'], text=True))
            by_path = {item['path']: item for item in result['matches']}
            self.assertEqual(by_path['sesiones']['type'], 'directory')
            self.assertEqual(by_path['sesiones/test_accion.py']['matched_words'], ['accion'])
            self.assertNotIn('.git/errores.py', by_path)
            self.assertEqual(result['errors'], [])

    def test_custom_wordlist_and_invalid_directory(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / 'algarrobo.txt').touch()
            wordlist = root / 'words.txt'
            wordlist.write_text('algarrobo # added word\n', encoding='utf-8')
            result = json.loads(subprocess.check_output(
                [sys.executable, str(SCRIPT), str(root), '--json', '--wordlist', str(wordlist)],
                text=True))
            self.assertIn('algarrobo.txt', [item['path'] for item in result['matches']])
            run = subprocess.run([sys.executable, str(SCRIPT), str(root / 'missing')],
                                 capture_output=True, text=True)
            self.assertNotEqual(run.returncode, 0)


if __name__ == '__main__':
    unittest.main()
