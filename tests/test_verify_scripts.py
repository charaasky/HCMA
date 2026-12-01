import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / 'verify_scripts.py'


class VerifyScriptsTests(unittest.TestCase):
    def run_check(self, path):
        return subprocess.run([sys.executable, str(SCRIPT), str(path)],
                              capture_output=True, text=True)

    def test_valid_scripts_are_not_executed(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / 'valid.py').write_text('raise RuntimeError("must not execute")\n')
            (root / 'valid.sh').write_text('#!/bin/sh\nexit 42\n')
            result = self.run_check(root)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('1 Python and 1 shell', result.stdout)

    def test_invalid_scripts_fail(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / 'bad.py').write_text('def broken(:\n    pass\n')
            (root / 'bad.sh').write_text('#!/bin/sh\nif then\n')
            result = self.run_check(root)
            self.assertEqual(result.returncode, 1)
            self.assertIn('bad.py', result.stderr)
            self.assertIn('bad.sh', result.stderr)
            self.assertIn('2 failed', result.stdout)

    def test_missing_path_and_unknown_shebang_fail(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self.assertEqual(self.run_check(root / 'missing.py').returncode, 2)
            script = root / 'unknown.sh'
            script.write_text('#!/bin/fish\necho hi\n')
            result = self.run_check(script)
            self.assertEqual(result.returncode, 1)
            self.assertIn('unsupported shell interpreter', result.stderr)


if __name__ == '__main__':
    unittest.main()
