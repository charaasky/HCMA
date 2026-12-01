"""Check that installation entry points refer to the renamed scripts."""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]


class InstallPathTest(unittest.TestCase):
    def test_repository_script_references_exist(self):
        sources = ('architecture/hcma-install.sh', 'architecture/setup/hcma-setup.sh',
                   'architecture/vm/provision.sh')
        pattern = re.compile(r'architecture/(?:setup/)?hcma-[\w-]+\.sh')
        for source in sources:
            text = (ROOT / source).read_text(encoding='utf-8')
            for name in set(pattern.findall(text)):
                with self.subTest(source=source, target=name):
                    self.assertTrue((ROOT / name).is_file(), name)
        self.assertIn('architecture/setup/hcma-setup.sh', (ROOT / sources[0]).read_text())
        self.assertIn('architecture/setup/hcma-health-check.sh', (ROOT / sources[1]).read_text())
        self.assertIn('architecture/setup/hcma-health-check.sh', (ROOT / sources[2]).read_text())

    def test_documented_entry_points_exist(self):
        text = (ROOT / 'README.md').read_text(encoding='utf-8')
        for name in ('architecture/hcma-install.sh', 'architecture/hcma-uninstall.sh',
                     'architecture/setup/hcma-health-check.sh'):
            with self.subTest(target=name):
                self.assertIn(name, text)
                self.assertTrue((ROOT / name).is_file())


if __name__ == '__main__':
    unittest.main()
