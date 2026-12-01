"""Check that installation entry points refer to the renamed scripts."""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]


class InstallPathTest(unittest.TestCase):
    def test_repository_script_references_exist(self):
        sources = ('architecture/hcma-install.sh', 'architecture/setup/hcma-setup.sh',
                   'architecture/vm/hcma-vm-provision.sh')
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

    def test_vm_harness_provisions_the_renamed_script(self):
        vm = ROOT / 'architecture/vm'
        runner = (vm / 'hcma-vm-test.sh').read_text(encoding='utf-8')
        self.assertIn('"$HERE/hcma-vm-provision.sh" ubuntu@localhost:/tmp/hcma-vm-provision.sh', runner)
        self.assertIn("'bash /tmp/hcma-vm-provision.sh'", runner)
        self.assertTrue((vm / 'hcma-vm-provision.sh').is_file())
        self.assertTrue((vm / 'hcma-vm-teardown.sh').is_file())


if __name__ == '__main__':
    unittest.main()
