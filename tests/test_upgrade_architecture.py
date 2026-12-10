"""Exercise the directory upgrade against a real temporary Git checkout."""
import os
import importlib.util
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


HELPER = Path(__file__).resolve().parents[1] / 'upgrade_architecture.py'


class ArchitectureUpgradeTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name) / 'repo'
        self.root.mkdir()
        self.backup = Path(self.temp.name) / 'backup'
        self.git('init', '-q')
        self.git('config', 'user.name', 'Test')
        self.git('config', 'user.email', 'test@example.invalid')
        # el entorno exige commits firmados/trailer; para el test desactivamos firma y hooks
        self.git('config', 'commit.gpgsign', 'false')
        self.git('config', 'core.hooksPath', '/dev/null')
        (self.root / '.gitignore').write_text('*.db\n*.key\nrootfs/\n')
        (self.root / 'arquitectura/dashboard').mkdir(parents=True)
        (self.root / 'arquitectura/dashboard/app.py').write_text('old code')
        (self.root / 'arquitectura/montaje').mkdir()
        (self.root / 'arquitectura/montaje/montar.sh').write_text('setup')
        (self.root / 'arquitectura/consultas').mkdir()
        (self.root / 'arquitectura/consultas/review.md').write_text('review')
        (self.root / 'arquitectura/gvisor/bundle-agente').mkdir(parents=True)
        (self.root / 'arquitectura/gvisor/bundle-agente/config.json').write_text('{}')
        self.git('add', '.')
        self.git('commit', '-qm', 'old')
        self.old = self.git('rev-parse', 'HEAD').stdout.strip()
        (self.root / 'arquitectura').rename(self.root / 'architecture')
        self.rename_nested()
        self.git('add', '-A')
        self.git('commit', '-qm', 'new')
        self.new = self.git('rev-parse', 'HEAD').stdout.strip()
        self.git('checkout', '-q', self.old)

    def tearDown(self):
        self.temp.cleanup()

    def git(self, *args):
        return subprocess.run(['git', *args], cwd=self.root, check=True, capture_output=True, text=True)

    def helper(self, action, check=True):
        return subprocess.run([sys.executable, str(HELPER), action, str(self.backup)], cwd=self.root,
                              check=check, capture_output=True, text=True)

    def rename_nested(self):
        for parent, old, new in [('architecture', 'montaje', 'setup'),
                                 ('architecture', 'consultas', 'review-notes'),
                                 ('architecture/gvisor', 'bundle-agente', 'bundle-agent')]:
            base = self.root / parent
            (base / old).rename(base / new)

    def test_ignored_and_untracked_files_survive_checkout(self):
        old = self.root / 'arquitectura/dashboard'
        (old / 'auth.db').write_text('local database')
        (old / 'hcma-dashboard.key').write_text('local secret')
        (old / 'notes.txt').write_text('untracked note')
        (old / 'empty').mkdir(mode=0o700)
        bundle = self.root / 'arquitectura/gvisor/bundle-agente/rootfs'
        bundle.mkdir()
        (bundle / 'image').write_text('local rootfs')
        (self.root / 'arquitectura/montaje/state.db').write_text('setup state')
        self.helper('backup')
        self.assertEqual(self.backup.stat().st_mode & 0o777, 0o700)
        self.helper('prepare')
        self.git('checkout', '-q', self.new)
        self.helper('restore')
        new = self.root / 'architecture/dashboard'
        self.assertEqual((new / 'auth.db').read_text(), 'local database')
        self.assertEqual((new / 'hcma-dashboard.key').read_text(), 'local secret')
        self.assertEqual((new / 'notes.txt').read_text(), 'untracked note')
        self.assertEqual((new / 'empty').stat().st_mode & 0o777, 0o700)
        self.assertFalse((self.root / 'arquitectura').exists())
        self.assertEqual((new / 'app.py').read_text(), 'old code')
        self.assertEqual((self.root / 'architecture/gvisor/bundle-agent/rootfs/image').read_text(), 'local rootfs')
        self.assertFalse((self.root / 'architecture/gvisor/bundle-agente').exists())
        self.assertEqual((self.root / 'architecture/setup/state.db').read_text(), 'setup state')
        self.assertFalse((self.root / 'architecture/montaje').exists())

    def test_upgrade_existing_english_root(self):
        self.git('checkout', '-q', self.new)
        for parent, old, new in [('architecture', 'montaje', 'setup'),
                                 ('architecture', 'consultas', 'review-notes'),
                                 ('architecture/gvisor', 'bundle-agente', 'bundle-agent')]:
            base = self.root / parent
            (base / new).rename(base / old)
        self.git('add', '-A')
        self.git('commit', '-qm', 'english root before nested rename')
        before = self.git('rev-parse', 'HEAD').stdout.strip()
        self.rename_nested()
        self.git('add', '-A')
        self.git('commit', '-qm', 'nested rename')
        after = self.git('rev-parse', 'HEAD').stdout.strip()
        self.git('checkout', '-q', before)
        rootfs = self.root / 'architecture/gvisor/bundle-agente/rootfs'
        rootfs.mkdir()
        (rootfs / 'image').write_text('existing rootfs')
        self.helper('backup')
        self.helper('prepare')
        self.git('checkout', '-q', after)
        self.helper('restore')
        self.assertEqual((self.root / 'architecture/gvisor/bundle-agent/rootfs/image').read_text(), 'existing rootfs')

    def test_refuses_modified_tracked_files_and_existing_restore_targets(self):
        old = self.root / 'arquitectura/dashboard'
        (old / 'app.py').write_text('local changes')
        self.assertNotEqual(self.helper('backup', check=False).returncode, 0)
        self.git('checkout', '--', 'arquitectura/dashboard/app.py')
        (old / 'auth.db').write_text('original')
        (old / 'other.db').write_text('other')
        self.helper('backup')
        self.helper('prepare')
        self.git('checkout', '-q', self.new)
        target = self.root / 'architecture/dashboard/auth.db'
        target.write_text('new data')
        self.assertNotEqual(self.helper('restore', check=False).returncode, 0)
        self.assertEqual(target.read_text(), 'new data')
        self.assertFalse((target.parent / 'other.db').exists())

    def test_prepare_refuses_local_changes_after_backup(self):
        local = self.root / 'arquitectura/dashboard/auth.db'
        local.write_text('before')
        self.helper('backup')
        local.write_text('after')
        self.assertNotEqual(self.helper('prepare', check=False).returncode, 0)
        self.assertEqual(local.read_text(), 'after')
        self.assertFalse((self.backup / 'staged').exists())

    def test_restore_rejects_symlink_parent(self):
        old = self.root / 'arquitectura/dashboard'
        (old / 'private').mkdir()
        (old / 'private' / 'secret.key').write_text('secret')
        self.helper('backup')
        self.helper('prepare')
        self.git('checkout', '-q', self.new)
        outside = Path(self.temp.name) / 'outside'
        outside.mkdir()
        (self.root / 'architecture/dashboard/private').symlink_to(outside)
        self.assertNotEqual(self.helper('restore', check=False).returncode, 0)
        self.assertFalse((outside / 'secret.key').exists())

    def test_restore_leaves_new_files_in_old_directory(self):
        self.helper('backup')
        self.helper('prepare')
        self.git('checkout', '-q', self.new)
        leftover = self.root / 'arquitectura/new-file'
        leftover.parent.mkdir(exist_ok=True)
        leftover.write_text('created after backup')
        result = self.helper('restore')
        self.assertEqual(leftover.read_text(), 'created after backup')
        self.assertIn('inspect it manually', result.stderr)


class ManifestCompatibilityTest(unittest.TestCase):
    def test_agent_bundle_directory_uses_existing_manifest_key(self):
        script = HELPER.parent / 'architecture/scripts/system_manifest.py'
        spec = importlib.util.spec_from_file_location('hcma_manifest_test', script)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory() as temp:
            module.GVISOR_DIR = temp
            module.MONITOR_LIB = str(Path(temp) / 'no-monitor')
            module._version_runsc = lambda: None
            bundle = Path(temp) / 'bundle-agent'
            bundle.mkdir()
            (bundle / 'config.json').write_text('{}')
            images = module.build_system_manifest()['imagenes']
            self.assertIn('bundle-agente', images)
            self.assertNotIn('bundle-agent', images)
            self.assertIn('config_json_sha256', images['bundle-agente'])


if __name__ == '__main__':
    import shutil
    if shutil.which("git") is None:
        print("SKIP: git no disponible (este test ejercita un checkout Git real)")
        sys.exit(0)
    unittest.main()
