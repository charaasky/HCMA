"""Verify the OCI probe entry point matches the rootfs build output."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
GVISOR = ROOT / 'architecture' / 'gvisor'


class ProbeBuildTest(unittest.TestCase):
    def test_agent_entry_point_is_installed_by_builder(self):
        entry = json.loads((GVISOR / 'bundle-agent/config.json').read_text())['process']['args'][1]
        self.assertEqual(entry, '/usr/local/lib/hcma_agente/agent_task.py')
        builder = (GVISOR / 'build_rootfs_agent.sh').read_text()
        # el entry point debe estar DENTRO de la definición de AGENT_MODS (no un substring suelto
        # en un comentario) y el loop copia cada módulo (DRY #PR-B).
        self.assertRegex(builder, r'AGENT_MODS="[^"]*agent_task\.py')
        self.assertIn('cp "$SCRIPTS/$mod"', builder)
        self.assertTrue((ROOT / 'architecture/scripts/agent_task.py').is_file())

    def test_builder_installs_oci_entry_point(self):
        entry = json.loads((GVISOR / 'bundle/config.json').read_text())['process']['args'][1]
        self.assertEqual(entry, '/usr/local/bin/hcma-containment-probe.sh')
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            shutil.copy2(GVISOR / 'build_rootfs.sh', base / 'build_rootfs.sh')
            shutil.copy2(GVISOR / 'hcma-containment-probe.sh', base / 'hcma-containment-probe.sh')
            fake = base / 'bin'
            fake.mkdir()
            script = fake / 'mmdebstrap'
            script.write_text('#!/bin/sh\nfor last do :; done\nmkdir -p "$last/bin"\ntouch "$last/bin/busybox" "$last/bin/dash" "$last/bin/bash"\n')
            script.chmod(0o755)
            dpkg = fake / 'dpkg'
            dpkg.write_text('#!/bin/sh\necho amd64\n')
            dpkg.chmod(0o755)
            env = dict(os.environ, PATH=str(fake) + os.pathsep + os.environ['PATH'])
            subprocess.run(['sh', str(base / 'build_rootfs.sh')], env=env, check=True, capture_output=True)
            installed = base / 'bundle/rootfs' / entry.lstrip('/')
            self.assertEqual(installed.read_bytes(), (GVISOR / 'hcma-containment-probe.sh').read_bytes())
            self.assertTrue(os.access(installed, os.X_OK))


if __name__ == '__main__':
    unittest.main()
