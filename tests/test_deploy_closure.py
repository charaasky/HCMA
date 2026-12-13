"""Verifica que `deploy_monitor_lib.sh` despliegue el cierre de imports del monitor.

El bug que motivó este test: `MODULOS` se desincronizó del código. `monitor_facade.py` y
`monitor_multiplex.py` pasaron a importar `monitor_channels` (top-level) y `safe_mode`/`hcma_services`
(lazy), pero `deploy_monitor_lib.sh` no los copiaba → el monitor arrancaba y moría con
`ImportError: No module named 'monitor_channels'` (enmascarado antes por el fail-closed del denylist).
"""
import os
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "architecture" / "scripts"

# Módulos que NO son locales (no viven en architecture/scripts/*.py): stdlib + terceros + el
# paquete hcma (se copia aparte en deploy_monitor_lib.sh).
EXTERNAL = {
    "os", "sys", "json", "time", "sqlite3", "socket", "struct", "selectors", "uuid",
    "threading", "hashlib", "fcntl", "subprocess", "argparse", "dataclasses", "typing",
    "pathlib", "email", "grp", "pwd", "tempfile", "functools", "collections", "itertools",
    "datetime", "re", "io", "contextlib", "base64", "hmac", "secrets", "unicodedata",
    "builtins", "math", "shutil", "ast", "textwrap", "random", "string", "copy", "enum",
    "warnings", "traceback", "atexit", "stat", "glob", "inspect", "operator", "pickle",
    "zipfile", "gzip", "binascii", "codecs", "psutil", "numpy", "requests", "bs4", "cryptography",
}


class DeployClosureTest(unittest.TestCase):
    def _modules(self):
        src = (SCRIPTS / "deploy_monitor_lib.sh").read_text(encoding="utf-8")
        m = re.search(r'MODULOS="(.*?)"', src, re.S)
        self.assertIsNotNone(m, "no se pudo parsear MODULOS en deploy_monitor_lib.sh")
        return {os.path.splitext(x)[0] for x in m.group(1).split() if x.strip().endswith(".py")}

    def _hcma_mods(self):
        return {p.stem for p in (ROOT / "hcma").rglob("*.py")}

    def _local_deps(self, mod):
        p = SCRIPTS / f"{mod}.py"
        if not p.exists():
            return []
        deps = []
        for line in p.read_text(encoding="utf-8").splitlines():
            m = re.match(r"^\s*(?:from|import)\s+([a-zA-Z_][a-zA-Z0-9_]*)", line)
            if m:
                deps.append(m.group(1))
        return deps

    def test_monitor_import_closure_covered(self):
        modules = self._modules()
        hcma = self._hcma_mods()
        roots = ("hcma_monitor_daemon", "monitor_facade", "monitor_multiplex",
                  "monitor_channels", "monitor_ipc", "nonces_monitor", "safe_mode",
                  "hcma_services", "incident_lifecycle", "tool_lifecycle")
        visited = set()
        missing = set()

        def scan(mod):
            if mod in visited or mod in hcma or mod in EXTERNAL:
                return
            visited.add(mod)
            for dep in self._local_deps(mod):
                if dep in hcma or dep in EXTERNAL or dep in modules:
                    continue
                if (SCRIPTS / f"{dep}.py").exists():
                    missing.add(dep)
                scan(dep)

        for r in roots:
            scan(r)

        actual = sorted(m for m in missing if (SCRIPTS / f"{m}.py").exists())
        self.assertEqual(
            actual, [],
            "deploy_monitor_lib.sh MODULOS le faltan módulos locales: " + ", ".join(actual))


if __name__ == "__main__":
    unittest.main()
