# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Shim: `import asymmetric_signature` (scripts dir) resolves to hcma._core.asymmetric_signature (SAME module object).

The canonical source moved to hcma/_core/ so the pip-installable `hcma` package is self-contained.
This shim keeps the historical top-level name working for the monitor/tests/CLIs, pointing at the
shared module so state/monkeypatch/CLI behavior is identical.
"""
import os as _os
import sys as _sys

# Make `hcma` importable. In the repo it lives one level above architecture/scripts; when deployed
# by deploy_monitor_lib.sh, hcma/ is a sibling of this file. Add both candidate paths.
_HERE = _os.path.dirname(_os.path.abspath(__file__))
for _p in (_HERE, _os.path.dirname(_os.path.dirname(_HERE))):
    if _p not in _sys.path:
        _sys.path.insert(0, _p)

from hcma._core import asymmetric_signature as _real  # noqa: E402

_sys.modules[__name__] = _real
