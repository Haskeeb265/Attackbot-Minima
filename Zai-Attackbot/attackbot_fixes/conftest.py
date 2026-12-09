"""Test bootstrap for the attackbot_fixes bundle.

The patch modules in this bundle are single drop-in files, not an installable
package. This conftest puts every patch folder on ``sys.path`` so the tests can
``import native_validate``, ``import budget``, etc. directly.

In the real attackbot tree each module lands in its target file (see the
per-patch README for exact anchors) and the same tests should be moved into
``tests/recon`` / ``tests/vuln_engine`` next to the existing suites.
"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent

for _dir in sorted(ROOT.glob("P*/*")):
    if _dir.is_dir() and any(_dir.glob("test_*.py")):
        _str = str(_dir)
        if _str not in sys.path:
            sys.path.insert(0, _str)
