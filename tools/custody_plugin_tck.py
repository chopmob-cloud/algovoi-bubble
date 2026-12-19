# SPDX-License-Identifier: Apache-2.0
"""Source-tree wrapper for the packaged custody plugin TCK command."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from custody_plugin_tck import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
