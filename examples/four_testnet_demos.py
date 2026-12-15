#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""four_testnet_demos.py - thin wrapper around src/bubble_demo.py.

The demo itself lives in the package as `bubble_demo`, which installs the
`bubble-demo` console script. This file keeps the path used in the README
working from a clone.
"""

import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "src"))

from bubble_demo import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
