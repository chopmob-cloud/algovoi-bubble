"""Opt-in fast unit runs.

The full suite is honest and expensive: fuzz verification, the end-to-end attacks and the bubble
bench dominate it. Nothing is skipped by default — the shipping gate (`release_test.py`) and the
security runner both take the default, so the pipeline can never quietly lose coverage. A developer
wanting a fast loop asks for it: `SATS_FAST=1 python -m unittest discover`.
"""

from __future__ import annotations

import os
import unittest

FAST = os.environ.get("SATS_FAST") == "1"
REASON = "slow — run without SATS_FAST=1 for full coverage"


def slow(testcase):
    """Decorate one TestCase."""
    return unittest.skipIf(FAST, REASON)(testcase)


def mark_slow_module(namespace) -> None:
    """Skip every TestCase in a module's namespace — call at the end of the module."""
    if not FAST:
        return
    for name, obj in list(namespace.items()):
        if isinstance(obj, type) and issubclass(obj, unittest.TestCase) and obj.__module__ == namespace.get("__name__"):
            namespace[name] = unittest.skip(REASON)(obj)
