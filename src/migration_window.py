# SPDX-License-Identifier: Apache-2.0
"""migration_window.py — executable model of charter v0.2 P4.

P4 requires: dual-algorithm transition windows; an algorithm is
deprecated only AFTER the conformance suite passes on it; no silent
swaps.

Modelled here:
- MigrationWindow(old, new, conformance_ok): during the window both
  algorithms verify; verification accepts EITHER while open.
- close(): the window closes only if conformance passed on the new
  algorithm — closing without conformance raises ConformanceRequired.
  After a legal close the old algorithm is deprecated: it no longer
  verifies (OldAlgorithmRefused).
- No silent swaps: switching the in-service algorithm requires an
  explicit close(); attempting to use the new algorithm before the
  window closes raises WindowNotClosed.

Sandbox reference model only; no live keys are handled here.
"""

from __future__ import annotations


class ConformanceRequired(Exception):
    """The window cannot close until conformance passes on the new algorithm."""


class WindowNotClosed(Exception):
    """The new algorithm is not in service yet; the window is still open."""


class OldAlgorithmRefused(Exception):
    """The old algorithm was deprecated and no longer verifies."""


class MigrationWindow:
    def __init__(self, *, old: str, new: str, conformance_ok: bool = False,
                 open_window: bool = True):
        if old == new:
            raise ValueError("a migration window needs two different algorithms")
        self.old = old
        self.new = new
        self.conformance_ok = conformance_ok
        # A window must not be constructed already closed before conformance
        # has passed: that would bypass close()'s conformance gate entirely.
        if not open_window and not conformance_ok:
            raise ConformanceRequired(
                "a window cannot start closed before conformance has "
                "passed on the new algorithm")
        self.open = open_window
        self.closed_at_era: int | None = None

    def verify(self, algorithm: str, *, era: int | None = None) -> str:
        """Which algorithm is in service for `algorithm` right now?

        Returns the algorithm name when it is in service, else raises.
        """
        if self.open:
            if algorithm in (self.old, self.new):
                return algorithm
            raise WindowNotClosed(
                f"algorithm {algorithm!r} is not part of the open window "
                f"({self.old} -> {self.new})")
        # window closed: only the new algorithm is in service
        if algorithm == self.new:
            return algorithm
        if algorithm == self.old:
            raise OldAlgorithmRefused(
                f"{self.old!r} was deprecated after the window closed "
                f"and no longer verifies")
        raise WindowNotClosed(
            f"algorithm {algorithm!r} is not part of this migration")

    def close(self, *, era: int) -> None:
        """Deprecate the old algorithm. Refused without conformance."""
        if not self.conformance_ok:
            raise ConformanceRequired(
                "conformance has not passed on the new algorithm; the "
                "window stays open (no silent swaps)")
        self.open = False
        self.closed_at_era = era

    def state(self) -> dict:
        return {"old": self.old, "new": self.new,
                "conformance_ok": self.conformance_ok,
                "open": self.open, "closed_at_era": self.closed_at_era}
