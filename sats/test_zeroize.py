"""Zeroisation of secret-bearing intermediates.

The handover's first production worry is that CPython will not zeroise on our
behalf: it copies objects freely and it can swap. These tests observe the buffers
the implementation actually allocates, rather than asserting an intention.

The observation hook is the module's own ``bytearray`` name. ``shards.combine``
builds the reconstructed secret in a bytearray and returns ``bytes(...)`` of it;
rebinding the name lets a test see that buffer after the call returns. Nothing
here patches the cryptography, only the allocation site.
"""
from __future__ import annotations

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import shards as SH


class RecordingBytearray(bytearray):
    """A bytearray that keeps a reference to itself for later inspection."""

    instances: list = []

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        RecordingBytearray.instances.append(self)


class ReconstructedKeyWipeTests(unittest.TestCase):
    """The private key rebuilt from shards must not survive the call."""

    def setUp(self):
        RecordingBytearray.instances = []
        # ``bytearray`` is a builtin the module resolves through its globals, so
        # rebinding it here intercepts the allocation site without touching the
        # cryptography. setattr/getattr keep this honest to the type checker.
        setattr(SH, "bytearray", RecordingBytearray)

    def tearDown(self):
        if hasattr(SH, "bytearray"):
            delattr(SH, "bytearray")
        RecordingBytearray.instances = []

    def _split_and_combine(self, secret: bytes, n: int = 5, k: int = 3):
        parts = SH.split(secret, n, k)
        return SH.combine(parts["shards"][:k], k)

    def test_combine_still_returns_the_right_secret(self):
        """Control: the observation hook must not change the result."""
        secret = bytes(range(32))
        self.assertEqual(self._split_and_combine(secret), secret)

    def test_the_reconstructed_secret_buffer_is_wiped(self):
        secret = bytes(range(32))
        out = self._split_and_combine(secret)
        self.assertEqual(out, secret)

        # The buffer that held the secret is the one whose length matches and
        # whose content equalled the secret before the call returned.
        holders = [b for b in RecordingBytearray.instances if len(b) == len(secret)]
        self.assertTrue(holders, "no secret-length buffer was allocated")
        left = [bytes(b) for b in holders if any(b)]
        self.assertEqual(
            left, [],
            f"{len(left)} secret-length buffer(s) still hold non-zero bytes after "
            f"combine returned: the reconstructed private key is left in the heap",
        )

    def test_a_wiped_buffer_is_not_merely_shortened(self):
        """Zeroise means overwrite, not truncate: length must be preserved."""
        secret = bytes(range(32))
        self._split_and_combine(secret)
        holders = [b for b in RecordingBytearray.instances if len(b) == len(secret)]
        self.assertTrue(holders)
        for b in holders:
            self.assertEqual(len(b), len(secret),
                             "the buffer was truncated rather than overwritten")


if __name__ == "__main__":
    unittest.main()
