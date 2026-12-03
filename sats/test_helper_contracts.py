"""Regression tests for two helper contracts found by an independent attack pass.

V8: ReplayWindow.accept must refuse a sequence the u64 wire format cannot carry.
V9: IdempotencyStore.check_and_set must return a boolean for every type its own
    isinstance guard admits (bytes, bytearray, memoryview), not crash on bytearray.

Each test fails on the pre-fix tree and passes on the fixed tree.
"""
import unittest

import sats_core as C


class ReplayWindowWireBound(unittest.TestCase):
    def test_sequence_beyond_u64_is_refused(self):
        w = C.ReplayWindow()
        self.assertFalse(w.accept(2**64), "2**64 cannot be encoded as a big-endian u64")
        self.assertFalse(w.accept(2**64 + 1))

    def test_largest_encodable_sequence_is_accepted(self):
        w = C.ReplayWindow()
        self.assertTrue(w.accept(2**64 - 1), "the boundary value itself is on the wire")
        self.assertFalse(w.accept(2**64 - 1), "and is still a replay the second time")


class IdempotencyAcceptedTypes(unittest.TestCase):
    def test_bytearray_duplicate_of_bytes_key_returns_false(self):
        s = C.IdempotencyStore()
        self.assertTrue(s.check_and_set(b"txn-1"))
        self.assertFalse(s.check_and_set(bytearray(b"txn-1")))

    def test_memoryview_duplicate_of_bytes_key_returns_false(self):
        s = C.IdempotencyStore()
        self.assertTrue(s.check_and_set(b"txn-1"))
        self.assertFalse(s.check_and_set(memoryview(b"txn-1")))

    def test_new_bytearray_key_is_accepted_once(self):
        s = C.IdempotencyStore()
        self.assertTrue(s.check_and_set(bytearray(b"txn-2")))
        self.assertFalse(s.check_and_set(b"txn-2"))
        self.assertFalse(s.check_and_set(bytearray(b"txn-2")))

    def test_writable_memoryview_is_normalised_not_hashed(self):
        # A writable memoryview is unhashable and raised ValueError before the fix.
        s = C.IdempotencyStore()
        buf = bytearray(b"txn-3")
        self.assertTrue(s.check_and_set(memoryview(buf)))
        self.assertFalse(s.check_and_set(b"txn-3"))
        buf[0] = 0x58
        self.assertTrue(s.check_and_set(memoryview(buf)), "a mutated buffer is a different id")


if __name__ == "__main__":
    unittest.main()
