"""Gate for the suite-vector byte budget: the prefix arithmetic and every refusal, pinned.

A budget that only counts entries is what the estate already has, and it let a 2000-entry vector through.
So the tests below do not check "it returns bytes" — they fix the exact wire bytes (`>I` prefix + joined
UTF-8, prefix counting the vector and not itself), then walk the boundary from both sides, then try to
smuggle a bad budget in as a bool, a float, a zero, or a value the u32 prefix cannot frame.
"""

from __future__ import annotations

import struct
import unittest

import byte_budget as B


class EncodingTests(unittest.TestCase):
    def test_the_wire_bytes_are_exact(self):
        self.assertEqual(B.encoded_suites(["sats/1"]), struct.pack(">I", 6) + b"sats/1")

    def test_the_prefix_counts_the_vector_and_not_itself(self):
        vec = B.encoded_suites(["sats/0", "sats/1"])
        self.assertEqual(struct.unpack(">I", vec[:4])[0], len(vec) - 4)

    def test_joining_is_a_single_comma_with_no_spaces(self):
        self.assertEqual(B.encoded_suites(["a", "b", "c"]), struct.pack(">I", 5) + b"a,b,c")

    def test_an_empty_list_is_a_legal_zero_length_vector(self):
        self.assertEqual(B.encoded_suites([]), b"\x00\x00\x00\x00")

    def test_non_ascii_is_counted_in_bytes(self):
        vec = B.encoded_suites(["sats/1\u20ac"])          # 9 UTF-8 bytes, 7 characters
        self.assertEqual(struct.unpack(">I", vec[:4])[0], 9)

    def test_the_input_is_not_mutated(self):
        suites = ["sats/1", "sats/0"]
        B.encoded_suites(suites)
        self.assertEqual(suites, ["sats/1", "sats/0"])

    def test_a_name_containing_a_comma_is_refused(self):
        with self.assertRaises(ValueError):
            B.encoded_suites(["sats/1,sats/0"])

    def test_an_empty_or_non_string_name_is_refused(self):
        for bad in ([""], ["sats/1", ""], [b"sats/1"], [None]):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    B.encoded_suites(bad)


class BudgetTests(unittest.TestCase):
    def test_a_vector_exactly_at_the_budget_is_allowed(self):
        vec = B.encoded_suites(["sats/1"])
        self.assertEqual(B.enforce(["sats/1"], max_bytes=len(vec)), vec)

    def test_a_vector_one_byte_over_the_budget_is_refused(self):
        vec = B.encoded_suites(["sats/1"])
        with self.assertRaises(B.LengthBudgetError):
            B.enforce(["sats/1"], max_bytes=len(vec) - 1)

    def test_the_refusal_names_the_size_and_the_budget(self):
        with self.assertRaises(B.LengthBudgetError) as ctx:
            B.enforce(["sats/1"], max_bytes=5)
        msg = str(ctx.exception)
        self.assertIn("10", msg)
        self.assertIn("5", msg)

    def test_the_budget_is_checked_against_the_whole_wire_vector(self):
        """Ten bytes of suffix behind a six-byte name: a budget of nine must fail even though the name fits."""
        name = "sats/1" + "x" * 3
        vec = B.encoded_suites([name])
        with self.assertRaises(B.LengthBudgetError):
            B.enforce([name], max_bytes=len(vec) - 1)
        self.assertEqual(B.enforce([name], max_bytes=len(vec)), vec)


class BudgetArgumentTests(unittest.TestCase):
    def test_bool_is_not_a_budget(self):
        with self.assertRaises(ValueError):
            B.enforce(["sats/1"], max_bytes=True)

    def test_a_float_is_not_a_budget(self):
        with self.assertRaises(ValueError):
            B.enforce(["sats/1"], max_bytes=100.0)

    def test_a_budget_that_the_prefix_cannot_frame_is_refused(self):
        with self.assertRaises(ValueError):
            B.enforce(["sats/1"], max_bytes=2 ** 32)

    def test_zero_and_negative_budgets_are_refused(self):
        for bad in (0, -1):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    B.enforce([], max_bytes=bad)


if __name__ == "__main__":
    unittest.main()
