"""T2: wire conformance — the envelope format has one encoding, and it is the one we pinned.

The campaign asks for golden envelopes and byte-exact round trips. The property that matters is not
"the decoder round-trips its own output" (any self-consistent codec does that). It is:

- a pinned hex blob, produced once and written down, still decodes to the fields it was pinned for;
- the same fields always encode to the same bytes, so a re-seal of the same decision is identical
  and a differing blob is evidence of a differing decision;
- no single-bit mutation of a pinned blob decodes to the *original* fields. A mutation may be
  refused, or it may be a different valid envelope — what it may not do is leave the meaning
  unchanged while the bytes change, because that is a malleability the signature will not cover.

`sats_vectors.golden()` is the pinned set and `sats_vectors.conform(n)` is the sweep; this gate
asserts the properties over both, and it was written before the module existed.
"""

import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import sats_core as C  # noqa: E402
import sats_vectors as V  # noqa: E402


class GoldenTests(unittest.TestCase):
    def setUp(self):
        self.golden = V.golden()
        self.assertGreaterEqual(len(self.golden), 8, "the pinned set must cover more than one shape")

    def test_every_pinned_blob_decodes_to_the_fields_it_was_pinned_for(self):
        for case in self.golden:
            blob = bytes.fromhex(case["hex"])
            fields = C.decode_envelope(blob)
            for key, expected in case["fields"].items():
                self.assertEqual(fields[key], expected,
                                 f"{case['id']}: field {key!r} changed meaning")

    def test_the_same_fields_always_encode_to_the_same_bytes(self):
        for case in self.golden:
            blob = bytes.fromhex(case["hex"])
            fields = C.decode_envelope(blob)
            self.assertEqual(C.encode_envelope(fields).hex(), case["hex"],
                             f"{case['id']}: encoding is not deterministic")

    def test_pinned_ids_are_unique_and_described(self):
        ids = [c["id"] for c in self.golden]
        self.assertEqual(len(ids), len(set(ids)), "duplicate golden ids")
        for case in self.golden:
            self.assertGreaterEqual(len(str(case.get("why", "")).split()), 4,
                                    f"{case['id']}: a pinned vector needs a reason it exists")


class MutationTests(unittest.TestCase):
    def test_no_single_bit_mutation_keeps_the_original_fields(self):
        """A flip may be refused or may mean something else. It may not mean the same thing."""
        escaped = []
        checked = 0
        for case in V.golden():
            original = bytes.fromhex(case["hex"])
            fields = C.decode_envelope(original)
            for index in range(len(original)):
                mutant = bytearray(original)
                mutant[index] ^= 0x01
                checked += 1
                try:
                    got = C.decode_envelope(bytes(mutant))
                except Exception:
                    continue
                if got == fields:
                    escaped.append((case["id"], index))
        self.assertEqual(escaped, [], f"{len(escaped)} of {checked} mutations kept the fields")
        self.assertGreater(checked, 1000, "the sweep must actually cover the pinned set")

    def test_a_truncated_blob_is_refused(self):
        blob = bytes.fromhex(V.golden()[0]["hex"])
        for cut in (0, 1, 8, len(blob) - 1):
            with self.assertRaises(C.SatsError, msg=f"length {cut} accepted"):
                C.decode_envelope(blob[:cut])

    def test_an_unknown_version_is_refused(self):
        blob = bytearray(bytes.fromhex(V.golden()[0]["hex"]))
        blob[0] = 2
        with self.assertRaises(C.DecodeError):
            C.decode_envelope(bytes(blob))


class ConformTests(unittest.TestCase):
    def test_two_hundred_generated_envelopes_round_trip_byte_exactly(self):
        report = V.conform(200)
        self.assertEqual(report["round_trips"], 200, report)
        self.assertEqual(report["mismatched"], 0, report)

    def test_conform_reports_the_mutation_sweep_it_ran(self):
        report = V.conform(20)
        for key in ("round_trips", "mismatched", "mutations", "escaped", "golden"):
            self.assertIn(key, report, f"conform() does not report {key!r}")
        self.assertEqual(report["escaped"], 0, report)
        self.assertGreater(report["mutations"], 0, report)

    def test_conform_is_deterministic_for_a_given_seed(self):
        self.assertEqual(V.conform(16), V.conform(16))


if __name__ == "__main__":
    unittest.main()
