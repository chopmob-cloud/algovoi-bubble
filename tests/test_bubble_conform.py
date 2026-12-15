# SPDX-License-Identifier: Apache-2.0
"""test_bubble_conform.py — negative controls for the conformance runner (I10).

The corpus itself must be tamper-evident: flipping a frozen value has to be
caught, and a missing primitive has to FAIL the gate rather than skip.
"""

import copy
import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import bubble_conform as BC

CORPUS = BC._default_corpus()


def load():
    with open(CORPUS, encoding="utf-8") as fh:
        return json.load(fh)


def run_tampered(mutate):
    corpus = load()
    mutate(corpus)
    d = tempfile.mkdtemp(prefix="tamper-")
    p = os.path.join(d, "tampered.json")
    with open(p, "w", encoding="utf-8") as fh:
        json.dump(corpus, fh)
    return BC.run(p)


class GateTests(unittest.TestCase):
    def test_bogus_primitive_fails_gate(self):
        ok, missing = BC.check_gate(["definitely-not-a-primitive"])
        self.assertFalse(ok)
        self.assertTrue(any("definitely-not-a-primitive" in m for m in missing))

    def test_real_primitives_answer(self):
        ok, _ = BC.check_gate(["ml-kem-768", "ml-dsa-65", "ed25519", "hkdf-sha256"])
        self.assertIsInstance(ok, bool)


class CorpusTests(unittest.TestCase):
    def test_default_corpus_resolves_in_this_layout(self):
        """The bare CLI must find the corpus: it lives in vectors/ here, and
        a default that pointed only at src/ made the documented command fail."""
        import hashlib
        path = BC._default_corpus()
        self.assertTrue(os.path.isfile(path), msg=f"default corpus missing: {path}")
        self.assertGreater(os.path.getsize(path), 1000)

    def test_no_sibling_corpus_copy_drifts(self):
        """A second copy of the frozen corpus must stay byte-identical."""
        import hashlib
        sibling = os.path.join(HERE, "bubble_vectors_v3.json")
        if not os.path.isfile(sibling):
            self.skipTest("no sibling copy")
        with open(sibling, "rb") as fh:
            a = hashlib.sha256(fh.read()).hexdigest()
        with open(CORPUS, "rb") as fh:
            b = hashlib.sha256(fh.read()).hexdigest()
        self.assertEqual(a, b, "tests/ and vectors/ copies of the corpus differ")

    def test_corpus_schema(self):
        corpus = load()
        self.assertTrue(corpus["note"])
        self.assertIn("frozen_under", corpus)
        self.assertIn("required_primitives", corpus)
        for fam in ("era_kdf", "sign_binding", "shred_intent", "destroy_order",
                    "exposure_report", "canary", "suite_registry",
                    "migration_window", "bubble_merge", "pqc_kat",
                    "hybrid_sig"):
            self.assertIn(fam, corpus["families"])
            self.assertGreaterEqual(len(corpus["families"][fam]), 3)
            for case in corpus["families"][fam]:
                self.assertIn("id", case)
                self.assertIn("in", case)
                self.assertIn("expect", case)

    def test_run_on_this_toolchain(self):
        rc, lines = BC.run(CORPUS)
        self.assertIn(rc, (0, 2))
        if rc == 0:
            self.assertTrue(any(l.startswith("vectors:") and "matched" in l
                                for l in lines))
            self.assertTrue(any("overall: PASS" in l for l in lines))
            self.assertFalse(any(l.startswith("FAIL") for l in lines))
        else:
            self.assertTrue(any("I10 GATE: FAIL" in l for l in lines))


class TamperTests(unittest.TestCase):
    def test_flipped_era_key_detected(self):
        def mutate(c):
            cases = c["families"]["era_kdf"]
            kh = cases[0]["expect"]["key_hex"]
            cases[0]["expect"]["key_hex"] = ("0" if kh[0] != "0" else "1") + kh[1:]
        rc, lines = run_tampered(mutate)
        self.assertNotEqual(rc, 0)
        if not any("I10 GATE: FAIL" in l for l in lines):
            self.assertTrue(any("FAIL era_kdf/derive_base" in l for l in lines))

    def test_missing_primitive_fails_not_skips(self):
        def mutate(c):
            c["required_primitives"].append("not-a-thing")
        rc, lines = run_tampered(mutate)
        self.assertEqual(rc, 2)
        self.assertTrue(any("I10 GATE: FAIL" in l for l in lines))
        self.assertFalse(any("overall: PASS" in l for l in lines))

    def test_tampered_merge_requires_detected(self):
        def mutate(c):
            for case in c["families"]["bubble_merge"]:
                if case["id"] == "merge_sibling_destruction_wins":
                    case["expect"]["requires"] = {"tampered": True}
                    break
        rc, lines = run_tampered(mutate)
        self.assertNotEqual(rc, 0)
        if not any("I10 GATE: FAIL" in l for l in lines):
            self.assertTrue(any("FAIL bubble_merge/merge_sibling" in l for l in lines))

    def test_tampered_signature_bytes_detected(self):
        def mutate(c):
            for case in c["families"]["sign_binding"]:
                if case["id"] == "classical_half":
                    sh = case["expect"]["signature_hex"]
                    case["expect"]["signature_hex"] = ("0" if sh[0] != "0" else "1") + sh[1:]
                    break
        rc, lines = run_tampered(mutate)
        self.assertNotEqual(rc, 0)
        if not any("I10 GATE: FAIL" in l for l in lines):
            self.assertTrue(any("FAIL sign_binding/classical_half" in l for l in lines))

    def test_tampered_hybrid_public_key_detected(self):
        def mutate(c):
            for case in c["families"]["hybrid_sig"]:
                if case["id"] == "hybrid_seeded_keys":
                    ph = case["expect"]["pqc_public_hex"]
                    case["expect"]["pqc_public_hex"] = ("0" if ph[0] != "0" else "1") + ph[1:]
                    break
        rc, lines = run_tampered(mutate)
        self.assertNotEqual(rc, 0)
        if not any("I10 GATE: FAIL" in l for l in lines):
            self.assertTrue(any("FAIL hybrid_sig/hybrid_seeded_keys" in l for l in lines))


class EmptyCorpusTests(unittest.TestCase):
    """H1: the conformance gate must never report PASS on no input."""

    def _run(self, corpus):
        d = tempfile.mkdtemp(prefix="empty-")
        p = os.path.join(d, "c.json")
        with open(p, "w", encoding="utf-8") as fh:
            json.dump(corpus, fh)
        return BC.run(p)

    def test_empty_families_is_not_pass(self):
        rc, lines = self._run({"required_primitives": ["ed25519"],
                               "families": {}})
        self.assertNotEqual(rc, 0)
        self.assertFalse(any("overall: PASS" in l for l in lines))

    def test_family_with_zero_cases_is_not_pass(self):
        rc, lines = self._run({"required_primitives": ["ed25519"],
                               "families": {"era_kdf": []}})
        self.assertNotEqual(rc, 0)
        self.assertFalse(any("overall: PASS" in l for l in lines))

    def test_empty_required_primitives_fails_gate(self):
        rc, lines = self._run({"required_primitives": [],
                               "families": {"era_kdf": [{"id": "x", "in": {},
                                                         "expect": {}}]}})
        self.assertEqual(rc, 2)
        self.assertTrue(any("I10 GATE: FAIL" in l for l in lines))
        self.assertFalse(any("overall: PASS" in l for l in lines))


if __name__ == "__main__":
    unittest.main(verbosity=2)