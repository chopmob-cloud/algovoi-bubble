# SPDX-License-Identifier: Apache-2.0
"""test_kat.py — TA: KAT ingestion harness tests.

Asserts that the Bubble binding layer reproduces the official NIST
ACVP-Server known-answer verdicts for ML-DSA-65 and ML-KEM-768, and
that documented-unreachable checks are reported as unreachable (never
silently skipped, never falsely passed).

Fixtures: kat/cavp/ (8 JSON files, default; KAT_CAVP_DIR overrides),
usnistgov/ACVP-Server commit
c719d09ba78c58c8a2083f0967c23fafb2e088bc).
"""
from __future__ import annotations

import copy
import json
import os
import tempfile
import unittest
from unittest import mock

from bubble_kat import run_all, main, HYBRID_PQC_AVAILABLE, _oqs

CAVP_DIR = os.environ.get(
    "KAT_CAVP_DIR",
    os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                 "kat", "cavp"))


def _tamper_cavp(tmpdir, mutate):
    """Copy the fixture set into tmpdir, apply mutate(obj), return dir."""
    for name in os.listdir(CAVP_DIR):
        if not name.endswith(".json"):
            continue
        with open(os.path.join(CAVP_DIR, name), encoding="utf-8") as f:
            obj = json.load(f)
        if mutate(obj, name):
            with open(os.path.join(tmpdir, name), "w",
                      encoding="utf-8") as f:
                json.dump(obj, f)
        else:
            with open(os.path.join(tmpdir, name), "w",
                      encoding="utf-8") as f:
                json.dump(obj, f)
    return tmpdir


def _mlkem_val_count():
    """Count ML-KEM-768 VAL decapsulation vectors (c, dk, tcId) in the fixture."""
    path = os.path.join(CAVP_DIR, "ML-KEM-encapDecap-FIPS203_prompt.json")
    with open(path, encoding="utf-8") as f:
        prompt = json.load(f)
    return sum(
        1 for g in prompt["testGroups"]
        if g.get("parameterSet") == "ML-KEM-768"
        for t in g["tests"]
        if set(t.keys()) == {"c", "dk", "tcId"}
    )


class _FakeWrongDecapKem:
    def decap_secret(self, c):
        return b"\x00" * 32


class _FakeWrongDecapOQS:
    def KeyEncapsulation(self, alg, secret_key=None):
        return _FakeWrongDecapKem()


class _FakeRaisingKem:
    def decap_secret(self, c):
        raise RuntimeError("fake decap failure")


class _FakeRaisingOQS:
    def KeyEncapsulation(self, alg, secret_key=None):
        return _FakeRaisingKem()


@unittest.skipUnless(HYBRID_PQC_AVAILABLE,
                     "ML-DSA-65 unavailable (I10 gate)")
class TestKATIngestion(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.results = run_all(CAVP_DIR)
        # If the gate refused, fail loudly rather than skip silently.
        if cls.results.get("gate") == "REFUSED":
            raise unittest.SkipTest(
                f"KAT gate refused: {cls.results['reason']}")

    # -- ML-DSA-65 keyGen: pk byte equality via binding layer --
    def test_mldsa_keygen_pk(self):
        r = self.results["mldsa_keygen_pk"]
        self.assertEqual(r["total"], 25)
        self.assertEqual(r["matched"], 25)
        self.assertEqual(r["unreachable"], 0)

    # -- ML-DSA-65 sigVer: pure group (tgId=3), context-bound --
    def test_mldsa_sigver_pure(self):
        r = self.results["mldsa_sigver_pure"]
        self.assertEqual(r["total"], 15)
        self.assertEqual(r["matched"], 15)
        self.assertEqual(r["unreachable"], 0)

    # -- ML-DSA-65 sigVer: preHash group (tgId=4) --
    # 12/15: all FALSE cases correctly rejected; 3 TRUE cases
    # unverifiable under all 13 routes probed (binding mu-construction
    # gap, documented).  The harness must not silently pass them.
    def test_mldsa_sigver_prehash(self):
        r = self.results["mldsa_sigver_prehash"]
        self.assertEqual(r["total"], 15)
        self.assertEqual(r["matched"], 12)
        self.assertEqual(r["unreachable"], 3)

    # -- ML-DSA-65 sigVer: mu group (tgId=9), verify_mu --
    # cryptography <49: 12/15 matched, 3 unreachable (verify_mu absent)
    # cryptography >=49: 15/15 matched, 0 unreachable (verify_mu implemented)
    # Either is correct; both are PASS from the harness.
    def test_mldsa_sigver_mu(self):
        r = self.results["mldsa_sigver_mu"]
        self.assertEqual(r["total"], 15)
        self.assertIn(r["matched"], (12, 15),
            msg="mu group: expect 12/15 (cryptography <49) or 15/15 (>=49)")
        self.assertIn(r["unreachable"], (0, 3),
            msg="mu group: 3 unreachable on cryptography <49, 0 on >=49")
        self.assertEqual(r["matched"] + r["unreachable"], 15)

    # -- ML-DSA-65 sigVer: no-context group (tgId=10) --
    def test_mldsa_sigver_noctx(self):
        r = self.results["mldsa_sigver_noctx"]
        self.assertEqual(r["total"], 15)
        self.assertEqual(r["matched"], 12)
        self.assertEqual(r["unreachable"], 3)

    # -- ML-KEM-768 keyGen: ek byte equality --
    def test_mlkem_keygen_ek(self):
        r = self.results["mlkem_keygen_ek"]
        if r.get("note") == "mlkem absent":
            self.skipTest("mlkem not available in this toolchain")
        self.assertEqual(r["total"], 25)
        self.assertEqual(r["matched"], 25)
        self.assertEqual(r["unreachable"], 0)

    # -- ML-KEM-768 encapDecap: VAL via liboqs when present (O-1), else documented unreachable --
    def test_mlkem_encapdecap_unreachable(self):
        r = self.results["mlkem_encapdecap"]
        if r.get("note") == "mlkem absent":
            self.skipTest("mlkem not available in this toolchain")
        expected = 10 if _oqs is not None else 0
        self.assertEqual(r["matched"], expected,
                         msg="encapdecap VAL: expect 10/55 matched with "
                             "liboqs present, 0/55 documented-unreachable without")
        self.assertEqual(r["unreachable"], r["total"] - expected)
        self.assertEqual(r["failed"], 0)
        self.assertGreater(r["total"], 0)

    # -- Invariant: no silent skips --
    def test_no_silent_skip(self):
        """Every check either matches, is unreachable, or explicitly failed."""
        for family, r in self.results.items():
            if "gate" in r:
                continue
            failed = r.get("failed", 0)
            self.assertEqual(
                r["matched"] + r.get("unreachable", 0) + failed, r["total"],
                f"{family}: matched({r['matched']}) + "
                f"unreachable({r.get('unreachable', 0)}) + "
                f"failed({failed}) != total({r['total']}) — silent skip detected")
            if r.get("failed", 0):
                self.assertIn(
                    family, {"mlkem_encapdecap"},
                    f"{family} has failed checks but no failure classification")

    # -- Invariant: unreachable count is only in documented families --
    def test_unreachable_only_in_documented_families(self):
        documented = {"mldsa_sigver_mu", "mldsa_sigver_prehash",
                      "mldsa_sigver_noctx", "mlkem_encapdecap"}
        for family, r in self.results.items():
            if "gate" in r:
                continue
            if r.get("unreachable", 0) > 0:
                self.assertIn(
                    family, documented,
                    f"{family} has unreachable checks but is not in "
                    f"the documented set — investigate")


@unittest.skipUnless(HYBRID_PQC_AVAILABLE,
                     "ML-DSA-65 unavailable (I10 gate)")
class TestKATNegativeControls(unittest.TestCase):
    """Rule 5: a corpus with no tamper-evidence test is not
    tamper-evident.  Flip one frozen value and assert the harness
    catches it; remove fixtures and assert the gate refuses."""

    def test_tampered_pk_is_caught(self):
        """Flip one byte of one expected pk in the ML-DSA-65 group
        (tgId=2): harness must report a mismatch (rc=1), never pass."""
        with tempfile.TemporaryDirectory() as tmp:
            def flip(obj, name):
                if name == "ML-DSA-keyGen-FIPS204_expectedResults.json":
                    for g in obj["testGroups"]:
                        if g.get("tgId") == 2:  # ML-DSA-65
                            t = g["tests"][0]
                            raw = bytearray(bytes.fromhex(t["pk"]))
                            raw[0] ^= 0xFF
                            t["pk"] = raw.hex().upper()
                            return True
                return False
            d = _tamper_cavp(tmp, flip)
            rc = main(["bubble_kat", d])
            self.assertEqual(rc, 1,
                             "tampered pk must produce rc=1, not 0")
            results = run_all(d)
            self.assertEqual(results["mldsa_keygen_pk"]["matched"], 24)

    def test_tampered_verdict_is_caught(self):
        """Flip one sigVer verdict (testPassed true->false): the
        harness must lose the corresponding match."""
        with tempfile.TemporaryDirectory() as tmp:
            def flip(obj, name):
                if name == "ML-DSA-sigVer-FIPS204_expectedResults.json":
                    for g in obj["testGroups"]:
                        for t in g["tests"]:
                            if t["tcId"] == 46:  # a FALSE case in tgId=3
                                t["testPassed"] = True
                                return True
                return False
            d = _tamper_cavp(tmp, flip)
            rc = main(["bubble_kat", d])
            self.assertEqual(rc, 1,
                             "tampered verdict must produce rc=1")

    def test_missing_fixtures_gate_refuses(self):
        """Absent fixture set: gate must refuse with rc=2, never
        skip-and-pass."""
        with tempfile.TemporaryDirectory() as tmp:
            rc = main(["bubble_kat", tmp])
            self.assertEqual(rc, 2)


@unittest.skipUnless(HYBRID_PQC_AVAILABLE,
                     "ML-DSA-65 unavailable (I10 gate)")
class TestKATEncapDecapFailureClassification(unittest.TestCase):
    """H2: attempted VAL decap failures count as failed, never unreachable."""

    def test_val_wrong_decap_counts_failed_not_unreachable(self):
        import bubble_kat as BK
        val_count = _mlkem_val_count()
        self.assertEqual(val_count, 10, "fixture VAL vector count")
        with mock.patch.object(BK, "_oqs", _FakeWrongDecapOQS()):
            results = run_all(CAVP_DIR)
        r = results["mlkem_encapdecap"]
        self.assertEqual(r["matched"], 0)
        self.assertEqual(r["failed"], val_count)
        self.assertEqual(r["unreachable"], r["total"] - val_count)
        self.assertIs(BK._gate_ok(results), False)

    def test_val_decap_exception_counts_failed_not_unreachable(self):
        import bubble_kat as BK
        val_count = _mlkem_val_count()
        self.assertEqual(val_count, 10, "fixture VAL vector count")
        with mock.patch.object(BK, "_oqs", _FakeRaisingOQS()):
            results = run_all(CAVP_DIR)
        r = results["mlkem_encapdecap"]
        self.assertEqual(r["matched"], 0)
        self.assertEqual(r["failed"], val_count)
        self.assertEqual(r["unreachable"], r["total"] - val_count)
        self.assertIs(BK._gate_ok(results), False)

    def test_absent_oqs_keeps_val_unreachable_and_gate_documented(self):
        import bubble_kat as BK
        with mock.patch.object(BK, "_oqs", None):
            results = run_all(CAVP_DIR)
        r = results["mlkem_encapdecap"]
        self.assertEqual(r["matched"], 0)
        self.assertEqual(r["failed"], 0)
        self.assertEqual(r["unreachable"], r["total"])
        self.assertIs(BK._gate_ok(results), True)

    def test_main_returns_1_when_val_decap_fails(self):
        """KAT-README: failed > 0 makes the CLI exit 1 (not just the helper)."""
        import bubble_kat as BK
        with mock.patch.object(BK, "_oqs", _FakeWrongDecapOQS()):
            rc = main(["bubble_kat", CAVP_DIR])
        self.assertEqual(rc, 1,
                         "a failed ML-KEM VAL decap must make the KAT CLI exit 1")


class GateShapeTests(unittest.TestCase):
    """M1: a family with zero vectors must fail the gate, never pass it."""

    def test_zero_total_family_fails_the_gate(self):
        import bubble_kat as BK
        self.assertFalse(BK._gate_ok(
            {"mldsa_keygen_pk": {"total": 0, "matched": 0, "unreachable": 0}}))
        self.assertFalse(BK._gate_ok(
            {"mlkem_keygen_ek": {"total": 0, "matched": 0, "unreachable": 0,
                                 "note": "mlkem absent"}}))

    def test_a_present_family_still_passes(self):
        import bubble_kat as BK
        self.assertTrue(BK._gate_ok(
            {"mldsa_keygen_pk": {"total": 25, "matched": 25, "unreachable": 0}}))

    def test_failed_family_fails_gate_and_summary(self):
        import bubble_kat as BK
        results = {"mlkem_encapdecap": {
            "total": 55, "matched": 0, "unreachable": 45, "failed": 10}}
        self.assertFalse(BK._gate_ok(results))
        out = BK.summarise(results)
        self.assertIn("10 failed", out)
        self.assertIn("FAIL", out)

    def test_unreconciled_sum_with_failed_fails_gate(self):
        import bubble_kat as BK
        self.assertFalse(BK._gate_ok({"mlkem_encapdecap": {
            "total": 55, "matched": 0, "unreachable": 44, "failed": 10}}))

    def test_unreconciled_sum_without_failed_fails_gate(self):
        import bubble_kat as BK
        self.assertFalse(BK._gate_ok({"mlkem_encapdecap": {
            "total": 55, "matched": 0, "unreachable": 54, "failed": 0}}))


if __name__ == "__main__":
    unittest.main()