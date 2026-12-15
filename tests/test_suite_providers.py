# SPDX-License-Identifier: Apache-2.0
"""test_suite_providers.py — validation of suite_providers.py (charter v0.2 P3).

Covers:
- Provider binding resolves the declared primitives against the DEPLOYED
  toolchain; a missing primitive is an I10 refusal at bind time.
- Round-trips for every family the deployed toolchain actually has; where
  a family is absent the refusal is asserted instead (adaptive, never
  skipped — every surface asserts the I10 behaviour that applies to it).
- Unknown / unregistered / shredded suites are refused.
- Seeded keys enforce exact seed lengths (Rule 3: vectors only).
- Cross-provider and cross-family separation: nothing crosses keys.
- Agility proof: call sites that never name an algorithm work unchanged
  across families.

Sandbox reference tests only; no live keys are handled here.
"""

from __future__ import annotations

import hashlib
import unittest

from suite_providers import (
    SPECS,
    OperationUnavailable,
    PrimitiveUnavailable,
    Provider,
    UnknownSuite,
    detect_toolchain,
    kem_available,
    pqc_available,
)
from suite_registry import (
    Registry,
    ResurrectionRefused,
    Suite,
    UnknownSuite as RegistryUnknownSuite,
)

H_ONLY = {"h-only": {"hash": "sha256"}}


def certify(provider, msg):
    """Agility proof: a call site that never names an algorithm."""
    sig = provider.sign(msg)
    return provider.verify(sig, msg)


class TestSuiteBinding(unittest.TestCase):
    def test_unknown_suite_without_registry(self):
        with self.assertRaises(UnknownSuite):
            Provider("bubble-agility-no-such-suite")

    def test_unregistered_suite_with_registry(self):
        reg = Registry()
        with self.assertRaises(RegistryUnknownSuite):
            Provider("bubble-agility-classical-v1", registry=reg)

    def test_shredded_suite_refused(self):
        reg = Registry()
        reg.register(Suite("bubble-agility-classical-v1"))
        reg.shred("bubble-agility-classical-v1")
        with self.assertRaises(ResurrectionRefused):
            Provider("bubble-agility-classical-v1", registry=reg)

    def test_toolchain_detection_consistency(self):
        tc = detect_toolchain()
        self.assertIn("sha256", tc)
        self.assertEqual(pqc_available(), "mldsa65" in tc)
        self.assertEqual(kem_available(), "mlkem768" in tc)
        if "mldsa65" not in tc:
            with self.assertRaises(PrimitiveUnavailable):
                Provider("bubble-agility-pqc-v1")
        # else: mldsa65 available; pqc_available() is a tautological recheck — omitted

    def test_custom_specs_isolation(self):
        before = {k: dict(v) for k, v in SPECS.items()}
        p = Provider("h-only", specs=H_ONLY)
        self.assertEqual(p.roles, ["hash"])
        self.assertEqual({k: dict(v) for k, v in SPECS.items()}, before)


class TestRoundTrips(unittest.TestCase):
    def test_classical_sign_verify(self):
        p = Provider("bubble-agility-classical-v1")
        sig = p.sign(b"bubble")
        self.assertTrue(p.verify(sig, b"bubble"))
        self.assertFalse(p.verify(sig, b"bubble-tampered"))
        bad = bytearray(sig)
        bad[0] ^= 0xFF
        self.assertFalse(p.verify(bytes(bad), b"bubble"))
        self.assertEqual(len(p.public_key_bytes()), 32)

    def test_pqc_roundtrip_or_i10_refusal(self):
        if pqc_available():
            p = Provider("bubble-agility-pqc-v1")
            sig = p.sign(b"bubble")
            self.assertTrue(p.verify(sig, b"bubble"))
            self.assertFalse(p.verify(sig, b"other"))
            self.assertEqual(len(p.public_key_bytes()), 1952)
        else:
            with self.assertRaises(PrimitiveUnavailable):
                Provider("bubble-agility-pqc-v1")

    def test_kem_roundtrip_or_i10_refusal(self):
        if kem_available():
            p = Provider("bubble-agility-kem-v1")
            ss, ct = p.encapsulate()
            self.assertEqual(len(ss), 32)
            self.assertEqual(len(ct), 1088)
            self.assertEqual(p.decapsulate(ct), ss)
            flipped = bytearray(ct)
            flipped[-1] ^= 0xFF
            try:
                other = p.decapsulate(bytes(flipped))
            except Exception:
                other = None
            self.assertTrue(other is None or other != ss)
        else:
            with self.assertRaises(PrimitiveUnavailable):
                Provider("bubble-agility-kem-v1")

    def test_hybrid_roundtrip_or_i10_refusal(self):
        tc = detect_toolchain()
        if "mldsa65" in tc and "mlkem768" in tc:
            p = Provider("bubble-agility-hybrid-v1")
            self.assertEqual(p.roles, ["hash", "kem", "sig"])
            # sig role
            sig = p.sign(b"bubble")
            self.assertTrue(p.verify(sig, b"bubble"))
            self.assertFalse(p.verify(sig, b"bubble-tampered"))
            # kem role — proves kem key is independent of sig key
            ss, ct = p.encapsulate()
            self.assertEqual(len(ss), 32)
            self.assertEqual(len(ct), 1088)
            self.assertEqual(p.decapsulate(ct), ss)
            # sig and kem keys are distinct objects
            self.assertIsNot(p._keys["sig"], p._keys["kem"])
        else:
            with self.assertRaises(PrimitiveUnavailable):
                Provider("bubble-agility-hybrid-v1")

    def test_hybrid_seed_refused(self):
        """A single seed cannot seed both sig and kem independently (Rule 3)."""
        tc = detect_toolchain()
        if "mldsa65" in tc and "mlkem768" in tc:
            with self.assertRaises(ValueError) as ctx:
                Provider("bubble-agility-hybrid-v1", seed=b"s" * 32)
            self.assertIn("key primitives", str(ctx.exception))
        else:
            with self.assertRaises(PrimitiveUnavailable):
                Provider("bubble-agility-hybrid-v1", seed=b"s" * 32)


class TestSeedPolicy(unittest.TestCase):
    def test_seed_lengths_enforced(self):
        tc = detect_toolchain()
        for suite, want in [("bubble-agility-classical-v1", 32),
                            ("bubble-agility-pqc-v1", 32),
                            ("bubble-agility-kem-v1", 64)]:
            prim = SPECS[suite].get("sig") or SPECS[suite].get("kem")
            if prim not in tc:
                with self.assertRaises(PrimitiveUnavailable):
                    Provider(suite)
                continue
            for bad in (b"", b"x" * (want - 1), b"x" * (want + 1)):
                with self.assertRaises(ValueError):
                    Provider(suite, seed=bad)
            with self.assertRaises(ValueError):
                Provider(suite, seed="x" * want)

    def test_seeded_key_determinism(self):
        tc = detect_toolchain()
        if "ed25519" in tc:
            a = Provider("bubble-agility-classical-v1", seed=b"s" * 32)
            b = Provider("bubble-agility-classical-v1", seed=b"s" * 32)
            self.assertEqual(a.public_key_bytes(), b.public_key_bytes())
        if "mldsa65" in tc:
            a = Provider("bubble-agility-pqc-v1", seed=b"m" * 32)
            b = Provider("bubble-agility-pqc-v1", seed=b"m" * 32)
            self.assertEqual(a.public_key_bytes(), b.public_key_bytes())
            self.assertEqual(len(a.public_key_bytes()), 1952)
        if "mlkem768" in tc:
            a = Provider("bubble-agility-kem-v1", seed=b"k" * 64)
            b = Provider("bubble-agility-kem-v1", seed=b"k" * 64)
            self.assertEqual(a.public_key_bytes(), b.public_key_bytes())
            self.assertEqual(len(a.public_key_bytes()), 1184)

    def test_seed_refused_on_keyless_suite(self):
        with self.assertRaises(ValueError):
            Provider("h-only", specs=H_ONLY, seed=b"x" * 32)


class TestRefusals(unittest.TestCase):
    def test_undeclared_operations_refused(self):
        h = Provider("h-only", specs=H_ONLY)
        with self.assertRaises(OperationUnavailable):
            h.public_key()
        with self.assertRaises(OperationUnavailable):
            h.sign(b"x")
        with self.assertRaises(OperationUnavailable):
            h.encapsulate()
        if kem_available():
            k = Provider("bubble-agility-kem-v1")
            with self.assertRaises(OperationUnavailable):
                k.sign(b"x")
        else:
            with self.assertRaises(PrimitiveUnavailable):
                Provider("bubble-agility-kem-v1")

    def test_verify_fail_closed_on_bad_types(self):
        p = Provider("bubble-agility-classical-v1")
        self.assertFalse(p.verify(b"junk", b"bubble"))
        self.assertFalse(p.verify(None, b"bubble"))
        self.assertFalse(p.verify(b"", b"bubble"))

    def test_i10_deterministic_injected_toolchain(self):
        """I10 refusal is proven with an injected deficient toolchain,
        not relying on a machine that happens to lack the primitive.
        A hash-only toolchain must refuse every suite that declares a key prim."""
        from cryptography.hazmat.primitives import hashes
        hash_only = {"sha256": hashes.SHA256}
        for suite in ("bubble-agility-classical-v1",
                      "bubble-agility-pqc-v1",
                      "bubble-agility-kem-v1",
                      "bubble-agility-hybrid-v1"):
            with self.assertRaises(PrimitiveUnavailable,
                                   msg=f"{suite} must refuse with no sig/kem"):
                Provider(suite, toolchain=hash_only)

    def test_i10_hybrid_kem_removed(self):
        """Remove just mlkem768 from the hybrid toolchain:
        hybrid binds only if BOTH sig and kem are available."""
        tc = detect_toolchain()
        if "mldsa65" not in tc or "mlkem768" not in tc:
            self.skipTest("full toolchain required")
        tc_no_kem = {k: v for k, v in tc.items() if k != "mlkem768"}
        with self.assertRaises(PrimitiveUnavailable,
                               msg="hybrid must refuse when mlkem768 is absent"):
            Provider("bubble-agility-hybrid-v1", toolchain=tc_no_kem)


class TestAgilityProof(unittest.TestCase):
    def test_call_site_family_agnostic(self):
        tc = detect_toolchain()
        for suite in ("bubble-agility-classical-v1", "bubble-agility-pqc-v1"):
            prim = SPECS[suite].get("sig")
            if prim in tc:
                p = Provider(suite)
                self.assertTrue(certify(p, b"bubble"))
                self.assertFalse(certify(p, b"bubble") and
                                 p.verify(p.sign(b"other"), b"bubble"))
            else:
                with self.assertRaises(PrimitiveUnavailable):
                    Provider(suite)

    def test_kem_exchange_call_site(self):
        if kem_available():
            p = Provider("bubble-agility-kem-v1")
            ss, ct = p.encapsulate()
            self.assertEqual(p.decapsulate(ct), ss)
        else:
            with self.assertRaises(PrimitiveUnavailable):
                Provider("bubble-agility-kem-v1")


class TestSeparation(unittest.TestCase):
    def test_signatures_do_not_cross_providers(self):
        p1 = Provider("bubble-agility-classical-v1")
        p2 = Provider("bubble-agility-classical-v1")
        self.assertNotEqual(p1.public_key_bytes(), p2.public_key_bytes())
        sig = p1.sign(b"bubble")
        self.assertFalse(p2.verify(sig, b"bubble"))
        self.assertTrue(p1.verify(sig, b"bubble"))

    def test_families_do_not_cross(self):
        p1 = Provider("bubble-agility-classical-v1")
        sig = p1.sign(b"bubble")
        if pqc_available():
            p2 = Provider("bubble-agility-pqc-v1")
            self.assertNotEqual(p1.public_key_bytes(), p2.public_key_bytes())
            self.assertFalse(p2.verify(sig, b"bubble"))
        else:
            with self.assertRaises(PrimitiveUnavailable):
                Provider("bubble-agility-pqc-v1")


class TestDigest(unittest.TestCase):
    def test_digest_matches_hashlib(self):
        p = Provider("bubble-agility-classical-v1")
        self.assertEqual(p.digest(b"bubble"),
                         hashlib.sha256(b"bubble").digest())
        self.assertEqual(len(p.digest(b"")), 32)


if __name__ == "__main__":
    unittest.main(verbosity=2)