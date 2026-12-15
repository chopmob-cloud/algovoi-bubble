# SPDX-License-Identifier: Apache-2.0
"""test_crypto_agility.py — tests for G3 crypto-agility wiring
(suite_registry.Registry -> bubble_pki.BubbleCA).

Covers:
- The new suite_id -> (alg, dsa_pk_len, kem_pk_len, ed_pk_len) reverse
  lookup resolves both suites this edition models.
- issue()/self_sign() without a suite_registry are byte-identical to the
  pre-G3 default path (same TBS bytes for the same inputs; ML-DSA-65
  signatures are randomized per sign_binding.py's own docstring, so the
  comparison is made on the deterministic TBS, not the signed bytes).
- With a suite_registry wired, issuance resolves the negotiated suite's
  alg via the new lookup (not a hardcoded constant) and the cert verifies.
- A registry that fails to negotiate (NoSuiteForEra) refuses outright;
  it is never silently swallowed into the default alg.
- F22: a shredded suite is refused (ResurrectionRefused propagates out of
  issue()/self_sign()), even when something hands it to us as "the
  negotiated suite".
- The four default (no-registry) issuance sites still work unchanged.

Sandbox reference model only; keys are generated in-memory for the test.
"""

import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem

import chain_context
import bubble_pki as PKI
from bubble_pki import (
    ALG, BubCert, BubCertError, BubbleCA, FixedEpochSource, SIG_SUITE,
    SIG_SUITE_V2, verify_chain,
)
from suite_registry import NoSuiteForEra, Registry, ResurrectionRefused, Suite

HAB_A = chain_context.ALGORAND_MAINNET_HABITAT

_PQC = PKI.HYBRID_PQC_AVAILABLE


def _keys():
    ed = Ed25519PrivateKey.generate()
    ml = mldsa.MLDSA65PrivateKey.generate()
    return ed, ml, ml.public_key().public_bytes_raw(), ed.public_key().public_bytes_raw()


def _kem_pk():
    return mlkem.MLKEM768PrivateKey.generate().public_key().public_bytes_raw()


def _new_root(ca_id="root", habitat=HAB_A, era=(0, 1000), **kwargs):
    ed, ml, ml_pub, ed_pub = _keys()
    ca = BubbleCA(ca_id, ml, ed, habitat, sandbox=True)
    cert = ca.self_sign(era, **kwargs)
    return ca, cert


class _FakeShreddedNegotiator:
    """Duck-typed stand-in for suite_registry.Registry: its .negotiate()
    hands back an ALREADY-shredded Suite for a REAL, resolvable suite_id.

    The real Registry.negotiate() can never do this (it filters on
    status == "active" before returning), so this proves the defensive
    F22 check inside bubble_pki is itself live code, not dead weight --
    the same "structural guarantee, proven directly" style already used
    for F10 in this module (see bubble_pki.py's module docstring).
    """

    def __init__(self, suite_id: str):
        self._suite = Suite(suite_id, window=(0, 1000))
        self._suite.status = "shredded"

    def negotiate(self, era):
        return self._suite


@unittest.skipUnless(_PQC, "I10: ML-DSA-65 unavailable — PKI refuses to build")
class SuiteShapeLookupTests(unittest.TestCase):
    def test_default_suite_resolves_to_known_alg_and_shapes(self):
        alg, dsa_len, kem_len, ed_len = PKI._resolve_suite_shape(SIG_SUITE)
        self.assertEqual(alg, ALG)
        self.assertEqual((dsa_len, kem_len, ed_len), (1952, 1184, 32))

    def test_second_suite_same_family_resolves_to_same_alg_and_shapes(self):
        """G3 decision: the second suite is a second suite-id over the SAME
        ML-DSA-65 + Ed25519 primitive family (wire-format agility), not a
        new primitive -- so it resolves to the identical tuple."""
        self.assertNotEqual(SIG_SUITE, SIG_SUITE_V2)
        self.assertEqual(
            PKI._resolve_suite_shape(SIG_SUITE),
            PKI._resolve_suite_shape(SIG_SUITE_V2),
        )

    def test_unregistered_suite_id_refused(self):
        with self.assertRaisesRegex(BubCertError, "no primitive shape registered"):
            PKI._resolve_suite_shape("bubble-pki-no-such-suite")


@unittest.skipUnless(_PQC, "I10: ML-DSA-65 unavailable — PKI refuses to build")
class DefaultPathByteIdentityTests(unittest.TestCase):
    """Absent a suite_registry, behaviour must be byte-identical to today."""

    def test_self_sign_without_registry_matches_hardcoded_alg_tbs(self):
        ed, ml, _, _ = _keys()
        ca = BubbleCA("root", ml, ed, HAB_A, sandbox=True)
        cert = ca.self_sign((0, 1000))
        self.assertEqual(cert.alg, ALG)
        expected_tbs = PKI._tbs_map(
            version=1, alg=ALG, subject_id="root",
            dsa_pk=ml.public_key().public_bytes_raw(), kem_pk=None,
            ed_pk=ed.public_key().public_bytes_raw(),
            era_start=0, era_end=1000, signed_at=0,
            habitat=HAB_A, issuer_id="root", issuer_digest=None,
            is_ca=True, path_len=None,
        )
        import cbor2
        self.assertEqual(cert.tbs(), cbor2.dumps(expected_tbs, canonical=True))

    def test_issue_without_registry_matches_hardcoded_alg_tbs(self):
        root_ca, root_cert = _new_root()
        _, _, leaf_pub, leaf_ed_pub = _keys()
        leaf = root_ca.issue("leaf", leaf_pub, leaf_ed_pub, (0, 100))
        self.assertEqual(leaf.alg, ALG)
        expected_tbs = PKI._tbs_map(
            version=1, alg=ALG, subject_id="leaf",
            dsa_pk=leaf_pub, kem_pk=None, ed_pk=leaf_ed_pub,
            era_start=0, era_end=100, signed_at=0,
            habitat=HAB_A, issuer_id="root",
            issuer_digest=root_cert.cert_digest(),
            is_ca=False, path_len=None,
        )
        import cbor2
        self.assertEqual(leaf.tbs(), cbor2.dumps(expected_tbs, canonical=True))

    def test_four_default_issuance_sites_round_trip(self):
        """self_sign() and issue() (both leaf and CA-issuing-CA) still work
        unchanged when no suite_registry is passed anywhere."""
        root_ca, root_cert = _new_root("root", HAB_A, (0, 1000))
        inter_ed, inter_ml, inter_ml_pub, inter_ed_pub = _keys()
        inter_cert = root_ca.issue("inter", inter_ml_pub, inter_ed_pub,
                                   (0, 200), is_ca=True)
        inter_ca = BubbleCA("inter", inter_ml, inter_ed, HAB_A,
                             own_cert=inter_cert, sandbox=True)
        leaf_ed, leaf_ml, leaf_ml_pub, leaf_ed_pub = _keys()
        leaf_cert = inter_ca.issue("leaf", leaf_ml_pub, leaf_ed_pub, (5, 50),
                                   ml_kem_pk=_kem_pk())
        result = verify_chain(
            [leaf_cert, inter_cert, root_cert],
            epoch_source=FixedEpochSource(10),
            trust_anchors=[root_cert],
        )
        self.assertEqual(result["subject_id"], "leaf")
        for cert in (root_cert, inter_cert, leaf_cert):
            self.assertEqual(cert.alg, ALG)


@unittest.skipUnless(_PQC, "I10: ML-DSA-65 unavailable — PKI refuses to build")
class RegistryWiredIssuanceTests(unittest.TestCase):
    def test_issue_with_registry_uses_negotiated_suite_and_verifies(self):
        registry = Registry()
        registry.register(Suite(SIG_SUITE_V2, window=(0, 100)))
        root_ca, root_cert = _new_root("root", HAB_A, (0, 1000),
                                       suite_registry=registry)
        self.assertEqual(root_cert.alg, ALG)
        _, _, leaf_pub, leaf_ed_pub = _keys()
        leaf = root_ca.issue("leaf", leaf_pub, leaf_ed_pub, (0, 50),
                              suite_registry=registry)
        self.assertEqual(leaf.alg, ALG)
        result = verify_chain(
            [leaf, root_cert], epoch_source=FixedEpochSource(10),
            trust_anchors=[root_cert],
        )
        self.assertEqual(result["subject_id"], "leaf")

    def test_resolved_alg_genuinely_propagates_not_hardcoded(self):
        """Proves issuance uses the RESOLVED alg, not a hardcoded ALG
        literal: a suite whose resolved alg is NOT in _KNOWN_ALGS must be
        refused downstream at cert construction -- which only happens if
        the resolved value genuinely reached the tbs/cert construction.
        """
        bogus_suite_id = "bubble-pki-test-bogus-v1"
        registry = Registry()
        registry.register(Suite(bogus_suite_id, window=(0, 100)))
        original = dict(PKI._SUITE_SHAPE)
        PKI._SUITE_SHAPE[bogus_suite_id] = ("bubble-pki-bogus-alg", 1952, 1184, 32)
        try:
            root_ca, _ = _new_root("root", HAB_A, (0, 1000))
            _, _, leaf_pub, leaf_ed_pub = _keys()
            with self.assertRaisesRegex(BubCertError, "no signature suite registered"):
                root_ca.issue("leaf", leaf_pub, leaf_ed_pub, (0, 50),
                              suite_registry=registry)
        finally:
            PKI._SUITE_SHAPE.clear()
            PKI._SUITE_SHAPE.update(original)

    def test_negotiation_failure_refuses_does_not_fall_back_to_default(self):
        """No suite covers era_start -> NoSuiteForEra, never a silent
        continuation under the default ALG."""
        registry = Registry()
        registry.register(Suite(SIG_SUITE_V2, window=(500, 1000)))
        root_ca, _ = _new_root("root", HAB_A, (0, 1000))
        _, _, leaf_pub, leaf_ed_pub = _keys()
        with self.assertRaises(NoSuiteForEra):
            root_ca.issue("leaf", leaf_pub, leaf_ed_pub, (0, 50),
                          suite_registry=registry)

    def test_self_sign_negotiation_failure_refuses(self):
        registry = Registry()
        registry.register(Suite(SIG_SUITE_V2, window=(500, 1000)))
        ed, ml, _, _ = _keys()
        ca = BubbleCA("root", ml, ed, HAB_A, sandbox=True)
        with self.assertRaises(NoSuiteForEra):
            ca.self_sign((0, 100), suite_registry=registry)

    def test_check_against_shape_mismatch_refused(self):
        """The resolved suite's key shape is actually validated against the
        live key material, not just carried through unused: a suite whose
        looked-up dsa_pk_len does not match this CA's real ML-DSA-65 key
        must be refused, not silently issued."""
        mismatched_suite_id = "bubble-pki-test-mismatched-v1"
        registry = Registry()
        registry.register(Suite(mismatched_suite_id, window=(0, 100)))
        original = dict(PKI._SUITE_SHAPE)
        PKI._SUITE_SHAPE[mismatched_suite_id] = (ALG, 9999, 1184, 32)
        try:
            root_ca, _ = _new_root("root", HAB_A, (0, 1000))
            _, _, leaf_pub, leaf_ed_pub = _keys()
            with self.assertRaisesRegex(BubCertError, "negotiated suite expects 9999"):
                root_ca.issue("leaf", leaf_pub, leaf_ed_pub, (0, 50),
                              suite_registry=registry)
        finally:
            PKI._SUITE_SHAPE.clear()
            PKI._SUITE_SHAPE.update(original)


@unittest.skipUnless(_PQC, "I10: ML-DSA-65 unavailable — PKI refuses to build")
class F22ShreddedSuiteGuardTests(unittest.TestCase):
    def test_issue_under_shredded_suite_refused(self):
        root_ca, _ = _new_root("root", HAB_A, (0, 1000))
        _, _, leaf_pub, leaf_ed_pub = _keys()
        fake_registry = _FakeShreddedNegotiator(SIG_SUITE)
        with self.assertRaises(ResurrectionRefused):
            root_ca.issue("leaf", leaf_pub, leaf_ed_pub, (0, 50),
                          suite_registry=fake_registry)

    def test_self_sign_under_shredded_suite_refused(self):
        ed, ml, _, _ = _keys()
        ca = BubbleCA("root", ml, ed, HAB_A, sandbox=True)
        fake_registry = _FakeShreddedNegotiator(SIG_SUITE_V2)
        with self.assertRaises(ResurrectionRefused):
            ca.self_sign((0, 1000), suite_registry=fake_registry)

    def test_real_registry_shred_then_renegotiate_also_refuses_to_issue(self):
        """End-to-end with the REAL Registry: shredding the only suite that
        covered this era means a later re-negotiation finds nothing in
        service -- the operator's shredded-suite mistake is still refused,
        just surfaced as NoSuiteForEra rather than ResurrectionRefused,
        since the real Registry.negotiate() never hands back a shredded
        suite in the first place."""
        registry = Registry()
        registry.register(Suite(SIG_SUITE_V2, window=(0, 1000)))
        root_ca, _ = _new_root("root", HAB_A, (0, 1000), suite_registry=registry)
        registry.shred(SIG_SUITE_V2)
        _, _, leaf_pub, leaf_ed_pub = _keys()
        with self.assertRaises(NoSuiteForEra):
            root_ca.issue("leaf", leaf_pub, leaf_ed_pub, (0, 50),
                          suite_registry=registry)


if __name__ == "__main__":
    unittest.main()
