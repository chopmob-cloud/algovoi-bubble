# SPDX-License-Identifier: Apache-2.0
"""test_composite_authority.py — security tests for era-bound threshold-composite authority.

The authority is the element the ERA cannot lose: an authority act (issue,
revoke, admit-merge) is valid only when k of n registered lineages each present
an era-bound proof — a hybrid SignatureBundle signature over the act's
challenge, made in the current authentic era.  One lineage alone authorises
nothing ("1 ERA is not enough"); a proof from a stale era, an unauthenticated
source, an unregistered lineage or a tampered signature is refused.

One class per security property.  Every guard here has a matching mutation
proof in tools/authority_mutation_check.py.

Sandbox reference model only; keys are generated in-memory for the test.
"""

import unittest
from typing import cast
from unittest import mock

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric import mldsa

import sign_binding
from bubble_pki import FixedEpochSource, HYBRID_PQC_AVAILABLE
from composite_authority import (
    AUTHORITY_SUITE, AuthorityError, AuthorityProof, CompositeAuthority, Lineage,
)

_PQC = HYBRID_PQC_AVAILABLE


def _keypair():
    """A distinct (classical, pqc) key pair for one lineage."""
    return Ed25519PrivateKey.generate(), mldsa.MLDSA65PrivateKey.generate()


def _lineage(lineage_id, ed, ml):
    return Lineage(
        lineage_id=lineage_id,
        classical_pk=ed.public_key().public_bytes_raw(),
        pqc_pk=ml.public_key().public_bytes_raw(),
    )


def _proof(lineage_id, ed, ml, challenge, *, era):
    """A legitimate era-bound proof: a hybrid signature over the challenge."""
    bundle = sign_binding.bundle_for(
        classical_key=ed, pqc_key=ml,
        suite_id=AUTHORITY_SUITE, era=era, payload=challenge,
    )
    return AuthorityProof(lineage_id=lineage_id,
                          classical_sig=bundle.classical_sig,
                          pqc_sig=bundle.pqc_sig)


def _two_of_three(epoch=7):
    """A 2-of-3 authority plus the key material its three lineages hold."""
    names = ("a", "b", "c")
    keys = {n: _keypair() for n in names}
    lin = {n: _lineage(n, *keys[n]) for n in names}
    auth = CompositeAuthority(lineages=list(lin.values()), threshold=2,
                              epoch_source=FixedEpochSource(epoch))
    return auth, keys


@unittest.skipUnless(_PQC, "I10: ML-DSA-65 unavailable — authority refuses to build")
class ConstructionTests(unittest.TestCase):
    def test_threshold_below_one_refused(self):
        ed, ml = _keypair()
        with self.assertRaises(AuthorityError):
            CompositeAuthority(lineages=[_lineage("a", ed, ml)], threshold=0,
                               epoch_source=FixedEpochSource(0))

    def test_threshold_above_n_refused(self):
        ed, ml = _keypair()
        with self.assertRaises(AuthorityError):
            CompositeAuthority(lineages=[_lineage("a", ed, ml)], threshold=2,
                               epoch_source=FixedEpochSource(0))

    def test_empty_lineages_refused(self):
        with self.assertRaises(AuthorityError):
            CompositeAuthority(lineages=[], threshold=1,
                               epoch_source=FixedEpochSource(0))

    def test_duplicate_lineage_ids_refused(self):
        ed1, ml1 = _keypair()
        ed2, ml2 = _keypair()
        with self.assertRaises(AuthorityError):
            CompositeAuthority(lineages=[_lineage("a", ed1, ml1),
                                         _lineage("a", ed2, ml2)],
                               threshold=1, epoch_source=FixedEpochSource(0))

    def test_short_classical_pk_refused(self):
        ml = mldsa.MLDSA65PrivateKey.generate()
        with self.assertRaises(AuthorityError):
            Lineage("a", b"\x00" * 16, ml.public_key().public_bytes_raw())

    def test_bad_pqc_pk_length_refused(self):
        ed = Ed25519PrivateKey.generate()
        with self.assertRaises(AuthorityError):
            Lineage("a", ed.public_key().public_bytes_raw(), b"\x00" * 64)

    def test_shared_classical_key_across_lineages_refused(self):
        # One classical key registered under two ids must not yield two votes:
        # that would let a single holder satisfy a 2-of-n threshold alone.
        ed = Ed25519PrivateKey.generate()
        ml1 = mldsa.MLDSA65PrivateKey.generate()
        ml2 = mldsa.MLDSA65PrivateKey.generate()
        with self.assertRaises(AuthorityError):
            CompositeAuthority(lineages=[_lineage("a", ed, ml1),
                                         _lineage("b", ed, ml2)],
                               threshold=2, epoch_source=FixedEpochSource(7))

    def test_shared_pqc_key_across_lineages_refused(self):
        ml = mldsa.MLDSA65PrivateKey.generate()
        ed1 = Ed25519PrivateKey.generate()
        ed2 = Ed25519PrivateKey.generate()
        with self.assertRaises(AuthorityError):
            CompositeAuthority(lineages=[_lineage("a", ed1, ml),
                                         _lineage("b", ed2, ml)],
                               threshold=2, epoch_source=FixedEpochSource(7))


@unittest.skipUnless(_PQC, "I10: ML-DSA-65 unavailable")
class AuthorizeTests(unittest.TestCase):
    def test_k_of_n_authorizes(self):
        auth, keys = _two_of_three(epoch=7)
        challenge = b"issue-cert:subject=leaf"
        result = auth.authorize(challenge, [
            _proof("a", *keys["a"], challenge, era=7),
            _proof("b", *keys["b"], challenge, era=7),
        ])
        self.assertTrue(result["authorized"])
        self.assertEqual(result["era"], 7)
        self.assertEqual(sorted(result["lineages"]), ["a", "b"])

    def test_one_lineage_alone_cannot_authorize(self):
        # "1 ERA is not enough": a single proof below the threshold is refused.
        auth, keys = _two_of_three(epoch=7)
        challenge = b"issue-cert:subject=leaf"
        with self.assertRaises(AuthorityError):
            auth.authorize(challenge, [_proof("a", *keys["a"], challenge, era=7)])

    def test_empty_proofs_refused(self):
        auth, keys = _two_of_three(epoch=7)
        with self.assertRaises(AuthorityError):
            auth.authorize(b"act", [])

    def test_stale_era_proof_refused(self):
        # Both proofs signed for era 6, but the source says era 7: replay refused.
        auth, keys = _two_of_three(epoch=7)
        challenge = b"act"
        with self.assertRaises(AuthorityError):
            auth.authorize(challenge, [
                _proof("a", *keys["a"], challenge, era=6),
                _proof("b", *keys["b"], challenge, era=6),
            ])

    def test_unauthenticated_epoch_source_refused(self):
        keys = {n: _keypair() for n in ("a", "b")}
        auth = CompositeAuthority(
            lineages=[_lineage(n, *keys[n]) for n in ("a", "b")], threshold=2,
            epoch_source=FixedEpochSource(7, authentic=False))
        challenge = b"act"
        with self.assertRaises(AuthorityError):
            auth.authorize(challenge, [
                _proof("a", *keys["a"], challenge, era=7),
                _proof("b", *keys["b"], challenge, era=7),
            ])

    def test_truthy_nonbool_epoch_source_refused(self):
        # F1 demands True itself: a truthy non-bool (e.g. "yes", 1, a Mock)
        # is a broken or hostile source and must be refused, not passed.
        class TruthyNonBoolEpochSource:
            def __init__(self, epoch):
                self._epoch = epoch
            def current_epoch(self):
                return self._epoch
            def is_authentic(self) -> bool:
                return cast(bool, "yes")  # truthy but not True at runtime

        keys = {n: _keypair() for n in ("a", "b")}
        auth = CompositeAuthority(
            lineages=[_lineage(n, *keys[n]) for n in ("a", "b")], threshold=2,
            epoch_source=TruthyNonBoolEpochSource(7))
        challenge = b"act"
        with self.assertRaises(AuthorityError):
            auth.authorize(challenge, [
                _proof("a", *keys["a"], challenge, era=7),
                _proof("b", *keys["b"], challenge, era=7),
            ])

    def test_unregistered_lineage_refused(self):
        auth, keys = _two_of_three(epoch=7)
        ed_x, ml_x = _keypair()  # not a registered lineage
        challenge = b"act"
        with self.assertRaises(AuthorityError):
            auth.authorize(challenge, [
                _proof("a", *keys["a"], challenge, era=7),
                _proof("x", ed_x, ml_x, challenge, era=7),
            ])

    def test_tampered_signature_refused(self):
        auth, keys = _two_of_three(epoch=7)
        challenge = b"act"
        good = _proof("a", *keys["a"], challenge, era=7)
        bad = AuthorityProof("a", b"\x00" * 64, good.pqc_sig)  # tampered half
        with self.assertRaises(AuthorityError):
            auth.authorize(challenge, [bad, _proof("b", *keys["b"], challenge, era=7)])

    def test_unexpected_verifier_crash_is_not_a_refusal(self):
        # A crash inside verification must surface, not read as "invalid proof":
        # only ValueError/TypeError from malformed input are refusals.
        auth, keys = _two_of_three(epoch=7)
        challenge = b"act"
        proofs = [_proof("a", *keys["a"], challenge, era=7),
                  _proof("b", *keys["b"], challenge, era=7)]
        with mock.patch.object(sign_binding.SignatureBundle, "verify",
                               side_effect=RuntimeError("boom")):
            with self.assertRaises(RuntimeError):
                auth.authorize(challenge, proofs)

    def test_classical_only_proof_refused(self):
        # AND-verification: a proof missing its PQC half is not a hybrid proof.
        auth, keys = _two_of_three(epoch=7)
        challenge = b"act"
        bundle = sign_binding.bundle_for(
            classical_key=keys["a"][0], pqc_key=keys["a"][1],
            suite_id=AUTHORITY_SUITE, era=7, payload=challenge)
        classical_only = AuthorityProof("a", bundle.classical_sig, None)
        with self.assertRaises(AuthorityError):
            auth.authorize(challenge, [classical_only,
                                       _proof("b", *keys["b"], challenge, era=7)])

    def test_duplicate_lineage_counts_once(self):
        # "a" presents twice: one lineage cannot manufacture a second vote.
        auth, keys = _two_of_three(epoch=7)
        challenge = b"act"
        with self.assertRaises(AuthorityError):
            auth.authorize(challenge, [
                _proof("a", *keys["a"], challenge, era=7),
                _proof("a", *keys["a"], challenge, era=7),
            ])

    def test_wrong_challenge_refused(self):
        # Proofs are bound to the exact challenge; a different payload fails.
        auth, keys = _two_of_three(epoch=7)
        with self.assertRaises(AuthorityError):
            auth.authorize(b"act-one", [
                _proof("a", *keys["a"], b"act-TWO", era=7),
                _proof("b", *keys["b"], b"act-TWO", era=7),
            ])

    def test_empty_challenge_refused(self):
        # An empty challenge is refused before any proof is examined.
        auth, keys = _two_of_three(epoch=7)
        with self.assertRaises(AuthorityError):
            auth.authorize(b"", [
                _proof("a", *keys["a"], b"", era=7),
                _proof("b", *keys["b"], b"", era=7),
            ])

    def test_non_proof_element_refused(self):
        # A non-AuthorityProof element is refused, not crashed on.
        auth, keys = _two_of_three(epoch=7)
        challenge = b"act"
        with self.assertRaises(AuthorityError):
            auth.authorize(challenge, [
                _proof("a", *keys["a"], challenge, era=7),
                _proof("b", *keys["b"], challenge, era=7),
                "not-a-proof",
            ])

    def test_unhashable_lineage_id_in_proof_refused(self):
        # An unhashable lineage_id must refuse as AuthorityError, not leak a
        # TypeError out of the registry lookup.
        auth, keys = _two_of_three(epoch=7)
        challenge = b"act"
        bad = AuthorityProof(lineage_id=["a"], classical_sig=b"\x00" * 64,
                             pqc_sig=None)
        with self.assertRaises(AuthorityError):
            auth.authorize(challenge, [bad, _proof("b", *keys["b"],
                                                   challenge, era=7)])


if __name__ == "__main__":
    unittest.main()