# SPDX-License-Identifier: Apache-2.0
"""test_root_custody.py — security tests for root-key rotation custody (G1).

root_custody.py shapes a rotation challenge and delegates approval entirely
to composite_authority.CompositeAuthority. These tests prove:
  * propose_rotation's challenge binds the old root's cert digest, both new
    public keys, and the caller nonce — changing any one changes the
    challenge, and the nonce is mandatory, never optional.
  * approve_rotation is pure call-through: the authority receives the exact
    challenge and proofs given to approve_rotation, and whatever the
    authority returns or raises comes back unchanged.

Sandbox reference model only; keys are generated in-memory for the test.
"""

import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric import mldsa

import sign_binding
from bubble_pki import FixedEpochSource, HYBRID_PQC_AVAILABLE
from composite_authority import (
    AUTHORITY_SUITE, AuthorityError, AuthorityProof, CompositeAuthority, Lineage,
)
import root_custody

_PQC = HYBRID_PQC_AVAILABLE


class _FakeCert:
    """A minimal stand-in for BubCert: only cert_digest() is used by this module."""

    def __init__(self, digest: bytes):
        self._digest = digest

    def cert_digest(self) -> bytes:
        return self._digest


def _keypair():
    return Ed25519PrivateKey.generate(), mldsa.MLDSA65PrivateKey.generate()


def _lineage(lineage_id, ed, ml):
    return Lineage(
        lineage_id=lineage_id,
        classical_pk=ed.public_key().public_bytes_raw(),
        pqc_pk=ml.public_key().public_bytes_raw(),
    )


def _proof(lineage_id, ed, ml, challenge, *, era):
    bundle = sign_binding.bundle_for(
        classical_key=ed, pqc_key=ml,
        suite_id=AUTHORITY_SUITE, era=era, payload=challenge,
    )
    return AuthorityProof(lineage_id=lineage_id,
                          classical_sig=bundle.classical_sig,
                          pqc_sig=bundle.pqc_sig)


def _two_of_three(epoch=7):
    names = ("a", "b", "c")
    keys = {n: _keypair() for n in names}
    lin = {n: _lineage(n, *keys[n]) for n in names}
    auth = CompositeAuthority(lineages=list(lin.values()), threshold=2,
                              epoch_source=FixedEpochSource(epoch))
    return auth, keys


class _RecordingAuthority:
    """A spy standing in for CompositeAuthority: records exactly what it is
    called with, so a test can prove approve_rotation forwards verbatim
    rather than re-deriving or mutating anything."""

    def __init__(self, result=None, error=None):
        self._result = result
        self._error = error
        self.calls = []

    def authorize(self, challenge, proofs):
        proofs = list(proofs)
        self.calls.append((challenge, proofs))
        if self._error is not None:
            raise self._error
        return self._result


class ChallengeBindingTests(unittest.TestCase):
    def test_nonce_is_mandatory(self):
        cert = _FakeCert(b"\x01" * 32)
        with self.assertRaises(TypeError):
            root_custody.propose_rotation(cert, b"\x02" * 32, b"\x03" * 1952)

    def test_empty_nonce_refused(self):
        cert = _FakeCert(b"\x01" * 32)
        with self.assertRaises(ValueError):
            root_custody.propose_rotation(cert, b"\x02" * 32, b"\x03" * 1952,
                                          nonce=b"")

    def test_deterministic_for_same_inputs(self):
        cert = _FakeCert(b"\x01" * 32)
        c1 = root_custody.propose_rotation(cert, b"\x02" * 32, b"\x03" * 1952,
                                           nonce=b"n-1")
        c2 = root_custody.propose_rotation(cert, b"\x02" * 32, b"\x03" * 1952,
                                           nonce=b"n-1")
        self.assertEqual(c1, c2)

    def test_binds_old_root_digest(self):
        cert_a = _FakeCert(b"\x01" * 32)
        cert_b = _FakeCert(b"\xAA" * 32)
        new_classical, new_pqc, nonce = b"\x02" * 32, b"\x03" * 1952, b"n-1"
        c_a = root_custody.propose_rotation(cert_a, new_classical, new_pqc, nonce=nonce)
        c_b = root_custody.propose_rotation(cert_b, new_classical, new_pqc, nonce=nonce)
        self.assertNotEqual(c_a, c_b)

    def test_binds_new_classical_pk(self):
        cert = _FakeCert(b"\x01" * 32)
        new_pqc, nonce = b"\x03" * 1952, b"n-1"
        c1 = root_custody.propose_rotation(cert, b"\x02" * 32, new_pqc, nonce=nonce)
        c2 = root_custody.propose_rotation(cert, b"\x99" * 32, new_pqc, nonce=nonce)
        self.assertNotEqual(c1, c2)

    def test_binds_new_pqc_pk(self):
        cert = _FakeCert(b"\x01" * 32)
        new_classical, nonce = b"\x02" * 32, b"n-1"
        c1 = root_custody.propose_rotation(cert, new_classical, b"\x03" * 1952, nonce=nonce)
        c2 = root_custody.propose_rotation(cert, new_classical, b"\x77" * 1952, nonce=nonce)
        self.assertNotEqual(c1, c2)

    def test_binds_nonce(self):
        cert = _FakeCert(b"\x01" * 32)
        new_classical, new_pqc = b"\x02" * 32, b"\x03" * 1952
        c1 = root_custody.propose_rotation(cert, new_classical, new_pqc, nonce=b"nonce-1")
        c2 = root_custody.propose_rotation(cert, new_classical, new_pqc, nonce=b"nonce-2")
        self.assertNotEqual(c1, c2)

    def test_returns_nonempty_bytes(self):
        cert = _FakeCert(b"\x01" * 32)
        challenge = root_custody.propose_rotation(cert, b"\x02" * 32, b"\x03" * 1952,
                                                   nonce=b"n-1")
        self.assertIsInstance(challenge, bytes)
        self.assertTrue(challenge)


class CallThroughDelegationTests(unittest.TestCase):
    def test_authority_receives_exact_challenge_and_proofs(self):
        spy = _RecordingAuthority(result={"authorized": True})
        challenge = b"the-exact-challenge-bytes"
        proofs = [AuthorityProof("a", b"\x00" * 64, b"\x00" * 10)]
        result = root_custody.approve_rotation(spy, challenge, proofs)
        self.assertEqual(len(spy.calls), 1)
        seen_challenge, seen_proofs = spy.calls[0]
        self.assertIs(seen_challenge, challenge)
        self.assertEqual(seen_proofs, proofs)
        self.assertIs(result, spy._result)

    def test_result_propagated_verbatim(self):
        sentinel = {"authorized": True, "era": 42, "lineages": ["a", "b"], "threshold": 2}
        spy = _RecordingAuthority(result=sentinel)
        result = root_custody.approve_rotation(spy, b"challenge", [])
        self.assertIs(result, sentinel)

    def test_authority_error_propagates_unchanged(self):
        boom = AuthorityError("composite authority requires 2 of 3 lineages")
        spy = _RecordingAuthority(error=boom)
        with self.assertRaises(AuthorityError) as ctx:
            root_custody.approve_rotation(spy, b"challenge", [])
        self.assertIs(ctx.exception, boom)

    @unittest.skipUnless(_PQC, "I10: ML-DSA-65 unavailable — authority refuses to build")
    def test_approve_rotation_does_no_threshold_logic_of_its_own(self):
        # Below-threshold proofs against a real CompositeAuthority: the
        # refusal must come from the authority, and approve_rotation must
        # not have silently accepted or papered over it.
        auth, keys = _two_of_three(epoch=7)
        challenge = b"rotate-root"
        with self.assertRaises(AuthorityError):
            root_custody.approve_rotation(
                auth, challenge, [_proof("a", *keys["a"], challenge, era=7)])


@unittest.skipUnless(_PQC, "I10: ML-DSA-65 unavailable — authority refuses to build")
class EndToEndRotationTests(unittest.TestCase):
    def test_k_of_n_rotation_authorizes(self):
        auth, keys = _two_of_three(epoch=7)
        old_cert = _FakeCert(b"\x42" * 32)
        new_classical = Ed25519PrivateKey.generate().public_key().public_bytes_raw()
        new_pqc = mldsa.MLDSA65PrivateKey.generate().public_key().public_bytes_raw()
        challenge = root_custody.propose_rotation(
            old_cert, new_classical, new_pqc, nonce=b"rotation-nonce-1")
        proofs = [
            _proof("a", *keys["a"], challenge, era=7),
            _proof("b", *keys["b"], challenge, era=7),
        ]
        result = root_custody.approve_rotation(auth, challenge, proofs)
        self.assertTrue(result["authorized"])
        self.assertEqual(sorted(result["lineages"]), ["a", "b"])

    def test_rotated_out_root_cannot_reauthorize_a_different_root(self):
        # Proofs co-signed for OLD root A's rotation challenge must not
        # validate against a challenge built for a different root B: the
        # challenge binds the old root digest, so cross-cert replay fails
        # closed via sign_binding's payload binding inside CompositeAuthority.
        auth, keys = _two_of_three(epoch=7)
        root_a = _FakeCert(b"\x01" * 32)
        root_b = _FakeCert(b"\x02" * 32)
        new_classical = Ed25519PrivateKey.generate().public_key().public_bytes_raw()
        new_pqc = mldsa.MLDSA65PrivateKey.generate().public_key().public_bytes_raw()
        challenge_a = root_custody.propose_rotation(
            root_a, new_classical, new_pqc, nonce=b"n-1")
        challenge_b = root_custody.propose_rotation(
            root_b, new_classical, new_pqc, nonce=b"n-1")
        self.assertNotEqual(challenge_a, challenge_b)
        proofs_for_a = [
            _proof("a", *keys["a"], challenge_a, era=7),
            _proof("b", *keys["b"], challenge_a, era=7),
        ]
        with self.assertRaises(AuthorityError):
            root_custody.approve_rotation(auth, challenge_b, proofs_for_a)


if __name__ == "__main__":
    unittest.main()
