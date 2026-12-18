# SPDX-License-Identifier: Apache-2.0
"""test_bubble_crl.py — security tests for the CRL layer (bubble_crl.py).

One class per security finding (C1-C5).  Mirrors test_bubble_pki.py's style:
each test constructs the threat the finding closes and asserts refusal, plus
round-trip tests proving the honest path works.
"""

import hashlib
import unittest

import cbor2
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric import mldsa

import chain_context
import bubble_pki as PKI
from bubble_pki import BubbleCA
import bubble_crl as CRL
from bubble_crl import BubCRL, BubCRLError

HAB_A = chain_context.ALGORAND_MAINNET_HABITAT
HAB_B = chain_context.VOI_MAINNET_HABITAT

_PQC = PKI.HYBRID_PQC_AVAILABLE


def _keys():
    ed = Ed25519PrivateKey.generate()
    ml = mldsa.MLDSA65PrivateKey.generate()
    return ed, ml, ml.public_key().public_bytes_raw(), ed.public_key().public_bytes_raw()


def _root_ca(habitat=HAB_A, era=(0, 1000)):
    ed, ml, _, _ = _keys()
    ca = BubbleCA("root", ml, ed, habitat, sandbox=True)
    cert = ca.self_sign(era)
    return ca, cert, ml, ed


def _reencode(crl: BubCRL, **changes) -> bytes:
    d = cbor2.loads(crl.encode())
    for key, val in changes.items():
        d[key] = val
    return cbor2.dumps(d, canonical=True)


@unittest.skipUnless(_PQC, "I10: ML-DSA-65 unavailable")
class C1IssuerIsCATests(unittest.TestCase):
    def test_issue_refused_for_non_ca_cert(self):
        root_ca, root_cert, root_ml, root_ed = _root_ca()
        leaf_ed, leaf_ml, leaf_ml_pub, leaf_ed_pub = _keys()
        leaf_cert = root_ca.issue("leaf", leaf_ml_pub, leaf_ed_pub, (0, 100))
        self.assertFalse(leaf_cert.is_ca)
        with self.assertRaisesRegex(BubCRLError, "not a CA"):
            BubCRL.issue(issuer_cert=leaf_cert, ml_dsa_private_key=leaf_ml,
                         ed25519_private_key=leaf_ed, era=0, revoked=[])

    def test_verify_refused_for_non_ca_cert(self):
        root_ca, root_cert, root_ml, root_ed = _root_ca()
        leaf_ed, leaf_ml, leaf_ml_pub, leaf_ed_pub = _keys()
        leaf_cert = root_ca.issue("leaf", leaf_ml_pub, leaf_ed_pub, (0, 100))
        crl = BubCRL.issue(issuer_cert=root_cert, ml_dsa_private_key=root_ml,
                            ed25519_private_key=root_ed, era=0, revoked=[])
        with self.assertRaisesRegex(BubCRLError, "not a CA"):
            crl.verify_issuer(leaf_cert)


@unittest.skipUnless(_PQC, "I10: ML-DSA-65 unavailable")
class C2SignatureTests(unittest.TestCase):
    def test_tampered_revoked_set_refused(self):
        root_ca, root_cert, root_ml, root_ed = _root_ca()
        digest = hashlib.sha256(b"cert-a").digest()
        crl = BubCRL.issue(issuer_cert=root_cert, ml_dsa_private_key=root_ml,
                            ed25519_private_key=root_ed, era=0, revoked=[digest])
        tampered = BubCRL.decode(_reencode(crl, rev=[hashlib.sha256(b"cert-b").digest()]))
        with self.assertRaisesRegex(BubCRLError, "signature verification failed"):
            tampered.verify_issuer(root_cert)

    def test_tampered_era_refused(self):
        root_ca, root_cert, root_ml, root_ed = _root_ca()
        crl = BubCRL.issue(issuer_cert=root_cert, ml_dsa_private_key=root_ml,
                            ed25519_private_key=root_ed, era=5, revoked=[])
        tampered = BubCRL.decode(_reencode(crl, era=6))
        with self.assertRaisesRegex(BubCRLError, "signature verification failed"):
            tampered.verify_issuer(root_cert)


@unittest.skipUnless(_PQC, "I10: ML-DSA-65 unavailable")
class C3HabitatTests(unittest.TestCase):
    def test_cross_habitat_crl_refused(self):
        root_ca, root_cert, root_ml, root_ed = _root_ca(habitat=HAB_A)
        crl = BubCRL.issue(issuer_cert=root_cert, ml_dsa_private_key=root_ml,
                            ed25519_private_key=root_ed, era=0, revoked=[])
        tampered = BubCRL.decode(_reencode(crl, hab=HAB_B))
        with self.assertRaisesRegex(BubCRLError, "habitat"):
            tampered.verify_issuer(root_cert)


@unittest.skipUnless(_PQC, "I10: ML-DSA-65 unavailable")
class C4IssuerIdTests(unittest.TestCase):
    def test_issuer_id_mismatch_refused(self):
        root_ca, root_cert, root_ml, root_ed = _root_ca()
        crl = BubCRL.issue(issuer_cert=root_cert, ml_dsa_private_key=root_ml,
                            ed25519_private_key=root_ed, era=0, revoked=[])
        tampered = BubCRL.decode(_reencode(crl, iid="someone-else"))
        with self.assertRaisesRegex(BubCRLError, "issuer_id"):
            tampered.verify_issuer(root_cert)


@unittest.skipUnless(_PQC, "I10: ML-DSA-65 unavailable")
class C5DigestLengthTests(unittest.TestCase):
    def test_short_digest_refused_at_issue(self):
        root_ca, root_cert, root_ml, root_ed = _root_ca()
        with self.assertRaisesRegex(BubCRLError, "32-byte digest"):
            BubCRL.issue(issuer_cert=root_cert, ml_dsa_private_key=root_ml,
                         ed25519_private_key=root_ed, era=0, revoked=[b"\x00" * 10])

    def test_short_digest_refused_at_decode(self):
        root_ca, root_cert, root_ml, root_ed = _root_ca()
        crl = BubCRL.issue(issuer_cert=root_cert, ml_dsa_private_key=root_ml,
                            ed25519_private_key=root_ed, era=0, revoked=[])
        bad = _reencode(crl, rev=[b"\x00" * 5])
        with self.assertRaisesRegex(BubCRLError, "32-byte digest"):
            BubCRL.decode(bad)


@unittest.skipUnless(_PQC, "I10: ML-DSA-65 unavailable")
class IssuerKeyIdentityTests(unittest.TestCase):
    def test_issue_refuses_keys_not_matching_issuer_cert(self):
        root_ca, root_cert, root_ml, root_ed = _root_ca()
        other_ed, other_ml, _, _ = _keys()
        with self.assertRaisesRegex(BubCRLError, "does not match issuer cert"):
            BubCRL.issue(issuer_cert=root_cert, ml_dsa_private_key=other_ml,
                         ed25519_private_key=root_ed, era=0, revoked=[])
        with self.assertRaisesRegex(BubCRLError, "does not match issuer cert"):
            BubCRL.issue(issuer_cert=root_cert, ml_dsa_private_key=root_ml,
                         ed25519_private_key=other_ed, era=0, revoked=[])


@unittest.skipUnless(_PQC, "I10: ML-DSA-65 unavailable")
class RoundTripTests(unittest.TestCase):
    def test_valid_crl_verifies_and_reports_revocation(self):
        root_ca, root_cert, root_ml, root_ed = _root_ca()
        digest = hashlib.sha256(b"fake-cert").digest()
        crl = BubCRL.issue(issuer_cert=root_cert, ml_dsa_private_key=root_ml,
                            ed25519_private_key=root_ed, era=5, revoked=[digest])
        crl.verify_issuer(root_cert)  # must not raise
        self.assertTrue(crl.is_revoked(digest))
        self.assertFalse(crl.is_revoked(b"\x00" * 32))

    def test_encode_decode_roundtrip(self):
        root_ca, root_cert, root_ml, root_ed = _root_ca()
        digest = hashlib.sha256(b"fake-cert").digest()
        crl = BubCRL.issue(issuer_cert=root_cert, ml_dsa_private_key=root_ml,
                            ed25519_private_key=root_ed, era=0, revoked=[digest])
        again = BubCRL.decode(crl.encode())
        self.assertEqual(again.encode(), crl.encode())
        self.assertTrue(again.is_revoked(digest))


if __name__ == "__main__":
    unittest.main()
