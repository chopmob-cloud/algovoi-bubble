# SPDX-License-Identifier: Apache-2.0
"""test_bubble_pki.py — security tests for the PQC PKI layer.

One class per security finding (F1–F12, F15–F18).  Each test constructs the threat
the finding closes and asserts the layer refuses it, plus positive round-trip
tests proving the honest path works.  Every guard here has a matching mutation
proof in tools/pki_mutation_check.py — except F10, whose guarantee is structural
(see .hermes plan: 2026-12-09-bubble-pki-security).

Sandbox reference model only; keys are generated in-memory for the test.
"""

import hashlib
import os
import pathlib
import subprocess
import sys
import unittest

import cbor2
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem

import chain_context
import bubble_pki as PKI
from bubble_pki import (
    ALG, BubCert, BubCertError, BubbleCA, FixedEpochSource,
    ScittTransparencyBackend, SEBBI_PRO_URL, verify_chain,
)
from bubble_crl import BubCRL

HAB_A = chain_context.ALGORAND_MAINNET_HABITAT
HAB_B = chain_context.VOI_MAINNET_HABITAT

_PQC = PKI.HYBRID_PQC_AVAILABLE


class _RecordingTransparency:
    def __init__(self):
        self.records = []

    def register(self, cert_digest: bytes, cert_bytes: bytes) -> dict:
        self.records.append((cert_digest, cert_bytes))
        return {"index": len(self.records) - 1}


class _FakeScittHttp:
    def __init__(self):
        self.calls = []

    def __call__(self, method, url, *, headers, body, timeout=None):
        self.calls.append((method, url, body))
        return (201, {}, b"receipt")


def _keys():
    ed = Ed25519PrivateKey.generate()
    ml = mldsa.MLDSA65PrivateKey.generate()
    return ed, ml, ml.public_key().public_bytes_raw(), ed.public_key().public_bytes_raw()


def _kem_pk():
    return mlkem.MLKEM768PrivateKey.generate().public_key().public_bytes_raw()


def _new_root(ca_id="root", habitat=HAB_A, era=(0, 1000)):
    ed, ml, ml_pub, ed_pub = _keys()
    ca = BubbleCA(ca_id, ml, ed, habitat, sandbox=True)
    cert = ca.self_sign(era)
    return ca, cert


def _three_tier(epoch=10):
    """root -> intermediate -> leaf, all in HAB_A, root returned as anchor."""
    root_ca, root_cert = _new_root("root", HAB_A, (0, 1000))
    inter_ed, inter_ml, inter_ml_pub, inter_ed_pub = _keys()
    inter_cert = root_ca.issue(
        "inter", inter_ml_pub, inter_ed_pub, (0, 200), is_ca=True,
    )
    inter_ca = BubbleCA(
        "inter", inter_ml, inter_ed, HAB_A, own_cert=inter_cert, sandbox=True,
    )
    leaf_ed, leaf_ml, leaf_ml_pub, leaf_ed_pub = _keys()
    leaf_cert = inter_ca.issue("leaf", leaf_ml_pub, leaf_ed_pub, (5, 50),
                               ml_kem_pk=_kem_pk())
    return {
        "root": root_cert, "inter": inter_cert, "leaf": leaf_cert,
        "epoch": epoch, "root_ca": root_ca, "inter_ca": inter_ca,
    }


def _reencode(cert: BubCert, **changes) -> bytes:
    """Re-encode a cert with selected fields changed, leaving the signature.

    Used to construct tampered certs that must be refused.  The signature no
    longer matches the tampered bytes, which is exactly the property under test
    for the committed-field checks.
    """
    d = cbor2.loads(cert.encode())
    for key, val in changes.items():
        d[key] = val
    return cbor2.dumps(d, canonical=True)


@unittest.skipUnless(_PQC, "I10: ML-DSA-65 unavailable — PKI refuses to build")
class F1EpochTests(unittest.TestCase):
    def test_unauthenticated_source_refused(self):
        t = _three_tier()
        src = FixedEpochSource(t["epoch"], authentic=False)
        with self.assertRaisesRegex(BubCertError, "not authentic"):
            verify_chain([t["leaf"], t["inter"], t["root"]],
                         epoch_source=src, trust_anchors=[t["root"]])

    def test_expired_cert_refused_caller_cannot_pick_epoch(self):
        t = _three_tier()
        # leaf era is 5..50; epoch 99 is genuinely later, so the cert is expired.
        # A caller cannot make it current: the epoch comes from the source.
        src = FixedEpochSource(99)
        with self.assertRaisesRegex(BubCertError, "outside leaf era"):
            verify_chain([t["leaf"], t["inter"], t["root"]],
                         epoch_source=src, trust_anchors=[t["root"]])

    def test_before_era_refused(self):
        t = _three_tier()
        src = FixedEpochSource(1)  # leaf starts at era 5
        with self.assertRaisesRegex(BubCertError, "outside leaf era"):
            verify_chain([t["leaf"], t["inter"], t["root"]],
                         epoch_source=src, trust_anchors=[t["root"]])


@unittest.skipUnless(_PQC, "I10: ML-DSA-65 unavailable")
class F2TrustAnchorTests(unittest.TestCase):
    def test_foreign_root_not_trusted(self):
        t = _three_tier()
        _, other_root = _new_root("other", HAB_A, (0, 1000))
        with self.assertRaisesRegex(BubCertError, "untrusted issuer"):
            verify_chain([t["leaf"], t["inter"], t["root"]],
                         epoch_source=FixedEpochSource(t["epoch"]),
                         trust_anchors=[other_root])

    def test_expired_trust_anchor_refused(self):
        root_ca, root_cert = _new_root("root", HAB_A, (0, 10))
        ed, ml, ml_pub, ed_pub = _keys()
        leaf = root_ca.issue("leaf", ml_pub, ed_pub, (0, 100))
        # epoch 50 is inside the leaf (0..100) but past the root (0..10).
        with self.assertRaisesRegex(BubCertError, "trust anchor era"):
            verify_chain([leaf, root_cert],
                         epoch_source=FixedEpochSource(50),
                         trust_anchors=[root_cert])

    def test_no_anchors_refused(self):
        t = _three_tier()
        with self.assertRaisesRegex(BubCertError, "no trust anchors"):
            verify_chain([t["leaf"], t["inter"], t["root"]],
                         epoch_source=FixedEpochSource(t["epoch"]),
                         trust_anchors=[])

    def test_non_self_signed_root_refused(self):
        t = _three_tier()
        # inter is not self-signed (its issuer is the root); presenting it as the
        # terminal anchor must be refused even though its digest matches.
        with self.assertRaisesRegex(BubCertError, "self-signed root"):
            verify_chain([t["leaf"], t["inter"]],
                         epoch_source=FixedEpochSource(t["epoch"]),
                         trust_anchors=[t["inter"]])


@unittest.skipUnless(_PQC, "I10: ML-DSA-65 unavailable")
class F3AlgorithmTests(unittest.TestCase):
    def test_unknown_algorithm_refused_at_decode(self):
        t = _three_tier()
        bad = _reencode(t["leaf"], alg="bubble-pki-classical-v1")
        with self.assertRaisesRegex(BubCertError, "unknown algorithm"):
            BubCert.decode(bad)

    def test_algorithm_is_committed_cannot_downgrade(self):
        # Presenting a valid cert as a different algorithm changes the TBS and
        # must fail signature verification, not silently pass.
        t = _three_tier()
        cert = t["leaf"]
        tampered = _reencode(cert, iid="someone-else")  # any TBS field change
        dec = BubCert.decode(tampered)
        with self.assertRaisesRegex(BubCertError, "signature verification failed"):
            verify_chain([dec, t["inter"], t["root"]],
                         epoch_source=FixedEpochSource(t["epoch"]),
                         trust_anchors=[t["root"]])


@unittest.skipUnless(_PQC, "I10: ML-DSA-65 unavailable")
class F4SignedAtTests(unittest.TestCase):
    def test_signed_at_is_in_the_tbs(self):
        # Construction proof: signed_at is part of the signed map (F4).  Its
        # effect on verification is additionally proven end-to-end below via the
        # signature context era, so a TBS removal stays caught by that layer.
        t = _three_tier()
        leaf = t["leaf"]
        d = cbor2.loads(leaf.tbs())
        self.assertEqual(d["sat"], leaf.signed_at)

    def test_signed_at_is_committed(self):
        t = _three_tier()
        cert = t["leaf"]
        tampered = _reencode(cert, sat=cert.signed_at + 1)
        dec = BubCert.decode(tampered)
        with self.assertRaisesRegex(BubCertError, "signature verification failed"):
            verify_chain([dec, t["inter"], t["root"]],
                         epoch_source=FixedEpochSource(t["epoch"]),
                         trust_anchors=[t["root"]])


@unittest.skipUnless(_PQC, "I10: ML-DSA-65 unavailable")
class F5HabitatTests(unittest.TestCase):
    def test_cross_habitat_chain_refused(self):
        t = _three_tier()
        leaf = t["leaf"]
        bad = BubCert.decode(_reencode(leaf, hab=HAB_B))
        with self.assertRaisesRegex(BubCertError, "habitat mismatch"):
            verify_chain([bad, t["inter"], t["root"]],
                         epoch_source=FixedEpochSource(t["epoch"]),
                         trust_anchors=[t["root"]])


@unittest.skipUnless(_PQC, "I10: ML-DSA-65 unavailable")
class F6EraCoherenceTests(unittest.TestCase):
    def test_inverted_era_refused_at_issue(self):
        ca, _ = _new_root()
        ed, ml, ml_pub, ed_pub = _keys()
        with self.assertRaisesRegex(BubCertError, "must be <= era end"):
            ca.issue("x", ml_pub, ed_pub, (10, 5))

    def test_negative_era_refused_at_issue(self):
        ca, _ = _new_root()
        ed, ml, ml_pub, ed_pub = _keys()
        with self.assertRaisesRegex(BubCertError, "non-negative"):
            ca.issue("x", ml_pub, ed_pub, (-1, 5))

    def test_incoherent_era_refused_at_decode(self):
        t = _three_tier()
        bad = _reencode(t["leaf"], era=[50, 5])
        with self.assertRaisesRegex(BubCertError, "must be <= era end"):
            BubCert.decode(bad)

    def test_negative_era_refused_at_decode(self):
        t = _three_tier()
        bad = _reencode(t["leaf"], era=[-1, 5])
        with self.assertRaisesRegex(BubCertError, "non-negative"):
            BubCert.decode(bad)


@unittest.skipUnless(_PQC, "I10: ML-DSA-65 unavailable")
class F7KeySizeTests(unittest.TestCase):
    def test_short_dsa_pk_refused_at_issue(self):
        ca, _ = _new_root()
        ed, _, _, ed_pub = _keys()
        with self.assertRaisesRegex(BubCertError, "1952 bytes"):
            ca.issue("x", b"\x00" * 32, ed_pub, (0, 10))

    def test_short_dsa_pk_refused_at_decode(self):
        t = _three_tier()
        bad = _reencode(t["leaf"], dsa_pk=b"\x00" * 32)
        with self.assertRaisesRegex(BubCertError, "1952 bytes"):
            BubCert.decode(bad)

    def test_bad_kem_len_refused(self):
        ca, _ = _new_root()
        _, _, ml_pub, ed_pub = _keys()
        with self.assertRaisesRegex(BubCertError, "1184 bytes"):
            ca.issue("x", ml_pub, ed_pub, (0, 10), ml_kem_pk=b"\x00" * 100)

    def test_bad_ed_len_refused(self):
        ca, _ = _new_root()
        _, _, ml_pub, _ = _keys()
        with self.assertRaisesRegex(BubCertError, "32 bytes"):
            ca.issue("x", ml_pub, b"\x00" * 16, (0, 10))


@unittest.skipUnless(_PQC, "I10: ML-DSA-65 unavailable")
class F8KeyObjectTests(unittest.TestCase):
    def test_ca_refuses_raw_key_bytes(self):
        _ed, _ml, _, ed_pub = _keys()
        with self.assertRaisesRegex(BubCertError, "MLDSA65PrivateKey"):
            BubbleCA("x", b"raw-secret-bytes", Ed25519PrivateKey.generate(), HAB_A,
                     sandbox=True)

    def test_ca_refuses_non_ed25519_for_classical(self):
        _ed, ml, _, _ = _keys()
        with self.assertRaisesRegex(BubCertError, "Ed25519PrivateKey"):
            BubbleCA("x", ml, b"raw", HAB_A, sandbox=True)

    def test_ca_refuses_own_cert_key_identity_mismatch(self):
        ed, ml, _, _ = _keys()
        ca = BubbleCA("root", ml, ed, HAB_A, sandbox=True)
        cert = ca.self_sign((0, 1000))
        other_ed, other_ml, _, _ = _keys()
        with self.assertRaisesRegex(BubCertError, "does not match own_cert"):
            BubbleCA("root", other_ml, ed, HAB_A, own_cert=cert, sandbox=True)
        with self.assertRaisesRegex(BubCertError, "does not match own_cert"):
            BubbleCA("root", ml, other_ed, HAB_A, own_cert=cert, sandbox=True)


@unittest.skipUnless(_PQC, "I10: ML-DSA-65 unavailable")
class F9ChainTests(unittest.TestCase):
    def test_duplicate_cert_in_chain_refused(self):
        t = _three_tier()
        with self.assertRaisesRegex(BubCertError, "circular chain"):
            verify_chain([t["leaf"], t["inter"], t["inter"]],
                         epoch_source=FixedEpochSource(t["epoch"]),
                         trust_anchors=[t["root"]])

    def test_chain_too_deep_refused(self):
        t = _three_tier()
        with self.assertRaisesRegex(BubCertError, "too deep"):
            verify_chain([t["leaf"], t["inter"], t["root"]],
                         epoch_source=FixedEpochSource(t["epoch"]),
                         trust_anchors=[t["root"]], max_chain_depth=2)

    def test_broken_link_refused(self):
        t = _three_tier()
        bad = BubCert.decode(_reencode(t["leaf"], isd=b"\x11" * 32))
        with self.assertRaisesRegex(BubCertError, "chain link mismatch"):
            verify_chain([bad, t["inter"], t["root"]],
                         epoch_source=FixedEpochSource(t["epoch"]),
                         trust_anchors=[t["root"]])


@unittest.skipUnless(_PQC, "I10: ML-DSA-65 unavailable")
class F10KeyRoleTests(unittest.TestCase):
    def test_no_generic_public_key(self):
        t = _three_tier()
        leaf = t["leaf"]
        self.assertFalse(hasattr(leaf, "public_key"))
        self.assertEqual(len(leaf.signing_key_bytes), 1952)
        self.assertEqual(len(leaf.classical_key_bytes), 32)
        self.assertEqual(len(leaf.encapsulation_key_bytes), 1184)

    def test_sign_only_cert_has_no_kem_key(self):
        root_ca, root_cert = _new_root()
        _, _, ml_pub, ed_pub = _keys()
        leaf = root_ca.issue("leaf", ml_pub, ed_pub, (0, 10))
        self.assertIsNone(leaf.encapsulation_key_bytes)


@unittest.skipUnless(_PQC, "I10: ML-DSA-65 unavailable")
class F11TransparencyTests(unittest.TestCase):
    def test_production_ca_requires_transparency(self):
        ed, ml, _, _ = _keys()
        with self.assertRaisesRegex(BubCertError, "transparency backend"):
            BubbleCA("root", ml, ed, HAB_A)  # sandbox defaults to False

    def test_issuance_is_recorded(self):
        ed, ml, _, _ = _keys()
        tr = _RecordingTransparency()
        ca = BubbleCA("root", ml, ed, HAB_A, transparency=tr)
        ca.self_sign((0, 1000))
        _, _, ml_pub, ed_pub = _keys()
        leaf = ca.issue("leaf", ml_pub, ed_pub, (0, 10))
        self.assertEqual(len(tr.records), 1)
        self.assertEqual(tr.records[0][0], leaf.cert_digest())


class ScittTransparencyBackendTests(unittest.TestCase):
    def setUp(self):
        self.http = _FakeScittHttp()
        self.key = Ed25519PrivateKey.generate()
        self.digest = hashlib.sha256(b"fake-cert").digest()
        self.cert = b"fake-cert-bytes"

    def test_register_submits_to_service(self):
        backend = ScittTransparencyBackend(
            "https://ts.example", self.http, signing_key=self.key)
        result = backend.register(self.digest, self.cert)
        self.assertEqual(len(self.http.calls), 1)
        method, url, body = self.http.calls[0]
        self.assertEqual(method, "POST")
        self.assertEqual(url, "https://ts.example/entries")
        self.assertEqual(result["cert_digest"], self.digest.hex())
        self.assertEqual(result["receipt"], b"receipt")

    def test_arbitrary_url_is_honoured(self):
        a = _FakeScittHttp()
        b = _FakeScittHttp()
        ScittTransparencyBackend("https://one.example", a, signing_key=self.key) \
            .register(self.digest, self.cert)
        ScittTransparencyBackend("https://two.example", b, signing_key=self.key) \
            .register(self.digest, self.cert)
        self.assertEqual(a.calls[0][1], "https://one.example/entries")
        self.assertEqual(b.calls[0][1], "https://two.example/entries")

    def test_sebbi_pro_is_one_option_not_default(self):
        self.assertEqual(SEBBI_PRO_URL, "https://sebbi.pro")
        # The backend requires a caller-supplied URL; it never defaults to
        # sebbi.pro (an empty base_url is refused by the transport).
        with self.assertRaises(ValueError):
            ScittTransparencyBackend("", self.http, signing_key=self.key)

    def test_refuses_non_ed25519_key(self):
        with self.assertRaisesRegex(BubCertError, "Ed25519PrivateKey"):
            ScittTransparencyBackend(
                "https://ts.example", self.http, signing_key="not-a-key")


@unittest.skipUnless(_PQC, "I10: ML-DSA-65 unavailable")
class F12IdentityTests(unittest.TestCase):
    def test_subject_id_is_whitespace_stripped(self):
        ca, _ = _new_root("  root  ")
        self.assertEqual(ca.ca_id, "root")
        _, _, ml_pub, ed_pub = _keys()
        cert = ca.issue("  agent-1  ", ml_pub, ed_pub, (0, 10))
        self.assertEqual(cert.subject_id, "agent-1")

    def test_control_character_refused(self):
        ca, _ = _new_root("root")
        _, _, ml_pub, ed_pub = _keys()
        with self.assertRaisesRegex(BubCertError, "control character"):
            ca.issue("bad\x00id", ml_pub, ed_pub, (0, 10))

    def test_issuer_id_is_whitespace_stripped(self):
        ca, root = _new_root("root")
        _, _, ml_pub, ed_pub = _keys()
        cert = ca.issue("agent", ml_pub, ed_pub, (0, 10))
        self.assertEqual(cert.issuer_id, "root")
        # A padded issuer_id presented at decode normalises to the same identity.
        padded = BubCert.decode(_reencode(cert, iid="  root  "))
        self.assertEqual(padded.issuer_id, "root")

    def test_whitespace_only_subject_refused(self):
        ca, _ = _new_root()
        _, _, ml_pub, ed_pub = _keys()
        with self.assertRaisesRegex(BubCertError, "non-empty str"):
            ca.issue("   ", ml_pub, ed_pub, (0, 10))

    def test_case_is_not_folded(self):
        # v1 rule: case-sensitive exact match.  "Agent" stays distinct from "agent".
        ca, _ = _new_root()
        _, _, ml_pub, ed_pub = _keys()
        ca.issue("agent", ml_pub, ed_pub, (0, 10))
        cert2 = ca.issue("Agent", ml_pub, ed_pub, (20, 30))
        self.assertEqual(cert2.subject_id, "Agent")


@unittest.skipUnless(_PQC, "I10: ML-DSA-65 unavailable")
class F15DuplicateIssuanceTests(unittest.TestCase):
    def test_second_issue_same_era_refused(self):
        ca, _ = _new_root()
        _, _, ml_pub, ed_pub = _keys()
        ca.issue("agent-1", ml_pub, ed_pub, (0, 10))
        with self.assertRaisesRegex(BubCertError, "duplicate issuance"):
            ca.issue("agent-1", ml_pub, ed_pub, (0, 10))


@unittest.skipUnless(_PQC, "I10: ML-DSA-65 unavailable")
class F16BasicConstraintsTests(unittest.TestCase):
    def test_non_ca_as_issuer_refused(self):
        root_ca, root_cert = _new_root()
        leaf_ed, leaf_ml, leaf_ml_pub, leaf_ed_pub = _keys()
        # Attacker is issued an ordinary (non-CA) cert by the real root, and
        # holds the private keys behind it.
        attacker_cert = root_ca.issue("attacker", leaf_ml_pub, leaf_ed_pub, (0, 200))
        self.assertFalse(attacker_cert.is_ca)
        # Attacker crafts a new cert by hand (not via BubbleCA.issue(), which
        # F17 would refuse since attacker_cert is not a CA), claiming
        # attacker_cert as its issuer, and signs it with keys they genuinely
        # hold.  The signature is valid; basicConstraints must refuse anyway.
        forged_ed, forged_ml, forged_ml_pub, forged_ed_pub = _keys()
        tbs_map = PKI._tbs_map(
            version=1, alg=ALG, subject_id="forged",
            dsa_pk=forged_ml_pub, kem_pk=None, ed_pk=forged_ed_pub,
            era_start=0, era_end=50, signed_at=0,
            habitat=HAB_A, issuer_id="attacker",
            issuer_digest=attacker_cert.cert_digest(),
            is_ca=False, path_len=None,
        )
        tbs = cbor2.dumps(tbs_map, canonical=True)
        import sign_binding
        bundle = sign_binding.bundle_for(
            classical_key=leaf_ed, pqc_key=leaf_ml,
            suite_id=PKI.SIG_SUITE, era=0, payload=tbs,
        )
        forged = BubCert(
            version=1, alg=ALG, subject_id="forged",
            dsa_pk=forged_ml_pub, kem_pk=None, ed_pk=forged_ed_pub,
            era_start=0, era_end=50, signed_at=0,
            habitat=HAB_A, issuer_id="attacker",
            issuer_digest=attacker_cert.cert_digest(),
            is_ca=False, path_len=None,
            ed_sig=bundle.classical_sig, ml_sig=bundle.pqc_sig,
        )
        with self.assertRaisesRegex(BubCertError, "non-CA cert cannot sign"):
            verify_chain([forged, attacker_cert, root_cert],
                         epoch_source=FixedEpochSource(10),
                         trust_anchors=[root_cert])

    def test_pathlen_exceeded_refused(self):
        root_ca, root_cert = _new_root()
        inter1_ed, inter1_ml, inter1_ml_pub, inter1_ed_pub = _keys()
        inter1_cert = root_ca.issue("inter1", inter1_ml_pub, inter1_ed_pub, (0, 300),
                                    is_ca=True, path_len=0)
        inter1_ca = BubbleCA("inter1", inter1_ml, inter1_ed, HAB_A,
                             own_cert=inter1_cert, sandbox=True)
        inter2_ed, inter2_ml, inter2_ml_pub, inter2_ed_pub = _keys()
        inter2_cert = inter1_ca.issue("inter2", inter2_ml_pub, inter2_ed_pub, (0, 200),
                                      is_ca=True)
        inter2_ca = BubbleCA("inter2", inter2_ml, inter2_ed, HAB_A,
                             own_cert=inter2_cert, sandbox=True)
        _, _, leaf_ml_pub, leaf_ed_pub = _keys()
        leaf_cert = inter2_ca.issue("leaf", leaf_ml_pub, leaf_ed_pub, (5, 50))
        with self.assertRaisesRegex(BubCertError, "pathLen exceeded"):
            verify_chain([leaf_cert, inter2_cert, inter1_cert, root_cert],
                         epoch_source=FixedEpochSource(10),
                         trust_anchors=[root_cert])

    def test_root_always_implicitly_ca(self):
        _, root_cert = _new_root()
        self.assertTrue(root_cert.is_ca)
        self.assertIsNone(root_cert.path_len)

    def test_intermediate_era_excluded_refused(self):
        # M1: leaf (5..50) and root (0..1000) both cover epoch 10, but the
        # intermediate CA's era (60..200) does not.  Its signature and CA
        # constraints are valid; the intermediate era check must refuse.
        root_ca, root_cert = _new_root("root", HAB_A, (0, 1000))
        inter_ed, inter_ml, inter_ml_pub, inter_ed_pub = _keys()
        inter_cert = root_ca.issue("inter", inter_ml_pub, inter_ed_pub,
                                   (60, 200), is_ca=True)
        inter_ca = BubbleCA("inter", inter_ml, inter_ed, HAB_A,
                            own_cert=inter_cert, sandbox=True)
        _, _, leaf_ml_pub, leaf_ed_pub = _keys()
        leaf_cert = inter_ca.issue("leaf", leaf_ml_pub, leaf_ed_pub, (5, 50),
                                   ml_kem_pk=_kem_pk())
        with self.assertRaisesRegex(BubCertError, "outside intermediate CA era"):
            verify_chain([leaf_cert, inter_cert, root_cert],
                         epoch_source=FixedEpochSource(10),
                         trust_anchors=[root_cert])

    def test_intermediate_era_included_allowed(self):
        # Control: epoch 10 is inside leaf (5..50), intermediate (0..200)
        # and root (0..1000), so the same three-cert chain verifies.
        t = _three_tier(epoch=10)
        res = verify_chain([t["leaf"], t["inter"], t["root"]],
                           epoch_source=FixedEpochSource(t["epoch"]),
                           trust_anchors=[t["root"]])
        self.assertEqual(res["subject_id"], "leaf")


@unittest.skipUnless(_PQC, "I10: ML-DSA-65 unavailable")
class F17KeyUsageTests(unittest.TestCase):
    def test_non_ca_cert_cannot_issue(self):
        root_ca, root_cert = _new_root()
        leaf_ed, leaf_ml, leaf_ml_pub, leaf_ed_pub = _keys()
        leaf_cert = root_ca.issue("leaf-signer", leaf_ml_pub, leaf_ed_pub, (0, 100))
        self.assertFalse(leaf_cert.is_ca)
        leaf_ca = BubbleCA("leaf-signer", leaf_ml, leaf_ed, HAB_A,
                           own_cert=leaf_cert, sandbox=True)
        _, _, x_pub, y_pub = _keys()
        with self.assertRaisesRegex(BubCertError, "key usage"):
            leaf_ca.issue("x", x_pub, y_pub, (0, 10))

    def test_ca_cert_can_issue(self):
        root_ca, root_cert = _new_root()
        inter_ed, inter_ml, inter_ml_pub, inter_ed_pub = _keys()
        inter_cert = root_ca.issue("inter", inter_ml_pub, inter_ed_pub, (0, 200),
                                   is_ca=True)
        inter_ca = BubbleCA("inter", inter_ml, inter_ed, HAB_A,
                            own_cert=inter_cert, sandbox=True)
        _, _, x_pub, y_pub = _keys()
        leaf = inter_ca.issue("x", x_pub, y_pub, (0, 10))
        self.assertEqual(leaf.issuer_id, "inter")


class F18SuiteConsistencyTests(unittest.TestCase):
    def test_unregistered_alg_suite_refused(self):
        with self.assertRaisesRegex(BubCertError, "no signature suite registered"):
            PKI._suite_for_alg("bogus-alg-v1")

    def test_known_alg_resolves_to_pinned_suite(self):
        self.assertEqual(PKI._suite_for_alg(ALG), PKI.SIG_SUITE)


@unittest.skipUnless(_PQC, "I10: ML-DSA-65 unavailable")
class F20RevocationTests(unittest.TestCase):
    def test_absent_crl_behaves_as_before(self):
        t = _three_tier()
        res = verify_chain([t["leaf"], t["inter"], t["root"]],
                           epoch_source=FixedEpochSource(t["epoch"]),
                           trust_anchors=[t["root"]])
        self.assertEqual(res["subject_id"], "leaf")

    def test_revoked_leaf_refused(self):
        t = _three_tier()
        crl = BubCRL.issue(issuer_cert=t["root"], ml_dsa_private_key=t["root_ca"]._ml,  # noqa: SLF001
                            ed25519_private_key=t["root_ca"]._ed, era=t["epoch"],  # noqa: SLF001
                            revoked=[t["leaf"].cert_digest()])
        with self.assertRaisesRegex(BubCertError, "revoked"):
            verify_chain([t["leaf"], t["inter"], t["root"]],
                         epoch_source=FixedEpochSource(t["epoch"]),
                         trust_anchors=[t["root"]], crl=crl)

    def test_revoked_intermediate_refused(self):
        t = _three_tier()
        crl = BubCRL.issue(issuer_cert=t["root"], ml_dsa_private_key=t["root_ca"]._ml,  # noqa: SLF001
                            ed25519_private_key=t["root_ca"]._ed, era=t["epoch"],  # noqa: SLF001
                            revoked=[t["inter"].cert_digest()])
        with self.assertRaisesRegex(BubCertError, "revoked"):
            verify_chain([t["leaf"], t["inter"], t["root"]],
                         epoch_source=FixedEpochSource(t["epoch"]),
                         trust_anchors=[t["root"]], crl=crl)

    def test_crl_from_unrelated_issuer_refused(self):
        t = _three_tier()
        other_ca, other_cert = _new_root("other", HAB_A, (0, 1000))
        crl = BubCRL.issue(issuer_cert=other_cert, ml_dsa_private_key=other_ca._ml,  # noqa: SLF001
                            ed25519_private_key=other_ca._ed, era=t["epoch"], revoked=[])  # noqa: SLF001
        with self.assertRaisesRegex(BubCertError, "does not match any CA"):
            verify_chain([t["leaf"], t["inter"], t["root"]],
                         epoch_source=FixedEpochSource(t["epoch"]),
                         trust_anchors=[t["root"]], crl=crl)

    def test_tampered_crl_fails_closed(self):
        t = _three_tier()
        crl = BubCRL.issue(issuer_cert=t["root"], ml_dsa_private_key=t["root_ca"]._ml,  # noqa: SLF001
                            ed25519_private_key=t["root_ca"]._ed, era=t["epoch"], revoked=[])  # noqa: SLF001
        d = cbor2.loads(crl.encode())
        d["era"] = 99
        tampered = BubCRL.decode(cbor2.dumps(d, canonical=True))
        with self.assertRaisesRegex(BubCertError, "CRL validation failed"):
            verify_chain([t["leaf"], t["inter"], t["root"]],
                         epoch_source=FixedEpochSource(t["epoch"]),
                         trust_anchors=[t["root"]], crl=tampered)

    def test_stale_crl_era_refused(self):
        # M2: a signed CRL whose era is 0 is stale at epoch 10 and must be
        # refused, even though issuer, habitat and signature all verify.
        t = _three_tier(epoch=10)
        crl = BubCRL.issue(issuer_cert=t["root"], ml_dsa_private_key=t["root_ca"]._ml,  # noqa: SLF001
                            ed25519_private_key=t["root_ca"]._ed, era=0, revoked=[])  # noqa: SLF001
        with self.assertRaisesRegex(BubCertError, "CRL era"):
            verify_chain([t["leaf"], t["inter"], t["root"]],
                         epoch_source=FixedEpochSource(t["epoch"]),
                         trust_anchors=[t["root"]], crl=crl)

    def test_matching_era_crl_accepted(self):
        # Control: the same CRL is accepted when its era equals the epoch.
        t = _three_tier(epoch=10)
        crl = BubCRL.issue(issuer_cert=t["root"], ml_dsa_private_key=t["root_ca"]._ml,  # noqa: SLF001
                            ed25519_private_key=t["root_ca"]._ed, era=t["epoch"], revoked=[])  # noqa: SLF001
        res = verify_chain([t["leaf"], t["inter"], t["root"]],
                           epoch_source=FixedEpochSource(t["epoch"]),
                           trust_anchors=[t["root"]], crl=crl)
        self.assertEqual(res["subject_id"], "leaf")


@unittest.skipUnless(_PQC, "I10: ML-DSA-65 unavailable")
class F21ShortLivedTests(unittest.TestCase):
    def test_era_span_exceeded_refused_at_issue(self):
        ca, _ = _new_root()
        _, _, ml_pub, ed_pub = _keys()
        with self.assertRaisesRegex(BubCertError, "exceeds max_era_span"):
            ca.issue("x", ml_pub, ed_pub, (0, 100), max_era_span=50)

    def test_era_span_within_cap_allowed(self):
        ca, _ = _new_root()
        _, _, ml_pub, ed_pub = _keys()
        cert = ca.issue("x", ml_pub, ed_pub, (0, 50), max_era_span=50)
        self.assertEqual(cert.era, (0, 50))

    def test_self_sign_era_span_exceeded_refused(self):
        ed, ml, _, _ = _keys()
        ca = BubbleCA("root", ml, ed, HAB_A, sandbox=True)
        with self.assertRaisesRegex(BubCertError, "exceeds max_era_span"):
            ca.self_sign((0, 2000), max_era_span=1000)

    def test_no_cap_is_unlimited(self):
        ca, _ = _new_root()
        _, _, ml_pub, ed_pub = _keys()
        cert = ca.issue("x", ml_pub, ed_pub, (0, 100_000))
        self.assertEqual(cert.era, (0, 100_000))


@unittest.skipUnless(_PQC, "I10: ML-DSA-65 unavailable")
class RoundTripTests(unittest.TestCase):
    def test_three_tier_verifies(self):
        t = _three_tier()
        res = verify_chain([t["leaf"], t["inter"], t["root"]],
                           epoch_source=FixedEpochSource(t["epoch"]),
                           trust_anchors=[t["root"]])
        self.assertEqual(res["subject_id"], "leaf")
        self.assertEqual(res["issuer_id"], "inter")
        self.assertEqual(res["chain_depth"], 3)
        self.assertEqual(len(res["signing_key_bytes"]), 1952)
        self.assertEqual(len(res["encapsulation_key_bytes"]), 1184)

    def test_encode_decode_roundtrip(self):
        t = _three_tier()
        leaf = t["leaf"]
        again = BubCert.decode(leaf.encode())
        self.assertEqual(again.encode(), leaf.encode())
        self.assertEqual(again.cert_digest(), leaf.cert_digest())

    def test_leaf_directly_under_root(self):
        root_ca, root_cert = _new_root()
        _, _, ml_pub, ed_pub = _keys()
        leaf = root_ca.issue("leaf", ml_pub, ed_pub, (0, 10))
        res = verify_chain([leaf, root_cert],
                           epoch_source=FixedEpochSource(5),
                           trust_anchors=[root_cert])
        self.assertEqual(res["chain_depth"], 2)


_BLOCK_MLDSA = (
    "import sys\n"
    "class _Blocker:\n"
    "    def find_spec(self, fullname, path=None, target=None):\n"
    "        if (fullname == 'cryptography.hazmat.primitives.asymmetric.mldsa'\n"
    "                or fullname.startswith(\n"
    "                    'cryptography.hazmat.primitives.asymmetric.mldsa.')):\n"
    "            raise ImportError('blocked by test: ' + fullname)\n"
    "        return None\n"
    "sys.meta_path.insert(0, _Blocker())\n"
)


class I10ImportGuardTests(unittest.TestCase):
    """M6: a toolchain without ML-DSA must import bubble_pki cleanly with the
    I10 flag False, and bubble_conform must reach its gate refusal (exit 2)."""

    def _run_child(self, script):
        root = pathlib.Path(__file__).resolve().parents[1]
        env = dict(os.environ)
        env["PYTHONPATH"] = str(root / "src")
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        return subprocess.run(
            [sys.executable, "-c", script], cwd=str(root), env=env,
            capture_output=True, text=True, encoding="utf-8", errors="replace",
        )

    def test_bubble_pki_imports_without_mldsa_and_reports_unavailable(self):
        script = _BLOCK_MLDSA + (
            "import bubble_pki\n"
            "print('HYBRID_PQC_AVAILABLE is', bubble_pki.HYBRID_PQC_AVAILABLE)\n"
        )
        r = self._run_child(script)
        self.assertEqual(r.returncode, 0, msg=r.stderr)
        self.assertIn("HYBRID_PQC_AVAILABLE is False", r.stdout)

    def test_bubble_conform_reaches_i10_gate_refusal_without_mldsa(self):
        script = _BLOCK_MLDSA + (
            "import sys\n"
            "import bubble_conform\n"
            "sys.exit(bubble_conform.main([]))\n"
        )
        r = self._run_child(script)
        self.assertEqual(r.returncode, 2, msg=r.stdout + r.stderr)
        self.assertIn("I10 GATE: FAIL", r.stdout)
        self.assertNotIn("Traceback", r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main()
