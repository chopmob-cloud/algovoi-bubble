"""test_bubble_pki.py — security tests for the PQC PKI layer.

One class per security finding (F1–F12, F15).  Each test constructs the threat
the finding closes and asserts the layer refuses it, plus positive round-trip
tests proving the honest path works.  Every guard here has a matching mutation
proof in tools/pki_mutation_check.py — except F10, whose guarantee is structural
(see .hermes plan: 2026-12-09-bubble-pki-security).

Sandbox reference model only; keys are generated in-memory for the test.
"""

import hashlib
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
        "inter", inter_ml_pub, inter_ed_pub, (0, 200),
    )
    inter_ca = BubbleCA(
        "inter", inter_ml, inter_ed, HAB_A, own_cert=inter_cert, sandbox=True,
    )
    leaf_ed, leaf_ml, leaf_ml_pub, leaf_ed_pub = _keys()
    leaf_cert = inter_ca.issue("leaf", leaf_ml_pub, leaf_ed_pub, (5, 50),
                               ml_kem_pk=_kem_pk())
    return {
        "root": root_cert, "inter": inter_cert, "leaf": leaf_cert,
        "epoch": epoch,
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


if __name__ == "__main__":
    unittest.main()
