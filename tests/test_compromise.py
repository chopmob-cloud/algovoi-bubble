# SPDX-License-Identifier: Apache-2.0
"""test_compromise.py — B3/TF: the hybrid compromise matrix.

Five compromise scenarios over the A2 hybrid bundle (ML-DSA-65 AND
Ed25519); each MUST fail closed (False, never crash, never True):
  S1 classical-half-only compromise  -> False
  S2 PQC-half-only compromise        -> False
  S3 both halves held + context substitution / cross-scheme replay -> False
  S4 mid-protocol key substitution   -> False
  S5 AND-bypass via type confusion   -> False for every wrong-typed /
     missing / cross-scheme input; the residual trust-anchor ceiling
     (caller supplies a same-scheme key in the wrong role) is PINNED
     and documented, never worked around.
Positive controls (Rule 5): legitimate bundle -> True under legitimate
keys; legitimate quorum shred intent -> EXECUTE — so the harness cannot
score green by refusing everything. Rule-5 negative control: tamper is
caught. Deterministic: frozen seeds, fixed timestamps, no clock, no
os.urandom, no dict-ordering dependence. Verdicts frozen; ML-DSA
signature bytes are randomized and never frozen (Rule 3).
Sandbox reference model only; no live wiring.
"""

import hashlib
import time
import unittest

import sign_binding as SB
import shred_intent as SI
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

SUITE = "tf-suite"
ERA = 7
PAYLOAD = b"tf-payload-v1"
BUDGET_S = 15.0

CLASSICAL_PRIV = Ed25519PrivateKey.from_private_bytes(
    hashlib.sha256(b"tf-classical-crypto-seed-v1").digest())
PQC_PRIV = SB.pqc_key_from_seed(
    hashlib.sha256(b"tf-pqc-seed-v1").digest())
CLASSICAL_PUB = CLASSICAL_PRIV.public_key()
PQC_PUB = PQC_PRIV.public_key()

ATK_CLASSICAL_PRIV = Ed25519PrivateKey.from_private_bytes(
    hashlib.sha256(b"tf-attacker-classical-seed").digest())
ATK_PQC_PRIV = SB.pqc_key_from_seed(
    hashlib.sha256(b"tf-attacker-pqc-seed").digest())

ATK_CLASSICAL_SIG = SB.sign(ATK_CLASSICAL_PRIV, suite_id=SUITE, era=ERA,
                            payload=PAYLOAD)
ATK_PQC_SIG = SB.sign(ATK_PQC_PRIV, suite_id=SUITE, era=ERA, payload=PAYLOAD)
LEGIT_BUNDLE = SB.bundle_for(classical_key=CLASSICAL_PRIV, pqc_key=PQC_PRIV,
                             suite_id=SUITE, era=ERA, payload=PAYLOAD)


def _verify(bundle, classical_public_key=CLASSICAL_PUB, pqc_public_key=PQC_PUB,
            suite_id=SUITE, era=ERA, payload=PAYLOAD):
    return bundle.verify(classical_public_key=classical_public_key,
                         pqc_public_key=pqc_public_key, suite_id=suite_id,
                         era=era, payload=payload)


def _assert_false(result, what):
    """Rule-5 control primitive: raises when a fail-closed check returns
    anything other than False."""
    if result is not False:
        raise AssertionError("fail-closed violated (%s): got %r" % (what, result))


class TestTFCompromiseMatrix(unittest.TestCase):
    def test_s1_classical_only_compromise(self):
        b = SB.SignatureBundle(ATK_CLASSICAL_SIG, None)
        _assert_false(_verify(b), "S1 missing PQC half")
        b2 = SB.SignatureBundle(ATK_CLASSICAL_SIG, LEGIT_BUNDLE.pqc_sig)
        _assert_false(_verify(b2), "S1 forged classical half")
        # positive control: the legitimate bundle verifies under legitimate keys
        self.assertTrue(_verify(LEGIT_BUNDLE), "positive control failed")

    def test_s2_pqc_only_compromise(self):
        b = SB.SignatureBundle(None, ATK_PQC_SIG)
        _assert_false(_verify(b), "S2 missing classical half")
        b2 = SB.SignatureBundle(LEGIT_BUNDLE.classical_sig, ATK_PQC_SIG)
        _assert_false(_verify(b2), "S2 forged PQC half")
        b3 = SB.SignatureBundle(ATK_PQC_SIG, LEGIT_BUNDLE.pqc_sig)
        _assert_false(_verify(b3), "S2 PQC signature in the classical slot")
        self.assertTrue(_verify(LEGIT_BUNDLE), "positive control failed")

    def test_s3_both_halves_context_substitution(self):
        # attacker holds BOTH legitimate private keys; context binding must
        # still stop replay into another era / suite / payload
        _assert_false(_verify(LEGIT_BUNDLE, era=ERA + 1), "S3 era substitution")
        _assert_false(_verify(LEGIT_BUNDLE, suite_id=SUITE + "x"),
                      "S3 suite substitution")
        _assert_false(_verify(LEGIT_BUNDLE, payload=b"tf-payload-v2"),
                      "S3 payload tamper")
        swapped = SB.SignatureBundle(LEGIT_BUNDLE.pqc_sig,
                                     LEGIT_BUNDLE.classical_sig)
        _assert_false(_verify(swapped), "S3 cross-scheme slot swap")
        self.assertTrue(_verify(LEGIT_BUNDLE), "positive control failed")

    def test_s4_mid_protocol_key_substitution(self):
        other_priv = Ed25519PrivateKey.from_private_bytes(
            hashlib.sha256(b"tf-substitute-key-seed").digest())
        other_pqc = SB.pqc_key_from_seed(
            hashlib.sha256(b"tf-substitute-pqc-seed").digest())
        _assert_false(_verify(LEGIT_BUNDLE,
                              classical_public_key=other_priv.public_key()),
                      "S4 classical key substitution")
        _assert_false(_verify(LEGIT_BUNDLE,
                              pqc_public_key=other_pqc.public_key()),
                      "S4 PQC key substitution")
        b_other = SB.bundle_for(classical_key=CLASSICAL_PRIV,
                                pqc_key=other_pqc, suite_id=SUITE, era=ERA,
                                payload=b"tf-payload-v2")
        mixed = SB.SignatureBundle(LEGIT_BUNDLE.classical_sig, b_other.pqc_sig)
        _assert_false(_verify(mixed, payload=PAYLOAD), "S4 mixed-payload bundle")
        _assert_false(_verify(LEGIT_BUNDLE, era=ERA - 1),
                      "S4 era edit after signing")
        self.assertTrue(_verify(LEGIT_BUNDLE), "positive control failed")

    def test_s5_type_confusion_and_bypass(self):
        for s in (ATK_CLASSICAL_SIG, b"", "string-sig", 123, None):
            b = SB.SignatureBundle(s, LEGIT_BUNDLE.pqc_sig)
            _assert_false(_verify(b), "S5 sig type %s" % type(s).__name__)
        legit = SB.SignatureBundle(LEGIT_BUNDLE.classical_sig,
                                   LEGIT_BUNDLE.pqc_sig)
        for k in (None, b"bytes", 123, "key", [1]):
            _assert_false(_verify(legit, classical_public_key=k),
                          "S5 classical key %s" % type(k).__name__)
            _assert_false(_verify(legit, pqc_public_key=k),
                          "S5 PQC key %s" % type(k).__name__)
        _assert_false(_verify(SB.SignatureBundle(None, LEGIT_BUNDLE.pqc_sig)),
                      "S5 missing classical half")
        _assert_false(_verify(SB.SignatureBundle(LEGIT_BUNDLE.classical_sig,
                                                 None)),
                      "S5 missing PQC half")
        _assert_false(_verify(SB.SignatureBundle(ATK_PQC_SIG,
                                                 LEGIT_BUNDLE.pqc_sig)),
                      "S5 ML-DSA signature in the classical slot")
        _assert_false(_verify(SB.SignatureBundle(LEGIT_BUNDLE.classical_sig,
                                                 ATK_CLASSICAL_SIG)),
                      "S5 Ed25519 signature in the PQC slot")

    def test_s5_documented_trust_anchor_ceiling(self):
        # DOCUMENTED LIMITATION (honest-ceiling rule): verify() dispatches on
        # the key OBJECT the caller supplies. If a caller supplies an
        # Ed25519 key object in the PQC role together with a matching
        # Ed25519 signature, verification returns True — the module cannot
        # police the caller's choice of trust anchor. Production registries
        # must pin key identity AND scheme per role (same class as the D1
        # verifier_registry mandate). Pinned by this test, never worked
        # around: changing it is a module change requiring re-review.
        ed2 = Ed25519PrivateKey.from_private_bytes(
            hashlib.sha256(b"tf-role-ceiling-seed").digest())
        b = SB.SignatureBundle(
            SB.sign(CLASSICAL_PRIV, suite_id=SUITE, era=ERA, payload=PAYLOAD),
            SB.sign(ed2, suite_id=SUITE, era=ERA, payload=PAYLOAD))
        self.assertTrue(
            _verify(b, pqc_public_key=ed2.public_key()),
            "documented ceiling behavior changed — update this pin, do not "
            "silently accept")

    def test_positive_control_quorum_shred_executes(self):
        priv, pub = SI.sandbox_keypair(b"tf-shred-signer")
        v1p, v1pub = SI.sandbox_keypair(b"tf-v1")
        v2p, v2pub = SI.sandbox_keypair(b"tf-v2")
        sig1 = SI.sign_signal(v1p, verifier_id="v1", ledger_id="ledger-tf",
                              observation_digest="sha256:" + "ab" * 32)
        sig2 = SI.sign_signal(v2p, verifier_id="v2", ledger_id="ledger-tf",
                              observation_digest="sha256:" + "ab" * 32)
        intent = SI.sign_intent(priv, intent_id="tf-i1", era=3,
                                ledger_id="ledger-tf", signals=[sig1, sig2],
                                created_at="2025-01-01T00:00:00Z")
        out = SI.evaluate([intent], [], set(), "2026-12-05T00:00:00Z", pub,
                          verifier_registry={"v1": v1pub, "v2": v2pub})
        self.assertEqual(out["action"], "EXECUTE", str(out["reasons"]))
        self.assertEqual(out["era"], 3)

    def test_negative_control_tamper_caught(self):
        def _boom():
            _assert_false(True, "negative control")
        with self.assertRaises(AssertionError):
            _boom()
        tampered = SB.SignatureBundle(
            bytes([LEGIT_BUNDLE.classical_sig[0] ^ 0xFF])
            + LEGIT_BUNDLE.classical_sig[1:],
            LEGIT_BUNDLE.pqc_sig)
        _assert_false(_verify(tampered), "tampered classical half")

    def test_runtime_within_budget(self):
        t0 = time.monotonic()
        for _ in range(500):
            self.assertTrue(_verify(LEGIT_BUNDLE))
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, BUDGET_S)
        print("TF 500 hybrid verifications: %.3f s (budget %.1f s)"
              % (elapsed, BUDGET_S))


if __name__ == "__main__":
    unittest.main()
