# SPDX-License-Identifier: Apache-2.0
"""test_adversarial.py — TB adversarial corpus (B1, NSA/GCHQ-grade programme).

Attacker-crafted cases against the shipped sandbox modules; every case
must FAIL CLOSED with the documented refusal string (or raise the
documented exception). Frozen seeds, pubkey bytes and verdicts per Rule 3:
Ed25519/HKDF are deterministic and frozen byte-exact under cryptography
50.0.1 (local freeze toolchain, 2026-12-05); ML-DSA signature bytes are
never frozen. Replay crashes count as FAIL (Rule 4) — unittest surfaces
them as errors, never as skips. Negative controls (Rule 5) prove the
frozen literals and refusal matchers have teeth. Positive controls prove
the corpus does not merely reject everything.

Sandbox reference model only; no live wiring.
"""

import base64
import copy
import hashlib
import unittest

import era_kdf as EK
import shred_intent as SI
import sign_binding as SB

# ---------------------------------------------------------------------------
# Frozen golden literals (Rule 3). Derived under cryptography 50.0.1 on
# 2026-12-05 and replayed unchanged on every other surface.
# ---------------------------------------------------------------------------

SEEDS = {
    "operator": "6164762d6f70657261746f722d736565642d7631",
    "verifier_a": "6164762d76657269666965722d612d736565642d7631",
    "verifier_b": "6164762d76657269666965722d622d736565642d7631",
    "attacker": "6164762d61747461636b65722d736565642d7631",
    "rogue": "6164762d726f6775652d736565642d7631",
}

PUBS = {
    "operator": "288d0d5ad5d5f105edc0f56c7410b16b2ace953532054846187ff478f707b0ba",
    "verifier_a": "b5148030201bed72a686beb7eba3718ad0ecf960a4755c948a3f3a10ee0c33ed",
    "verifier_b": "ae18ac453ede7c5a790525bc01db6f92c9ad991274ae03ab7636c27d85a3c9dd",
    "attacker": "65d42ca34f0312e0b8319a3fca2d13e6a255148ad683911e2871609f7277700c",
    "rogue": "3cd5a3e3e048fccb52ce4cf25e4385b0413b0e14e538e94b56d0362298fb35a7",
}

KDF_SECRET = "1482ca6af5ab043114749d786ed0f5a01f3031ff9f59c5e3236900d230d37c90"
KDF_ERA7 = "6756c82895a70bc0cd9e9d30e13242d059dc0a6c3e9f7ec289b771f95c163af0"
KDF_RATCHET8 = "447bad65662cd9ba57f2c37d48769de273bd35d12a996717dcc4cac29d6b50f9"
CONTEXT_LITERAL = "bubble-sig-v1|adv-suite|era=7"

NOW = "2026-12-05T00:00:00+00:00"
CREATED = "2026-12-01T00:00:00+00:00"
LEDGER = "ledger-alpha"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _keypair(name):
    return SI.sandbox_keypair(bytes.fromhex(SEEDS[name]))


def _priv(name):
    return _keypair(name)[0]


def _pub(name):
    return _keypair(name)[1]


def _registry():
    return {"v_a": _pub("verifier_a"), "v_b": _pub("verifier_b")}


def _mk_signals(ledger=LEDGER, ids=("v_a", "v_b")):
    names = {"v_a": "verifier_a", "v_b": "verifier_b"}
    obs = "sha256:" + "ab" * 32  # F-2: every signal commits to an observation
    return [SI.sign_signal(_priv(names[vid]), verifier_id=vid, ledger_id=ledger,
                           observation_digest=obs)
            for vid in ids]


def _mk_intent(signer=None, *, intent_id="i1", era=7, ledger=LEDGER,
               signals=None, created=CREATED, grace=0):
    if signals is None:
        signals = _mk_signals(ledger)
    return SI.sign_intent(signer or _priv("operator"), intent_id=intent_id,
                          era=era, ledger_id=ledger, signals=signals,
                          created_at=created, grace_days=grace)


def _run(intents, *, registry=None, cancels=(), destroyed=(), cap=1, now=NOW):
    return SI.evaluate(intents, list(cancels), set(destroyed), now,
                       _pub("operator"), max_eras_per_activation=cap,
                       verifier_registry=registry)


def _refused(result, fragment):
    """True only when the verdict is REFUSE and a reason carries the fragment."""
    return (result["action"] == "REFUSE"
            and any(fragment in r for r in result["reasons"]))


def _expect_refusal(result, fragment):
    """Discriminating matcher used by the negative controls."""
    return _refused(result, fragment)


def _matches(literal, actual):
    return literal == actual


def _binding_setup():
    key = _priv("operator")
    sig = SB.sign(key, suite_id="adv-suite", era=7, payload=b"adv-payload")
    return key.public_key(), sig


# ---------------------------------------------------------------------------
# A. Registry poisoning (D1: signals only count against registered keys)
# ---------------------------------------------------------------------------

class TestRegistryPoisoning(unittest.TestCase):

    def test_signals_without_registry_refused(self):
        res = _run([_mk_intent()], registry=None)
        self.assertTrue(_refused(res, "no verifier_registry configured"),
                        res["reasons"])

    def test_signature_less_signal_not_bound(self):
        sigs = _mk_signals()
        del sigs[0]["signature"]  # attacker omits the signature field
        res = _run([_mk_intent(signals=sigs)], registry=_registry())
        self.assertTrue(_refused(res, "not bound to a registered verifier key"),
                        res["reasons"])

    def test_attacker_signed_signal_not_bound(self):
        forged = SI.sign_signal(_priv("attacker"), verifier_id="v_b",
                                ledger_id=LEDGER,
                                observation_digest="sha256:" + "ab" * 32)
        res = _run([_mk_intent(signals=[_mk_signals()[0], forged])],
                   registry=_registry())
        self.assertTrue(_refused(res, "not bound to a registered verifier key"),
                        res["reasons"])

    def test_self_declared_verifier_not_in_registry(self):
        rogue = SI.sign_signal(_priv("rogue"), verifier_id="v_ghost",
                               ledger_id=LEDGER,
                               observation_digest="sha256:" + "ab" * 32)
        res = _run([_mk_intent(signals=[_mk_signals()[0], rogue])],
                   registry=_registry())
        self.assertTrue(_refused(res, "not bound to a registered verifier key"),
                        res["reasons"])

    def test_non_dict_registry_refused(self):
        res = _run([_mk_intent()], registry=["v_a"])  # poisoned registry type
        self.assertTrue(_refused(res, "not bound to a registered verifier key"),
                        res["reasons"])

    def test_registry_key_type_poison(self):
        bad = {"v_a": b"not-a-key", "v_b": _pub("verifier_b")}
        res = _run([_mk_intent()], registry=bad)
        self.assertTrue(_refused(res, "not bound to a registered verifier key"),
                        res["reasons"])


# ---------------------------------------------------------------------------
# B. Era freeze / rollback (D2: MAX_ERA ceiling, strict types, no double-destroy)
# ---------------------------------------------------------------------------

class TestEraFreeze(unittest.TestCase):

    def _kdf(self, **over):
        kw = dict(suite_id="adv-suite", era=7,
                  habitat_digest=hashlib.sha256(b"adv-habitat-v1").digest(),
                  mlkem_ct_digest=hashlib.sha256(b"adv-ct-v1").digest(),
                  purpose="era")
        secret = bytes.fromhex(KDF_SECRET)
        kw.update(over)
        return EK.derive_era_key(secret, **kw)

    def test_negative_era_kdf_refused(self):
        with self.assertRaises(ValueError) as c:
            self._kdf(era=-1)
        self.assertIn("era must be non-negative", str(c.exception))

    def test_era_above_ceiling_refused(self):
        with self.assertRaises(ValueError) as c:
            self._kdf(era=EK.MAX_ERA + 1)
        self.assertIn(f"era must be <= {EK.MAX_ERA}", str(c.exception))

    def test_bool_era_kdf_refused(self):
        with self.assertRaises(TypeError) as c:
            self._kdf(era=True)
        self.assertIn("era must be an int", str(c.exception))

    def test_str_era_kdf_refused(self):
        with self.assertRaises(TypeError):
            self._kdf(era="3")

    def test_int_field_bypass_closed(self):
        # The old bytes(x) fallback accepted ints (zero-filled buffer = field
        # collision bypass + unbounded-allocation DoS). Strict coercion now.
        with self.assertRaises(TypeError) as c:
            self._kdf(habitat_digest=3)
        self.assertIn("KDF info field must be str or bytes-like",
                      str(c.exception))

    def test_oversized_field_refused(self):
        with self.assertRaises(ValueError) as c:
            self._kdf(habitat_digest=b"x" * (EK.MAX_FIELD_LEN + 1))
        self.assertIn("KDF info field too large", str(c.exception))

    def test_destroyed_era_no_double_destroy(self):
        res = _run([_mk_intent()], registry=_registry(), destroyed={7})
        self.assertTrue(_refused(res, "already destroyed"), res["reasons"])

    def test_era_list_in_intent_refused(self):
        res = _run([_mk_intent(era=[3, 4])], registry=_registry())
        self.assertTrue(_refused(res, "I9 allows exactly one era per activation"),
                        res["reasons"])

    def test_non_int_era_in_intent_refused(self):
        for bad_era in ("3", True, 0, -2, None, 3.0):
            with self.subTest(era=bad_era):
                res = _run([_mk_intent(era=bad_era)], registry=_registry())
                self.assertTrue(
                    _refused(res, "era must be a positive integer"),
                    res["reasons"])

    def test_ratchet_era_validation(self):
        prev = bytes.fromhex(KDF_ERA7)
        for bad_era, exc in ((True, TypeError), ("3", TypeError),
                             (-1, ValueError), (EK.MAX_ERA + 1, ValueError)):
            with self.subTest(era=bad_era):
                with self.assertRaises(exc):
                    EK.ratchet_step(prev, bad_era)


# ---------------------------------------------------------------------------
# C. Quorum spoof (independence: N signals must come from N verifiers)
# ---------------------------------------------------------------------------

class TestQuorumSpoof(unittest.TestCase):

    def test_single_signal_no_quorum(self):
        res = _run([_mk_intent(signals=_mk_signals(ids=("v_a",)))],
                   registry=_registry())
        self.assertTrue(_refused(res, "no quorum: 1 signal(s) from 1 verifier(s)"),
                        res["reasons"])

    def test_same_verifier_twice_no_quorum(self):
        priv = _priv("verifier_a")
        obs = "sha256:" + "ab" * 32
        dup = [SI.sign_signal(priv, verifier_id="v_a", ledger_id=LEDGER,
                              observation_digest=obs),
               SI.sign_signal(priv, verifier_id="v_a", ledger_id=LEDGER,
                              observation_digest=obs)]
        res = _run([_mk_intent(signals=dup)], registry=_registry())
        self.assertTrue(_refused(res, "no quorum: 2 signal(s) from 1 verifier(s)"),
                        res["reasons"])

    def test_malformed_verdict_refused(self):
        sigs = _mk_signals()
        sigs[0]["verdict"] = "LEDGER_PASS"  # attacker flips the verdict label
        res = _run([_mk_intent(signals=sigs)], registry=_registry())
        self.assertTrue(_refused(res, "malformed signal(s)"), res["reasons"])

    def test_malformed_observation_digest_refused(self):
        sigs = _mk_signals()
        sigs[1]["observation_digest"] = 123  # non-str
        res = _run([_mk_intent(signals=sigs)], registry=_registry())
        self.assertTrue(_refused(res, "malformed signal(s)"), res["reasons"])

    def test_unbound_signal_breaks_quorum(self):
        forged = SI.sign_signal(_priv("attacker"), verifier_id="v_b",
                                ledger_id=LEDGER,
                                observation_digest="sha256:" + "ab" * 32)
        res = _run([_mk_intent(signals=[_mk_signals()[0], forged])],
                   registry=_registry())
        self.assertTrue(_refused(res, "not bound to a registered verifier key"),
                        res["reasons"])

    def test_cross_ledger_signal_refused(self):
        res = _run([_mk_intent(signals=_mk_signals(ledger="ledger-beta"))],
                   registry=_registry())
        self.assertTrue(_refused(res, "signals disagree on the ledger"),
                        res["reasons"])

    def test_signal_missing_ledger_refused(self):
        # no ledger_id — refused for that, not for the digest (F-2)
        sig = SI.sign_signal(_priv("verifier_b"), verifier_id="v_b",
                             observation_digest="sha256:" + "ab" * 32)
        res = _run([_mk_intent(signals=[_mk_signals()[0], sig])],
                   registry=_registry())
        self.assertTrue(_refused(res, "do not name the intent's ledger"),
                        res["reasons"])

    def test_quorum_constant_is_two(self):
        self.assertEqual(SI.QUORUM_MIN_SIGNALS, 2)


# ---------------------------------------------------------------------------
# D. Truncated / corrupted signature bytes (fail closed, never crash)
# ---------------------------------------------------------------------------

class TestTruncatedSigs(unittest.TestCase):

    def test_intent_sig_truncated(self):
        intent = _mk_intent()
        raw = base64.b64decode(intent["signature"])
        intent["signature"] = base64.b64encode(raw[:-1]).decode("ascii")
        res = _run([intent], registry=_registry())
        self.assertTrue(_refused(res, "invalid or missing signature"),
                        res["reasons"])

    def test_intent_sig_byte_flipped(self):
        intent = _mk_intent()
        raw = bytearray(base64.b64decode(intent["signature"]))
        raw[0] ^= 0xFF
        intent["signature"] = base64.b64encode(bytes(raw)).decode("ascii")
        res = _run([intent], registry=_registry())
        self.assertTrue(_refused(res, "invalid or missing signature"),
                        res["reasons"])

    def test_intent_sig_field_removed(self):
        intent = _mk_intent()
        del intent["signature"]
        res = _run([intent], registry=_registry())
        self.assertTrue(_refused(res, "invalid or missing signature"),
                        res["reasons"])

    def test_signal_sig_truncated_not_bound(self):
        sigs = _mk_signals()
        raw = base64.b64decode(sigs[0]["signature"])
        sigs[0]["signature"] = base64.b64encode(raw[:-1]).decode("ascii")
        res = _run([_mk_intent(signals=sigs)], registry=_registry())
        self.assertTrue(_refused(res, "not bound to a registered verifier key"),
                        res["reasons"])

    def test_cancellation_forged_does_not_veto(self):
        forged = SI.sign_cancellation(_priv("attacker"), intent_id="i1",
                                      reason="stop", cancelled_at=NOW)
        res = _run([_mk_intent()], registry=_registry(), cancels=[forged])
        self.assertEqual(res["action"], "EXECUTE", res["reasons"])
        self.assertTrue(any("do not veto" in r for r in res["reasons"]),
                        res["reasons"])

    def test_signed_cancellation_vetoes(self):
        cancel = SI.sign_cancellation(_priv("operator"), intent_id="i1",
                                      reason="stop", cancelled_at=NOW)
        res = _run([_mk_intent()], registry=_registry(), cancels=[cancel])
        self.assertTrue(
            _refused(res, "owner cancellation recorded before execution"),
            res["reasons"])

    def test_binding_sig_truncated_false(self):
        pub, sig = _binding_setup()
        self.assertFalse(SB.verify(pub, sig[:-1], suite_id="adv-suite",
                                   era=7, payload=b"adv-payload"))

    def test_binding_wrong_context_false(self):
        pub, sig = _binding_setup()
        for kw in (dict(suite_id="other-suite", era=7, payload=b"adv-payload"),
                   dict(suite_id="adv-suite", era=8, payload=b"adv-payload"),
                   dict(suite_id="adv-suite", era=7, payload=b"other")):
            with self.subTest(kw=kw):
                self.assertFalse(SB.verify(pub, sig, **kw))

    def test_binding_wrong_key_type_false(self):
        _, sig = _binding_setup()
        for bad_key in (_priv("operator"), b"junk", None, 32):
            with self.subTest(key=type(bad_key).__name__):
                self.assertFalse(SB.verify(bad_key, sig, suite_id="adv-suite",
                                           era=7, payload=b"adv-payload"))

    def test_context_string_forgery_refused(self):
        for bad_suite in ("a|b", "", "a" * 65, "-lead", "era=1"):
            with self.subTest(suite=bad_suite):
                with self.assertRaises(ValueError):
                    SB.context_string(suite_id=bad_suite, era=7)
        for bad_era in (-1, True, "3", None, 1.5):
            with self.subTest(era=bad_era):
                with self.assertRaises(ValueError):
                    SB.context_string(suite_id="adv-suite", era=bad_era)


# ---------------------------------------------------------------------------
# E. Replay, clock and cap attacks
# ---------------------------------------------------------------------------

class TestReplayAndClock(unittest.TestCase):

    def test_tampered_era_after_signing(self):
        intent = _mk_intent()
        intent["era"] = 8  # body mutated post-signature
        res = _run([intent], registry=_registry())
        self.assertTrue(_refused(res, "invalid or missing signature"),
                        res["reasons"])

    def test_tampered_ledger_after_signing(self):
        intent = _mk_intent()
        intent["ledger_id"] = "ledger-beta"
        res = _run([intent], registry=_registry())
        self.assertTrue(_refused(res, "invalid or missing signature"),
                        res["reasons"])

    def test_tampered_created_at_after_signing(self):
        intent = _mk_intent()
        intent["created_at"] = "2020-01-01T00:00:00+00:00"
        res = _run([intent], registry=_registry())
        self.assertTrue(_refused(res, "invalid or missing signature"),
                        res["reasons"])

    def test_clock_rollback_suspended(self):
        res = _run([_mk_intent(created="2026-12-31T00:00:00+00:00")],
                   registry=_registry())
        self.assertTrue(_refused(res, "clock went backwards"), res["reasons"])

    def test_grace_window_open(self):
        res = _run([_mk_intent(created="2026-12-04T00:00:00+00:00", grace=7)],
                   registry=_registry())
        self.assertTrue(_refused(res, "grace window still open"), res["reasons"])

    def test_cap_type_poison(self):
        for bad_cap in (True, -1, "1", None, 1.5):
            with self.subTest(cap=bad_cap):
                with self.assertRaises(ValueError) as c:
                    _run([_mk_intent()], registry=_registry(), cap=bad_cap)
                self.assertIn("non-negative int", str(c.exception))

    def test_cap_zero_refuses(self):
        res = _run([_mk_intent()], registry=_registry(), cap=0)
        self.assertTrue(_refused(res, "activation cap: at most 0 era(s)"),
                        res["reasons"])

    def test_cap_order_independent(self):
        early = _mk_intent(intent_id="i-early", era=7,
                           created="2026-12-01T00:00:00+00:00")
        late = _mk_intent(intent_id="i-late", era=8,
                          created="2026-12-02T00:00:00+00:00")
        r1 = _run([early, late], registry=_registry())
        r2 = _run([late, early], registry=_registry())
        self.assertEqual(r1["action"], "EXECUTE")
        self.assertEqual(r1["era"], 7)  # earliest created wins, not input order
        self.assertEqual(
            (r1["action"], r1["era"], r1["eras"], r1["executed_count"]),
            (r2["action"], r2["era"], r2["eras"], r2["executed_count"]))

    def test_evaluate_does_not_mutate_inputs(self):
        intents = [_mk_intent()]
        cancels = [SI.sign_cancellation(_priv("operator"), intent_id="i1",
                                        reason="stop", cancelled_at=NOW)]
        snap_i, snap_c = copy.deepcopy(intents), copy.deepcopy(cancels)
        _run(intents, registry=_registry(), cancels=cancels)
        self.assertEqual(intents, snap_i)
        self.assertEqual(cancels, snap_c)


# ---------------------------------------------------------------------------
# F. I10 gate: refuse rather than degrade (negative side demonstrated live)
# ---------------------------------------------------------------------------

class TestI10Gate(unittest.TestCase):

    def test_gate_refuses_without_mldsa(self):
        orig = SB._mldsa
        SB._mldsa = None
        try:
            with self.assertRaises(RuntimeError) as c1:
                SB.new_pqc_key()
            self.assertIn("refusing rather", str(c1.exception))
            with self.assertRaises(RuntimeError) as c2:
                SB.pqc_key_from_seed(b"\x00" * 32)
            self.assertIn("I10", str(c2.exception))
        finally:
            SB._mldsa = orig

    def test_seed_length_gate(self):
        for bad in (b"\x00" * 31, b"\x00" * 33, "not-bytes", None, 32, 3.5):
            with self.subTest(seed=type(bad).__name__):
                if SB._mldsa is None:
                    with self.assertRaises(RuntimeError):
                        SB.pqc_key_from_seed(bad)
                else:
                    with self.assertRaises(ValueError):
                        SB.pqc_key_from_seed(bad)


# ---------------------------------------------------------------------------
# G. Public surface: no bypass entry points, no inverse ratchet
# ---------------------------------------------------------------------------

class TestSurface(unittest.TestCase):

    def test_shred_intent_surface_has_no_bypass(self):
        expected = {"Ed25519PrivateKey", "Ed25519PublicKey", "FAIL_VERDICT",
                    "GRACE_DAYS_DEFAULT", "MAX_GRACE_DAYS", "QUORUM_MIN_SIGNALS",
                    "annotations", "base64", "datetime", "evaluate", "json",
                    "sandbox_keypair", "sign_cancellation", "sign_intent",
                    "sign_signal", "timedelta", "timezone",
                    "verify_cancellation", "verify_intent", "verify_signal"}
        self.assertEqual({n for n in dir(SI) if not n.startswith("_")},
                         expected)

    def test_sign_binding_surface(self):
        expected = {"Ed25519PrivateKey", "HYBRID_PQC_AVAILABLE",
                    "HsmSigningHalf", "SignatureBundle", "SoftwareSigningHalf",
                    "annotations", "bundle_for", "bundle_from_halves",
                    "context_string", "hashlib", "is_signing_half", "new_key",
                    "new_pqc_key", "pqc_key_from_seed", "re", "sign", "verify"}
        self.assertEqual({n for n in dir(SB) if not n.startswith("_")},
                         expected)

    def test_era_kdf_exports_no_inverse(self):
        names = " ".join(n.lower() for n in dir(EK) if not n.startswith("_"))
        for frag in ("inverse", "unratchet", "reverse", "recover", "decrypt",
                     "unwrap", "back"):
            self.assertNotIn(frag, names)


# ---------------------------------------------------------------------------
# H. Negative controls (Rule 5) + positive controls (corpus has teeth both ways)
# ---------------------------------------------------------------------------

class TestNegativeControls(unittest.TestCase):
    """A corpus with no tamper-evidence test is not tamper-evident."""

    def test_tampered_frozen_pubkey_literal_is_caught(self):
        derived = _pub("operator").public_bytes_raw().hex()
        self.assertTrue(_matches(PUBS["operator"], derived))
        tampered = ("00" if PUBS["operator"][:2] != "00" else "01") \
            + PUBS["operator"][2:]
        self.assertFalse(_matches(tampered, derived))

    def test_tampered_expected_refusal_is_caught(self):
        res = _run([_mk_intent()], registry=None)
        self.assertTrue(_expect_refusal(res, "no verifier_registry configured"))
        self.assertFalse(
            _expect_refusal(res, "QUORUM_SPOOF_TAMPERED_FRAGMENT"))

    def test_frozen_kdf_literals_match(self):
        secret = bytes.fromhex(KDF_SECRET)
        hab = hashlib.sha256(b"adv-habitat-v1").digest()
        ct = hashlib.sha256(b"adv-ct-v1").digest()
        k7 = EK.derive_era_key(secret, suite_id="adv-suite", era=7,
                               habitat_digest=hab, mlkem_ct_digest=ct,
                               purpose="era")
        self.assertEqual(k7.hex(), KDF_ERA7)
        self.assertEqual(EK.ratchet_step(k7, 8).hex(), KDF_RATCHET8)
        k7b = EK.derive_era_key(secret, suite_id="adv-suite", era=7,
                                habitat_digest=hab, mlkem_ct_digest=ct,
                                purpose="era")
        self.assertEqual(k7, k7b)  # determinism probed before relying on it

    def test_frozen_seed_pubkeys_match(self):
        for name in SEEDS:
            with self.subTest(name=name):
                self.assertEqual(_pub(name).public_bytes_raw().hex(),
                                 PUBS[name])


class TestPositiveControls(unittest.TestCase):

    def test_valid_intent_executes(self):
        res = _run([_mk_intent()], registry=_registry())
        self.assertEqual(res["action"], "EXECUTE", res["reasons"])
        self.assertEqual(res["era"], 7)
        self.assertEqual(res["executed_count"], 1)

    def test_binding_accepts_correct_context(self):
        pub, sig = _binding_setup()
        self.assertTrue(SB.verify(pub, sig, suite_id="adv-suite", era=7,
                                  payload=b"adv-payload"))

    def test_context_string_literal_frozen(self):
        self.assertEqual(
            SB.context_string(suite_id="adv-suite", era=7), CONTEXT_LITERAL)

    def test_ed25519_signing_is_deterministic(self):
        key = _priv("operator")
        msg = b"adv-frozen-probe"
        self.assertEqual(key.sign(msg), key.sign(msg))

    def test_signed_cancellation_blocks_and_unsigned_does_not(self):
        signed = SI.sign_cancellation(_priv("operator"), intent_id="i1",
                                      reason="stop", cancelled_at=NOW)
        self.assertTrue(SI.verify_cancellation(signed, _pub("operator")))
        forged = SI.sign_cancellation(_priv("attacker"), intent_id="i1",
                                      reason="stop", cancelled_at=NOW)
        self.assertFalse(SI.verify_cancellation(forged, _pub("operator")))


if __name__ == "__main__":
    unittest.main(verbosity=2)
