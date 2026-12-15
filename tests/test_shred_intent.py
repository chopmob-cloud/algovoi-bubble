# SPDX-License-Identifier: Apache-2.0
"""test_shred_intent.py — executable checks for charter v0.2 invariant I9.

Every test is a negative or positive control against RT-1 (automated shred as
denial-of-service). Run under the pinned conformance toolchain (I10).

Round 3 (external review 2026-12-05): D1 — I9 signals only count against
registered verifier keys. An intent that presents signals without a
verifier_registry is refused, and a signal with no signature never binds,
even when a registry is configured.
"""

import copy
import hashlib
import json
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

import shred_intent as SI

CREATED = "2026-12-01T00:00:00Z"
PRIV, PUB = SI.sandbox_keypair()


def _now(days_after_created: float) -> str:
    dt = datetime.fromisoformat(CREATED.replace("Z", "+00:00")) + timedelta(days=days_after_created)
    return dt.isoformat().replace("+00:00", "Z")


# ------------------------------------------------------------- D1 helpers

_VSEEN: dict = {}


def _vkey(vid: str):
    """Deterministic per-verifier signing key: Ed25519 is deterministic, so
    verdicts stay reproducible across toolchains (I10)."""
    if vid not in _VSEEN:
        _VSEEN[vid] = Ed25519PrivateKey.from_private_bytes(
            hashlib.sha256(("bubble-test-verifier:" + vid).encode()).digest())
    return _VSEEN[vid]


def _signals(*verifier_ids, ledger_id="ledger-A"):
    """SIGNED signals: each carries a signature under the key registered for
    its verifier_id and names the intent's ledger (D1)."""
    out = []
    for v in verifier_ids:
        kw = {"verifier_id": v, "verdict": SI.FAIL_VERDICT,
              "observation_digest": f"sha256:{abs(hash(v)) % 10**12:012x}"}
        if ledger_id is not None:
            kw["ledger_id"] = ledger_id
        out.append(SI.sign_signal(_vkey(v), **kw))
    return out


def _unsigned(*verifier_ids):
    """Deliberately UNBOUND signals (no signature field) — the D1 regression
    controls use these."""
    return [{"verifier_id": v, "source": v, "verdict": SI.FAIL_VERDICT,
             "observation_digest": f"sha256:{abs(hash(v)) % 10**12:012x}"}
            for v in verifier_ids]


def _reg():
    """Registry of every verifier key seen by _signals() in this process."""
    return {vid: k.public_key() for vid, k in _VSEEN.items()}


def _ev(intents, cancellations, destroyed, now, pub=PUB, **kw):
    """SI.evaluate with the test registry injected unless the caller
    supplies one explicitly."""
    kw.setdefault("verifier_registry", _reg())
    return SI.evaluate(intents, cancellations, destroyed, now, pub, **kw)


def _intent(**over):
    body = dict(intent_id="intent-001", era=3, ledger_id="ledger-A",
                signals=_signals("control-plane-verify-chain", "handover-chain"),
                created_at=CREATED, grace_days=7)
    body.update(over)
    return SI.sign_intent(PRIV, **body)


class PositiveControls(unittest.TestCase):
    def test_a_valid_intent_after_grace_executes_exactly_one_era(self):
        d = _ev([_intent()], [], set(), _now(8))
        self.assertEqual(d["action"], "EXECUTE")
        self.assertEqual(d["era"], 3)
        self.assertEqual(d["executed_count"], 1)

    def test_the_same_inputs_give_the_same_verdict(self):
        for _ in range(3):
            d = _ev([_intent()], [], set(), _now(8))
            self.assertEqual(d["action"], "EXECUTE")

    def test_evaluate_never_mutates_its_inputs(self):
        intents, cancels, destroyed = [_intent()], [], set()
        snapshot = json.dumps(intents, sort_keys=True)
        _ev(intents, cancels, destroyed, _now(8))
        self.assertEqual(json.dumps(intents, sort_keys=True), snapshot)
        self.assertEqual(destroyed, set())


class QuorumControls_RTT1(unittest.TestCase):
    """RT-1: an automated destructive trigger keyed to a single integrity
    signal is a denial-of-service weapon. These are the controls that close it."""

    def test_a_single_signal_never_destroys(self):
        bad = _intent(signals=_signals("control-plane-verify-chain"))
        d = _ev([bad], [], set(), _now(8))
        self.assertEqual(d["action"], "REFUSE")
        self.assertIn("no quorum", " ".join(d["reasons"]))

    def test_two_signals_from_the_same_verifier_are_not_a_quorum(self):
        bad = _intent(signals=_signals("verifier-x", "verifier-x"))
        d = _ev([bad], [], set(), _now(8))
        self.assertEqual(d["action"], "REFUSE")
        self.assertIn("no quorum", " ".join(d["reasons"]))

    def test_a_malformed_signal_is_refused(self):
        bad = _intent(signals=[{"verifier_id": "v1", "verdict": "LEDGER_FAIL"},
                               {"verifier_id": "v2"}])
        d = _ev([bad], [], set(), _now(8))
        self.assertEqual(d["action"], "REFUSE")
        self.assertIn("malformed", " ".join(d["reasons"]))

    def test_a_passing_verdict_is_not_a_signal(self):
        sigs = _signals("v1", "v2")
        sigs[0]["verdict"] = "OK"
        d = _ev([_intent(signals=sigs)], [], set(), _now(8))
        self.assertEqual(d["action"], "REFUSE")


class SignatureControls(unittest.TestCase):
    def test_an_unsigned_intent_is_refused(self):
        unsigned = _intent()
        unsigned.pop("signature")
        d = SI.evaluate([unsigned], [], set(), _now(8), PUB)
        self.assertEqual(d["action"], "REFUSE")
        self.assertIn("signature", " ".join(d["reasons"]))

    def test_a_tampered_intent_is_refused(self):
        tampered = _intent()
        tampered["era"] = 99  # signature no longer covers this
        d = SI.evaluate([tampered], [], set(), _now(8), PUB)
        self.assertEqual(d["action"], "REFUSE")
        self.assertIn("signature", " ".join(d["reasons"]))

    def test_an_intent_signed_by_the_wrong_key_is_refused(self):
        other = Ed25519PrivateKey.from_private_bytes(
            hashlib.sha256(b"rogue").digest())
        rogue = SI.sign_intent(other, intent_id="intent-002", era=3,
                               ledger_id="ledger-A",
                               signals=_signals("v1", "v2"),
                               created_at=CREATED)
        d = SI.evaluate([rogue], [], set(), _now(8), PUB)
        self.assertEqual(d["action"], "REFUSE")


class GraceAndCancelControls(unittest.TestCase):
    def test_execution_before_the_grace_window_is_refused(self):
        d = _ev([_intent()], [], set(), _now(6))
        self.assertEqual(d["action"], "REFUSE")
        self.assertIn("grace window", " ".join(d["reasons"]))

    def test_a_signed_cancellation_blocks_execution(self):
        c = SI.sign_cancellation(PRIV, intent_id="intent-001",
                                 reason="owner review", cancelled_at=_now(3))
        d = _ev([_intent()], [c], set(), _now(8))
        self.assertEqual(d["action"], "REFUSE")
        self.assertIn("cancellation", " ".join(d["reasons"]))

    def test_an_unsigned_cancellation_does_not_veto(self):
        junk = {"intent_id": "intent-001", "reason": "stop", "cancelled_at": _now(3)}
        d = _ev([_intent()], [junk], set(), _now(8))
        self.assertEqual(d["action"], "EXECUTE")
        self.assertTrue(any("unsigned" in r for r in d["reasons"]))

    def test_a_backwards_clock_suspends_the_trigger(self):
        d = _ev([_intent()], [], set(), _now(-2))
        self.assertEqual(d["action"], "REFUSE")
        self.assertIn("backwards", " ".join(d["reasons"]))


class CapControls(unittest.TestCase):
    def test_an_intent_naming_two_eras_is_refused(self):
        d = _ev([_intent(era=[3, 4])], [], set(), _now(8))
        self.assertEqual(d["action"], "REFUSE")
        self.assertIn("one era", " ".join(d["reasons"]))

    def test_an_activation_never_destroys_two_eras(self):
        second = _intent(intent_id="intent-002", era=4,
                         created_at="2026-12-01T00:00:01Z")
        d = _ev([_intent(), second], [], set(), _now(8))
        self.assertEqual(d["action"], "EXECUTE")
        self.assertEqual(d["executed_count"], 1)
        self.assertEqual(d["era"], 3)  # earliest created wins
        self.assertIn("activation cap", " ".join(d["reasons"]))

    def test_an_already_destroyed_era_is_not_destroyed_again(self):
        d = _ev([_intent()], [], {3}, _now(8))
        self.assertEqual(d["action"], "REFUSE")
        self.assertIn("already destroyed", " ".join(d["reasons"]))


class SideEffectControls(unittest.TestCase):
    def test_refusals_write_nothing_and_touch_no_inputs(self):
        before = sorted(os.listdir(tempfile.gettempdir()))
        intents = [_intent(era=[1, 2]),
                   _intent(intent_id="intent-solo",
                           signals=_signals("only-one")),
                   _intent(intent_id="intent-clock",
                           created_at="2027-01-01T00:00:00Z")]
        snapshot = copy.deepcopy(intents)
        for _ in range(5):
            d = _ev(intents, [], set(), _now(8))
            self.assertEqual(d["action"], "REFUSE")
        self.assertEqual(intents, snapshot)
        self.assertEqual(sorted(os.listdir(tempfile.gettempdir())), before)


class LedgerBindingControls(unittest.TestCase):
    """Stage 3 regression: quorum signals must name the SAME ledger."""

    def test_signals_naming_a_different_ledger_are_refused(self):
        sigs = (_signals("v1", ledger_id="ledger-B")
                + _signals("v2", ledger_id="ledger-A"))
        d = _ev([_intent(signals=sigs)], [], set(), _now(8))
        self.assertEqual(d["action"], "REFUSE")
        self.assertIn("disagree on the ledger", " ".join(d["reasons"]))

    def test_signals_naming_the_intent_ledger_still_execute(self):
        sigs = _signals("v1", ledger_id="ledger-A") + _signals("v2")
        d = _ev([_intent(signals=sigs)], [], set(), _now(8))
        self.assertEqual(d["action"], "EXECUTE")

    def test_an_intent_without_a_ledger_is_refused(self):
        d = _ev([_intent(ledger_id="")], [], set(), _now(8))
        self.assertEqual(d["action"], "REFUSE")
        self.assertIn("names no ledger", " ".join(d["reasons"]))


class KeyBoundIdentityControls(unittest.TestCase):
    """Mandated change 2 (external review 2026-12-05): verifier identity
    must be cryptographically bound to the signing key, not a self-declared
    label. One key must never be able to pose as two verifiers."""

    def setUp(self):
        def kp(seed):
            p = Ed25519PrivateKey.from_private_bytes(
                hashlib.sha256(seed).digest())
            return p, p.public_key()

        self.privA, self.pubA = kp(b"verifier-alpha")
        self.privB, self.pubB = kp(b"verifier-beta")
        self.registry = {"v-alpha": self.pubA, "v-beta": self.pubB}

    def _sig(self, priv, vid, ledger="ledger-A", digest="sha256:abc"):
        return SI.sign_signal(priv, verifier_id=vid, ledger_id=ledger,
                              observation_digest=digest)

    def test_two_labels_under_one_key_are_not_a_quorum(self):
        sigs = [self._sig(self.privA, "v-alpha"), self._sig(self.privA, "v-beta")]
        d = SI.evaluate([_intent(signals=sigs)], [], set(), _now(8), PUB,
                        verifier_registry=self.registry)
        self.assertEqual(d["action"], "REFUSE")
        self.assertIn("not bound to a registered verifier key",
                      " ".join(d["reasons"]))

    def test_distinct_registered_keys_reach_quorum(self):
        sigs = [self._sig(self.privA, "v-alpha"), self._sig(self.privB, "v-beta")]
        d = SI.evaluate([_intent(signals=sigs)], [], set(), _now(8), PUB,
                        verifier_registry=self.registry)
        self.assertEqual(d["action"], "EXECUTE")
        self.assertEqual(d["eras"], [3])

    def test_a_forged_signature_is_not_bound(self):
        sigs = [self._sig(self.privA, "v-alpha"), self._sig(self.privB, "v-beta")]
        sigs[1]["signature"] = sigs[0]["signature"]  # wrong key for v-beta
        d = SI.evaluate([_intent(signals=sigs)], [], set(), _now(8), PUB,
                        verifier_registry=self.registry)
        self.assertEqual(d["action"], "REFUSE")
        self.assertIn("not bound", " ".join(d["reasons"]))

    def test_an_unregistered_verifier_is_not_bound(self):
        sigs = [self._sig(self.privA, "v-alpha"),
                SI.sign_signal(self.privB, verifier_id="v-gamma",
                               ledger_id="ledger-A",
                               observation_digest="sha256:g")]
        d = SI.evaluate([_intent(signals=sigs)], [], set(), _now(8), PUB,
                        verifier_registry=self.registry)
        self.assertEqual(d["action"], "REFUSE")

    def test_registry_mode_requires_every_signal_to_name_the_ledger(self):
        sigs = [self._sig(self.privA, "v-alpha"),
                SI.sign_signal(self.privB, verifier_id="v-beta",
                               observation_digest="sha256:b")]  # no ledger_id
        d = SI.evaluate([_intent(signals=sigs)], [], set(), _now(8), PUB,
                        verifier_registry=self.registry)
        self.assertEqual(d["action"], "REFUSE")
        self.assertIn("do not name the intent's ledger",
                      " ".join(d["reasons"]))

    def test_signed_signals_without_a_registry_are_refused(self):
        sigs = [self._sig(self.privA, "v-alpha"), self._sig(self.privB, "v-beta")]
        d = SI.evaluate([_intent(signals=sigs)], [], set(), _now(8), PUB)
        self.assertEqual(d["action"], "REFUSE")
        self.assertIn("no verifier_registry configured",
                      " ".join(d["reasons"]))

    def test_tampering_with_a_bound_signal_breaks_the_binding(self):
        sigs = [self._sig(self.privA, "v-alpha"), self._sig(self.privB, "v-beta")]
        sigs[0]["observation_digest"] = "sha256:tampered"
        d = SI.evaluate([_intent(signals=sigs)], [], set(), _now(8), PUB,
                        verifier_registry=self.registry)
        self.assertEqual(d["action"], "REFUSE")


class ParameterEnforcementControls(unittest.TestCase):
    """Mandated change 3 (external review 2026-12-05): the shred parameters
    must actually be enforced — cap=0 executes nothing, era=True is refused,
    grace_days is validated instead of crashing or bypassing the window."""

    def test_max_eras_zero_executes_nothing(self):
        d = _ev([_intent()], [], set(), _now(8),
                max_eras_per_activation=0)
        self.assertEqual(d["action"], "REFUSE")
        self.assertEqual(d["executed_count"], 0)
        self.assertIsNone(d["era"])

    def test_max_eras_two_executes_at_most_two(self):
        second = _intent(intent_id="intent-002", era=4,
                         created_at="2026-12-01T00:00:01Z")
        d = _ev([_intent(), second], [], set(), _now(8),
                max_eras_per_activation=2)
        self.assertEqual(d["action"], "EXECUTE")
        self.assertEqual(d["executed_count"], 2)
        self.assertEqual(sorted(d["eras"]), [3, 4])

    def test_bad_max_eras_values_raise(self):
        for bad in (True, False, "1", 1.5, None, -1):
            with self.assertRaises(ValueError):
                _ev([_intent()], [], set(), _now(8),
                    max_eras_per_activation=bad)

    def test_era_true_is_refused(self):
        d = _ev([_intent(era=True)], [], set(), _now(8))
        self.assertEqual(d["action"], "REFUSE")
        self.assertIn("positive integer", " ".join(d["reasons"]))

    def test_era_string_is_refused(self):
        d = _ev([_intent(era="3")], [], set(), _now(8))
        self.assertEqual(d["action"], "REFUSE")

    def test_string_grace_days_is_refused_not_crashed(self):
        d = _ev([_intent(grace_days="7")], [], set(), _now(8))
        self.assertEqual(d["action"], "REFUSE")
        self.assertIn("grace_days", " ".join(d["reasons"]))

    def test_negative_grace_days_is_refused(self):
        d = _ev([_intent(grace_days=-5)], [], set(), _now(8))
        self.assertEqual(d["action"], "REFUSE")

    def test_huge_grace_days_is_refused_not_overflow(self):
        d = _ev([_intent(grace_days=10**9)], [], set(), _now(8))
        self.assertEqual(d["action"], "REFUSE")

    def test_zero_grace_days_executes_after_creation(self):
        d = _ev([_intent(grace_days=0)], [], set(), _now(0.5))
        self.assertEqual(d["action"], "EXECUTE")

    def test_malformed_created_at_is_refused_not_crashed(self):
        d = _ev([_intent(created_at="not-a-timestamp")], [], set(),
                _now(8))
        self.assertEqual(d["action"], "REFUSE")
        self.assertIn("created_at", " ".join(d["reasons"]))

    def test_tie_break_is_deterministic_not_input_order(self):
        a = _intent(intent_id="b-intent", era=7, created_at=CREATED)
        b = _intent(intent_id="a-intent", era=9, created_at=CREATED)
        d1 = _ev([a, b], [], set(), _now(8))
        d2 = _ev([b, a], [], set(), _now(8))
        self.assertEqual(d1["era"], 9)  # a-intent sorts before b-intent
        self.assertEqual(d1["era"], d2["era"])


class UnsignedSignalBypassControls(unittest.TestCase):
    """D1 (external review 2026-12-05): an all-unsigned signal set must not
    bypass key binding. Signals presented without a registry are refused,
    and unsigned signals never bind even when a registry is configured."""

    def test_unsigned_signals_without_registry_are_refused(self):
        sigs = _unsigned("v1", "v2")
        d = SI.evaluate([_intent(signals=sigs)], [], set(), _now(8), PUB)
        self.assertEqual(d["action"], "REFUSE")
        self.assertIn("no verifier_registry configured",
                      " ".join(d["reasons"]))

    def test_unsigned_signals_with_registry_are_not_bound(self):
        sigs = _unsigned("v1", "v2")
        d = _ev([_intent(signals=sigs)], [], set(), _now(8))
        self.assertEqual(d["action"], "REFUSE")
        self.assertIn("not bound to a registered verifier key",
                      " ".join(d["reasons"]))

    def test_mixed_signed_unsigned_set_is_refused(self):
        sigs = _signals("v1") + _unsigned("v2")
        d = _ev([_intent(signals=sigs)], [], set(), _now(8))
        self.assertEqual(d["action"], "REFUSE")
        self.assertIn("not bound", " ".join(d["reasons"]))

    def test_signed_registered_signals_still_execute(self):
        d = _ev([_intent()], [], set(), _now(8))
        self.assertEqual(d["action"], "EXECUTE")


class ReviewConfirmations(unittest.TestCase):
    """One-line confirmations for D3/D4/D5 (external review 2026-12-05):
    each pins already-closed behaviour with a regression test."""

    def test_d3_bool_grace_days_is_refused(self):
        # D3 confirmed: grace_days=True is a bool, not an int — refused.
        d = _ev([_intent(grace_days=True)], [], set(), _now(8))
        self.assertEqual(d["action"], "REFUSE")
        self.assertIn("grace_days", " ".join(d["reasons"]))

    def test_d4_cap_is_per_invocation_not_shared_state(self):
        # D4 confirmed: evaluate() is stateless — every activation enforces
        # its own cap; the multiplication is the caller's to bound.
        for _ in range(3):
            d = _ev([_intent()], [], set(), _now(8),
                    max_eras_per_activation=1)
            self.assertEqual(d["action"], "EXECUTE")
            self.assertEqual(d["executed_count"], 1)

    def test_d5_mixed_awareness_created_at_sorts_deterministically(self):
        # D5 confirmed: naive timestamps are normalised to UTC, so mixing
        # awareness never crashes and never reorders the winner.
        late = _intent(intent_id="b-late", era=7,
                       created_at="2026-12-02T00:00:00+02:00")  # 22:00Z Dec 1
        early = _intent(intent_id="a-early", era=9,
                        created_at="2026-12-01T00:00:00")  # naive -> UTC
        d1 = _ev([late, early], [], set(), _now(8))
        d2 = _ev([early, late], [], set(), _now(8))
        self.assertEqual(d1["action"], "EXECUTE")
        self.assertEqual(d1["era"], 9)  # earliest created wins, both orders
        self.assertEqual(d2["era"], 9)


class VerdictLiteralControls(unittest.TestCase):
    """M04-kill: the FAIL_VERDICT constant must be the literal string
    'LEDGER_FAIL', and a quorum built with that literal must execute.

    Under M04 (FAIL_VERDICT → 'LEDGER_OK'), the constant pin fails
    immediately. Under a hypothetical variant that only flips _signal_ok's
    comparison, the activation test refutes it too: signals carry the
    hardcoded string "LEDGER_FAIL" so the mutated check
    ('LEDGER_FAIL' == 'LEDGER_OK') → False → no quorum → REFUSE.
    """

    def test_fail_verdict_constant_is_the_literal_LEDGER_FAIL(self):
        # Pins the constant's value. M04 flips it to 'LEDGER_OK', so
        # assertEqual('LEDGER_OK', 'LEDGER_FAIL') fails → mutation killed.
        self.assertEqual(SI.FAIL_VERDICT, "LEDGER_FAIL")

    def test_activation_requires_literal_LEDGER_FAIL_verdict(self):
        # Builds signals with the hardcoded string, NOT SI.FAIL_VERDICT.
        # M04: _signal_ok() checks sig['verdict'] == 'LEDGER_OK', our signals
        # carry 'LEDGER_FAIL' → no quorum → REFUSE → assertion fails → killed.
        priv_v1 = Ed25519PrivateKey.from_private_bytes(
            hashlib.sha256(b"m04-kill-v1").digest())
        priv_v2 = Ed25519PrivateKey.from_private_bytes(
            hashlib.sha256(b"m04-kill-v2").digest())
        reg = {"m04-v1": priv_v1.public_key(), "m04-v2": priv_v2.public_key()}
        s1 = SI.sign_signal(priv_v1, verifier_id="m04-v1",
                            verdict="LEDGER_FAIL",
                            observation_digest="sha256:m04v1obs",
                            ledger_id="ledger-m04")
        s2 = SI.sign_signal(priv_v2, verifier_id="m04-v2",
                            verdict="LEDGER_FAIL",
                            observation_digest="sha256:m04v2obs",
                            ledger_id="ledger-m04")
        intent = SI.sign_intent(PRIV, intent_id="m04-literal-intent",
                                era=5, ledger_id="ledger-m04",
                                signals=[s1, s2],
                                created_at=CREATED)
        d = SI.evaluate([intent], [], set(), _now(8), PUB,
                        verifier_registry=reg)
        self.assertEqual(d["action"], "EXECUTE")


if __name__ == "__main__":
    unittest.main(verbosity=2)
