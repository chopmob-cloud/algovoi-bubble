# SPDX-License-Identifier: Apache-2.0
"""test_sweeps.py — B3/TE: exhaustive bounded sweeps over the era-KDF and
grace-window contracts (charter I6 runtime budget, D2 era ceiling, D1/D2
review fixes). Deterministic: no os.urandom, no clock, no dict-ordering
dependence. Every bound named in the charter is swept end-to-end, never
sampled:
  * era 0..1024 inclusive — full-range determinism, adjacent-era distinctness,
    and a 5-field binding-flip matrix (flipping any ONE bound field MUST
    change the key);
  * era boundaries -1 / 1025 / bool / str / float / None / list -> exact
    ValueError/TypeError contract;
  * MAX_FIELD_LEN 65536 — exactly-max accepts, max+1 refuses with the published
    message, non-str/bytes-like types refuse;
  * grace_days 0..365 inclusive — every in-range int EXECUTEs (positive
    control); out-of-range and wrong-typed values refuse with the exact
    published string;
  * grace-window timing boundaries (elapsed / still-open / clock-backwards).
Runtime is MEASURED against the I6 budget (15 s), never assumed.
Sandbox reference model only; no live wiring.
"""

import hashlib
import time
import unittest

import era_kdf as EK
import shred_intent as SI

MAX_ERA = EK.MAX_ERA
MAX_FIELD_LEN = EK.MAX_FIELD_LEN
BUDGET_S = 15.0  # I6 budget: measured at run time, never assumed

SECRET = hashlib.sha256(b"te-sweep-secret-v1").digest()
SUITE = "te-suite"
HABITAT = hashlib.sha256(b"te-habitat-v1").digest()
CT = hashlib.sha256(b"te-ct-digest-v1").digest()
PURPOSE = "era"


def _derive(era, suite_id=SUITE, habitat_digest=HABITAT,
            mlkem_ct_digest=CT, purpose=PURPOSE, secret=SECRET):
    return EK.derive_era_key(
        secret, suite_id=suite_id, era=era,
        habitat_digest=habitat_digest, mlkem_ct_digest=mlkem_ct_digest,
        purpose=purpose)


def _flip1(b):
    out = bytearray(b)
    out[0] ^= 0xFF
    return bytes(out)


def _assert_differs(a, b, what):
    """Rule-5 control primitive: raises when two values are EQUAL."""
    if a == b:
        raise AssertionError("tamper/binding NOT caught: %s values are equal" % what)


class TestEraSweep(unittest.TestCase):
    def test_full_range_determinism_and_distinctness(self):
        t0 = time.monotonic()
        prev = None
        for era in range(0, MAX_ERA + 1):
            k = _derive(era)
            self.assertEqual(len(k), 32)
            self.assertEqual(k, _derive(era),
                             "era %d not deterministic" % era)
            if prev is not None:
                self.assertNotEqual(k, prev,
                                    "adjacent eras %d/%d collide" % (era - 1, era))
            prev = k
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, BUDGET_S,
                        "era sweep exceeded I6 budget: %.3f s" % elapsed)
        print("TE era sweep 0..%d: %.3f s (budget %.1f s)"
              % (MAX_ERA, elapsed, BUDGET_S))

    def test_field_flip_binding_matrix(self):
        t0 = time.monotonic()
        flips = {
            "suite_id": SUITE + "x",
            "habitat_digest": _flip1(HABITAT),
            "mlkem_ct_digest": _flip1(CT),
            "purpose": PURPOSE + "!",
        }
        for era in range(0, MAX_ERA + 1):
            base = _derive(era)
            for name in ("suite_id", "habitat_digest", "mlkem_ct_digest",
                         "purpose"):
                self.assertNotEqual(
                    _derive(era, **{name: flips[name]}), base,
                    "field %s flip did not change key at era %d" % (name, era))
            other = era + 1 if era < MAX_ERA else era - 1
            self.assertNotEqual(_derive(other), base,
                                "era flip %d<->%d did not change key" % (era, other))
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, BUDGET_S)
        print("TE flip matrix 0..%d x 5 fields: %.3f s" % (MAX_ERA, elapsed))

    def test_era_boundaries(self):
        self.assertEqual(len(_derive(0)), 32)
        self.assertEqual(len(_derive(MAX_ERA)), 32)
        for bad in (-1, MAX_ERA + 1, -(2 ** 31)):
            with self.assertRaises(ValueError):
                _derive(bad)
        for bad in (True, False, "3", 3.0, None, [3]):
            with self.assertRaises(TypeError):
                _derive(bad)

    def test_ratchet_chain_full_range(self):
        t0 = time.monotonic()
        chain = EK.era_key_chain(SECRET, range(0, MAX_ERA + 1),
                                 suite_id=SUITE, habitat_digest=HABITAT,
                                 mlkem_ct_digest=CT, purpose=PURPOSE)
        self.assertEqual(len(chain), MAX_ERA + 1)
        keys = list(chain.values())
        self.assertEqual(len(set(keys)), MAX_ERA + 1,
                         "chain keys collide across 0..%d" % MAX_ERA)
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, BUDGET_S)
        print("TE ratchet chain 0..%d: %.3f s, %d distinct keys"
              % (MAX_ERA, elapsed, len(set(keys))))

    def test_no_inverse_api_surface(self):
        public = sorted(n for n in dir(EK) if not n.startswith("_"))
        forbidden = {"restore", "undestroy", "invert", "reverse", "unratchet",
                     "backward", "previous_key", "unwrap"}
        self.assertEqual(sorted(set(public) & forbidden), [],
                         "era_kdf exposes a backwards/inverse path: %s"
                         % sorted(set(public) & forbidden))


class TestFieldLenSweep(unittest.TestCase):
    def test_max_field_len_boundary(self):
        ok = b"a" * MAX_FIELD_LEN
        self.assertEqual(len(_derive(7, habitat_digest=ok)), 32)
        with self.assertRaises(ValueError) as ctx:
            _derive(7, habitat_digest=b"a" * (MAX_FIELD_LEN + 1))
        self.assertIn("KDF info field too large", str(ctx.exception))
        with self.assertRaises(ValueError) as ctx2:
            _derive(7, suite_id="a" * (MAX_FIELD_LEN + 1))
        self.assertIn("KDF info field too large", str(ctx2.exception))

    def test_field_type_contract(self):
        for bad in (123, 1.5, None, True, [1], {"a": 1}, object()):
            with self.assertRaises(TypeError):
                _derive(7, habitat_digest=bad)
        self.assertEqual(len(_derive(7, habitat_digest=bytearray(b"x" * 8))), 32)
        self.assertEqual(len(_derive(7, habitat_digest=memoryview(b"xy"))), 32)
        self.assertEqual(len(_derive(7, suite_id="str-field")), 32)

    def test_negative_control_tamper_caught(self):
        # Rule 5: the harness's own comparison must FAIL on a tampered value.
        k = _derive(7)
        with self.assertRaises(AssertionError):
            _assert_differs(k, k, "identity comparison")
        _assert_differs(k, _flip1(k), "1-byte flip")
        self.assertNotEqual(k, _flip1(k))


class TestGraceSweep(unittest.TestCase):
    # Fixed timestamps — no clock reads anywhere in this module.
    CREATED = "2025-01-01T00:00:00Z"
    NOW = "2026-12-05T00:00:00Z"

    def setUp(self):
        self.priv, self.pub = SI.sandbox_keypair(b"te-grace-signer")
        v1p, v1pub = SI.sandbox_keypair(b"te-verifier-1")
        v2p, v2pub = SI.sandbox_keypair(b"te-verifier-2")
        self.registry = {"v1": v1pub, "v2": v2pub}
        self.sig1 = SI.sign_signal(v1p, verifier_id="v1",
                                   ledger_id="ledger-te",
                                   observation_digest="sha256:" + "ab" * 32)
        self.sig2 = SI.sign_signal(v2p, verifier_id="v2",
                                   ledger_id="ledger-te",
                                   observation_digest="sha256:" + "ab" * 32)

    def _intent(self, grace_days, created_at=None):
        return SI.sign_intent(self.priv, intent_id="te-intent", era=3,
                              ledger_id="ledger-te",
                              signals=[self.sig1, self.sig2],
                              created_at=created_at or self.CREATED,
                              grace_days=grace_days)

    def test_grace_days_full_range_accepts(self):
        t0 = time.monotonic()
        for g in range(0, SI.MAX_GRACE_DAYS + 1):
            out = SI.evaluate([self._intent(g)], [], set(), self.NOW,
                              self.pub, verifier_registry=self.registry)
            self.assertEqual(out["action"], "EXECUTE",
                             "grace_days=%d refused: %s" % (g, out["reasons"]))
            self.assertFalse(any("grace_days" in r for r in out["reasons"]),
                             "grace_days=%d produced a grace refusal: %s"
                             % (g, out["reasons"]))
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, BUDGET_S)
        print("TE grace sweep 0..%d: %.3f s, %d EXECUTE"
              % (SI.MAX_GRACE_DAYS, elapsed, SI.MAX_GRACE_DAYS + 1))

    def test_grace_days_out_of_range_refuses(self):
        bad = [-1, SI.MAX_GRACE_DAYS + 1, True, False, "7", 7.0, None, [7]]
        for g in bad:
            out = SI.evaluate([self._intent(g)], [], set(), self.NOW,
                              self.pub, verifier_registry=self.registry)
            self.assertEqual(out["action"], "REFUSE",
                             "grace_days=%r executed" % (g,))
            self.assertTrue(
                any("grace_days must be an int in [0, 365]" in r
                    for r in out["reasons"]),
                "grace_days=%r refused with wrong reason: %s" % (g, out["reasons"]))

    def test_grace_window_timing_boundaries(self):
        # created == now, grace 0 -> elapsed (boundary: now == created+grace),
        # executes
        out = SI.evaluate([self._intent(0, created_at=self.NOW)], [], set(),
                          self.NOW, self.pub, verifier_registry=self.registry)
        self.assertEqual(out["action"], "EXECUTE")
        # created == now, grace 7 -> window still open (now < created+grace)
        out = SI.evaluate([self._intent(7, created_at=self.NOW)], [], set(),
                          self.NOW, self.pub, verifier_registry=self.registry)
        self.assertEqual(out["action"], "REFUSE")
        self.assertTrue(any("grace window still open" in r
                            for r in out["reasons"]),
                        "expected a grace-window refusal, got %s"
                        % out["reasons"])
        # created 1 s after now -> clock went backwards, suspended
        out = SI.evaluate([self._intent(0, created_at="2026-12-05T00:00:01Z")],
                          [], set(), self.NOW, self.pub,
                          verifier_registry=self.registry)
        self.assertEqual(out["action"], "REFUSE")
        self.assertTrue(any("clock went backwards" in r for r in out["reasons"]),
                        "expected a clock-backwards suspension, got %s"
                        % out["reasons"])
        # created far in the future -> also suspended, never fires early
        out = SI.evaluate([self._intent(0, created_at="2027-01-01T00:00:00Z")],
                          [], set(), self.NOW, self.pub,
                          verifier_registry=self.registry)
        self.assertEqual(out["action"], "REFUSE")
        self.assertTrue(any("clock went backwards" in r for r in out["reasons"]))


if __name__ == "__main__":
    unittest.main()
