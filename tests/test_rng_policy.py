# SPDX-License-Identifier: Apache-2.0
"""test_rng_policy.py — P6/E11 conformance: failed-RNG case + no-degradation.

Charter v0.2 P6: "RNG failure refuses rather than degrading. Conformance
includes a failed-RNG case."
"""

import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding, PublicFormat,
)

import rng_policy as RP


def _raw(pub) -> bytes:
    return pub.public_bytes(Encoding.Raw, PublicFormat.Raw)


class TestFailedRNGRefuses(unittest.TestCase):
    def test_failed_rng_is_refused_not_degraded(self):
        """The mandated failed-RNG case: a generator that raises must
        produce a refusal, and NO key of any kind may come out."""
        def broken_generator():
            raise OSError("simulated CSPRNG failure (ENTROPY error)")
        with self.assertRaises(RP.RNGFailureRefused):
            RP.generate(broken_generator)

    def test_refusal_carries_no_key_material(self):
        """Degradation would mean handing back a fallback key; the refusal
        path must not produce or expose one."""
        def broken_generator():
            raise OSError("simulated CSPRNG failure")
        try:
            RP.generate(broken_generator)
            self.fail("expected RNGFailureRefused")
        except RP.RNGFailureRefused:
            pass  # refusal only — no key object exists on this path

    def test_any_exception_kind_is_refused(self):
        """Not just OSError: every Exception subclass from the library
        boundary becomes a refusal (fail closed), never a crash-with-key
        or a silent weaker path. (KeyboardInterrupt/SystemExit are
        BaseException, deliberately NOT swallowed: user intent passes
        through untouched.)"""
        for exc in (RuntimeError("rng"), ValueError("seed too short"),
                    MemoryError("oom")):
            def broken(_e=exc):
                raise _e
            with self.assertRaises(RP.RNGFailureRefused):
                RP.generate(broken)

    def test_base_exception_passes_through(self):
        """Ctrl-C style interrupts are not RNG failures and must not be
        converted into refusals — they propagate unchanged."""
        def broken():
            raise KeyboardInterrupt
        with self.assertRaises(KeyboardInterrupt):
            RP.generate(broken)

    def test_healthy_generation_still_works(self):
        """The refusal path must not break normal operation: the library's
        own generator, called through the policy, yields real, distinct,
        non-deterministic keys."""
        k1 = RP.generate(Ed25519PrivateKey.generate)
        k2 = RP.generate(Ed25519PrivateKey.generate)
        self.assertNotEqual(_raw(k1.public_key()), _raw(k2.public_key()))

    def test_no_seed_or_time_path_exists(self):
        """P6: keys never come from time, pid or a caller-supplied seed.
        The policy module exposes no seeding API at all — only `generate`
        and the refusal exception."""
        self.assertEqual(sorted(n for n in dir(RP) if not n.startswith("_")),
                         ["RNGFailureRefused", "generate"])


if __name__ == "__main__":
    unittest.main()
