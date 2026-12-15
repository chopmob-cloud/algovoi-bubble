# SPDX-License-Identifier: Apache-2.0
"""test_falcon_agility.py — side project B: Falcon-512 agility contract.

ADAPTIVE, never skipping: every test asserts the behaviour that applies on
THIS surface. Where liboqs+Falcon-512 is reachable, the real round-trip is
asserted; where it is absent, the I10 refusal is asserted. A surface with
no liboqs must refuse (PrimitiveUnavailable) — it must never OK-on-absence
and never degrade to a stand-in family.

Sandbox reference model only; no live wiring.
"""

import time
import unittest

import falcon_agility as FA


class TestFalconContract(unittest.TestCase):
    def test_bind_or_refuse(self):
        """The gate's negative side is part of the deliverable (I10)."""
        if FA.falcon_enabled():
            p = FA.FalconProvider()
            self.assertEqual(p.scheme_name(), "Falcon-512")
            self.assertGreater(len(p.public_key_bytes()), 0)
        else:
            with self.assertRaises(FA.PrimitiveUnavailable) as ctx:
                FA.FalconProvider()
            self.assertIn("I10", str(ctx.exception))
            self.assertIn("refusing rather than degrading", str(ctx.exception))

    def test_roundtrip_when_available(self):
        if not FA.falcon_enabled():
            with self.assertRaises(FA.PrimitiveUnavailable):
                FA.FalconProvider()
            return
        p = FA.FalconProvider()
        msg = b"bubble-falcon-agility-roundtrip-v1"
        sig = p.sign(msg)
        self.assertIsInstance(sig, (bytes, bytearray))
        self.assertGreater(len(sig), 0)
        self.assertTrue(p.verify(sig, msg))
        # tamper-evidence: flipped signature byte must fail closed
        bad = bytearray(sig)
        bad[0] ^= 0x01
        self.assertFalse(p.verify(bytes(bad), msg))
        # wrong message must fail
        self.assertFalse(p.verify(sig, msg + b"x"))

    def test_verify_fail_closed(self):
        """Bad signature, bad type, garbage bytes: False, never a crash."""
        if not FA.falcon_enabled():
            with self.assertRaises(FA.PrimitiveUnavailable):
                FA.FalconProvider()
            return
        p = FA.FalconProvider()
        msg = b"bubble-falcon-failclosed-v1"
        self.assertFalse(p.verify(b"", msg))
        self.assertFalse(p.verify(b"\x00" * 64, msg))
        self.assertFalse(p.verify(None, msg))
        self.assertFalse(p.verify(b"not a signature", msg))

    def test_seed_cannot_be_honoured(self):
        """Rule 3: a seed that cannot be honoured must be refused, not accepted."""
        if FA.falcon_enabled():
            with self.assertRaises(ValueError):
                FA.FalconProvider(seed=b"\x00" * 64)
            # and the no-seed path still works
            self.assertTrue(len(FA.FalconProvider().public_key_bytes()) > 0)
        else:
            with self.assertRaises(FA.PrimitiveUnavailable):
                FA.FalconProvider(seed=b"\x00" * 64)

    def test_no_fallback_path_on_public_surface(self):
        """Refuse-rather-than-degrade: the public surface offers no stand-in.

        The public (non-underscore) names are exactly the contract below —
        there is no hidden classical/PQC fallback constructor, and the
        availability probes are pure functions of the toolchain.
        """
        public = sorted(n for n in dir(FA) if not n.startswith("_"))
        self.assertEqual(
            public,
            ["FALCON_SCHEME", "FALCON_SUITE", "FalconProvider",
             "PrimitiveUnavailable", "enabled_schemes", "falcon_enabled",
             "oqs_importable"])
        # the probes agree with each other on this surface
        self.assertEqual(FA.oqs_importable(), FA._oqs is not None)
        if not FA.falcon_enabled():
            self.assertFalse(any("Falcon-512" in s for s in FA.enabled_schemes()))

    def test_operation_within_budget(self):
        """I6: cost measured at run time, never assumed (budget 15 s)."""
        if not FA.falcon_enabled():
            with self.assertRaises(FA.PrimitiveUnavailable):
                FA.FalconProvider()
            return
        p = FA.FalconProvider()
        msg = b"bubble-falcon-budget-v1" * 8
        t0 = time.perf_counter()
        for _ in range(10):
            sig = p.sign(msg)
            self.assertTrue(p.verify(sig, msg))
        elapsed = time.perf_counter() - t0
        self.assertLess(elapsed, 15.0, "Falcon round-trips exceeded the 15 s budget")


if __name__ == "__main__":
    unittest.main(verbosity=2)