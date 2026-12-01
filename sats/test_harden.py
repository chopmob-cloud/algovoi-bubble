"""Gate for the SATS hardening stage: `sats_fuzz.py`.

A fuzz harness is worthless if it attacks nothing. These tests require:
  - a real attack surface (envelope, hello, tag, nonce, suite, length mutations),
  - every malformed input to surface as a SatsError (never a raw exception),
  - no false accept on mutated authenticated data,
  - determinism for a given seed,
  - and a POSITIVE CONTROL: when aead_decrypt is sabotaged to accept everything,
    the harness must report false accepts. A harness that always says "clean"
    fails that control.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time
import unittest

import sats_core as S
import sats_fuzz as F

REQUIRED_KINDS = {"envelope", "hello", "tag", "nonce"}


class FuzzGate(unittest.TestCase):
    def test_clean_run(self) -> None:
        r = F.fuzz(seed=1, cases=500)
        self.assertEqual(r["failures"], [], r["failures"][:3])
        self.assertEqual(r["false_accepts"], 0)
        self.assertTrue(REQUIRED_KINDS.issubset(set(r["kinds"])), r["kinds"])
        self.assertGreaterEqual(r["cases"], 500)
        self.assertGreaterEqual(r["mutations"], 500)

    def test_deterministic(self) -> None:
        a = F.fuzz(seed=7, cases=120)
        b = F.fuzz(seed=7, cases=120)
        self.assertEqual(a["failures"], b["failures"])
        self.assertEqual(sorted(a["kinds"]), sorted(b["kinds"]))
        self.assertEqual(a["mutations"], b["mutations"])

    def test_many_seeds_clean(self) -> None:
        for seed in (2, 3, 4):
            r = F.fuzz(seed=seed, cases=200)
            self.assertEqual(r["failures"], [], f"seed {seed}: {r['failures'][:2]}")
            self.assertEqual(r["false_accepts"], 0, f"seed {seed}")

    def test_bounded_runtime(self) -> None:
        t0 = time.time()
        r = F.fuzz(seed=11, cases=2000)
        elapsed = time.time() - t0
        self.assertEqual(r["failures"], [], r["failures"][:2])
        self.assertGreaterEqual(r["cases"], 2000)
        self.assertLess(elapsed, 120.0)

    def test_summary_shape(self) -> None:
        r = F.fuzz(seed=1, cases=20)
        for key, typ in (("seed", int), ("cases", int), ("mutations", int),
                         ("kinds", list), ("failures", list),
                         ("false_accepts", int), ("duration_s", float)):
            self.assertIn(key, r)
            self.assertIsInstance(r[key], typ, key)

    def test_positive_control_false_accept(self) -> None:
        real = S.aead_decrypt

        def gullible(key, blob, aad):
            return b"x" * 8

        S.aead_decrypt = gullible
        try:
            r = F.fuzz(seed=1, cases=60)
        finally:
            S.aead_decrypt = real
        self.assertGreater(r["false_accepts"], 0,
                           "harness did not notice an AEAD that accepts everything")

    def test_positive_control_raw_exception(self) -> None:
        real = S.decode_envelope

        def leaky(blob):
            raise KeyError("boom")

        S.decode_envelope = leaky
        try:
            r = F.fuzz(seed=1, cases=60)
        finally:
            S.decode_envelope = real
        self.assertTrue(any(f["exc"] != "SatsError" for f in r["failures"]),
                        "harness did not flag a non-SatsError exception")

    def test_cli(self) -> None:
        p = subprocess.run([sys.executable, "sats_fuzz.py", "--seed", "5", "--cases", "100"],
                           capture_output=True, text=True, timeout=300)
        self.assertEqual(p.returncode, 0, (p.stdout + p.stderr)[-800:])
        line = [ln for ln in p.stdout.splitlines() if ln.strip().startswith("{")]
        self.assertTrue(line, "no JSON summary on stdout")
        d = json.loads(line[-1])
        self.assertEqual(d["failures"], [])
        self.assertEqual(d["false_accepts"], 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
