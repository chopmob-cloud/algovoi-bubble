"""Gate for c0b: a shard that cannot prove its device must not count toward k.

`constellation.verify` counts a shard when its commitment is in the root and `device.txt` matches.
With device proofs available, a shard must additionally prove it is on the device it claims — and a
proof that fails, or is absent, must cost that shard its place in the count.

The module under test is `device_binding`, with exactly one function:

    verify_shards(rootdir, shard_dirs, now=None) -> dict

returning {"ok": bool, "present": int, "distinct_devices": int, "k": int,
          "devices": [str], "reasons": [str]}

Rules the gate enforces:
  * a shard counts only if its commitment is enrolled in the root, its bytes hash to that
    commitment, and `device_nonce.verify_proof` accepts it;
  * `present` counts shards, `distinct_devices` counts proven device names — two copies of one
    device's shard are present twice but distinct once;
  * `ok` requires both `present >= k` and `distinct_devices >= k`;
  * a refusal names identity or integrity, never a missing file.
"""

from __future__ import annotations

import os
import re
import shutil
import tempfile
import unittest

import fixture_kit as F
import device_nonce as D

try:
    import device_binding as B
except Exception as exc:  # noqa: BLE001
    raise SystemExit(f"device_binding did not import: {exc}")

IO_REASON = re.compile(r"no such file|not found|permission denied|traceback|cannot open|does not exist", re.I)


class DeviceBindingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="binding-")
        cls.fx = F.build_fixture(cls.tmp)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    # ---- helpers -----------------------------------------------------------------
    def copy_shard(self, idx, name):
        dst = os.path.join(self.tmp, "runs", name, f"shard-{idx}")
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        shutil.rmtree(dst, ignore_errors=True)
        shutil.copytree(os.path.join(self.tmp, "constellation", "shards", f"shard-{idx}"), dst)
        return dst

    def prove(self, shard_dir, device):
        D.challenge(self.fx["root"], shard_dir)
        D.respond(shard_dir, self.fx["device_priv"][device], device)

    def three_proven(self):
        out = []
        for i, dev in enumerate(("8020", "8021", "workstation")):
            d = self.copy_shard(i, f"ok{i}")
            self.prove(d, dev)
            out.append(d)
        return out

    def assert_binding_refusal(self, verdict):
        self.assertFalse(verdict["ok"], "an unproven shard still reached k")
        self.assertTrue(verdict.get("reasons"), "refusal carried no reason")
        self.assertIsNone(IO_REASON.search(verdict["reasons"][0]),
                          f"refused by an I/O error, not by proof: {verdict['reasons'][0]}")

    # ---- honest path ---------------------------------------------------------------
    def test_proven_shards_meet_threshold(self):
        verdict = B.verify_shards(self.fx["root"], self.three_proven())
        self.assertTrue(verdict["ok"], f"three proven shards rejected: {verdict['reasons']}")
        self.assertEqual(verdict["present"], 3)
        self.assertEqual(verdict["distinct_devices"], 3)
        self.assertEqual(sorted(verdict["devices"]), ["8020", "8021", "workstation"])

    def test_two_proven_shards_are_enough_at_k2(self):
        dirs = self.three_proven()[:2]
        verdict = B.verify_shards(self.fx["root"], dirs)
        self.assertTrue(verdict["ok"], f"k=2 not met by two proven shards: {verdict['reasons']}")
        self.assertEqual(verdict["present"], 2)

    # ---- the attacks ---------------------------------------------------------------
    def test_unproven_shard_does_not_count(self):
        dirs = self.three_proven()[:2]
        bare = self.copy_shard(2, "bare")          # honest device.txt, no challenge, no signature
        verdict = B.verify_shards(self.fx["root"], dirs + [bare])
        self.assertEqual(verdict["present"], 2, "a shard with no proof was counted")
        self.assertIn(2, [verdict["present"]], "present must count proven shards only")

    def test_unproven_shard_cannot_complete_k(self):
        dirs = self.three_proven()[:1]
        bare = self.copy_shard(1, "bare2")
        verdict = B.verify_shards(self.fx["root"], dirs + [bare])
        self.assert_binding_refusal(verdict)

    def test_forged_device_does_not_count(self):
        dirs = self.three_proven()[:1]
        forged = self.copy_shard(1, "forged")
        self.prove(forged, "8020")                 # sign as the wrong device
        with open(os.path.join(forged, "device.txt"), "w", encoding="utf-8") as fh:
            fh.write("8021\n")                     # and claim to be the right one
        verdict = B.verify_shards(self.fx["root"], dirs + [forged])
        self.assert_binding_refusal(verdict)
        self.assertEqual(verdict["present"], 1)

    def test_bytes_swapped_after_proof_do_not_count(self):
        dirs = self.three_proven()[:1]
        swapped = self.copy_shard(1, "swapped")
        self.prove(swapped, "8021")
        src = os.path.join(self.tmp, "constellation", "shards", "shard-2", "shard.bin")
        with open(src, "rb") as fh:
            other = fh.read()
        with open(os.path.join(swapped, "shard.bin"), "wb") as fh:
            fh.write(other)
        verdict = B.verify_shards(self.fx["root"], dirs + [swapped])
        self.assert_binding_refusal(verdict)

    def test_one_device_twice_is_one_device(self):
        a = self.copy_shard(0, "dup-a")
        b = self.copy_shard(0, "dup-b")
        self.prove(a, "8020")
        self.prove(b, "8020")
        verdict = B.verify_shards(self.fx["root"], [a, b])
        self.assertEqual(verdict["present"], 2, "both copies are present shards")
        self.assertEqual(verdict["distinct_devices"], 1, "one device counted twice")
        self.assert_binding_refusal(verdict)

    def test_reasons_are_not_repeated_happy_path(self):
        verdict = B.verify_shards(self.fx["root"], self.three_proven())
        self.assertEqual(verdict["reasons"], [], "clean run produced reasons")


if __name__ == "__main__":
    unittest.main()
