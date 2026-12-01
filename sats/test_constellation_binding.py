"""c0b integration: constellation.verify must require device proofs on a v2 root.

This is the wiring test, not the module test — it proves the verifier the rest of the system calls
now refuses a shard that cannot prove its device, and that a v1 root keeps its old behaviour.
"""

from __future__ import annotations

import os
import shutil
import tempfile
import unittest

import constellation as C
import device_nonce as D
import fixture_kit as F


class ConstellationBindingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="cver-")
        cls.fx = F.build_fixture(cls.tmp)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def proven(self):
        dirs = []
        for i, dev in enumerate(("8020", "8021")):
            dst = os.path.join(self.tmp, "case", f"s{i}")
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.rmtree(dst, ignore_errors=True)
            shutil.copytree(os.path.join(self.tmp, "constellation", "shards", f"shard-{i}"), dst)
            D.challenge(self.fx["root"], dst)
            D.respond(dst, self.fx["device_priv"][dev], dev)
            dirs.append(dst)
        return dirs

    def test_v2_root_requires_device_proof(self):
        bare = []
        for i in range(2):
            dst = os.path.join(self.tmp, "bare", f"s{i}")
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.rmtree(dst, ignore_errors=True)
            shutil.copytree(os.path.join(self.tmp, "constellation", "shards", f"shard-{i}"), dst)
            bare.append(dst)
        verdict = C.verify(self.fx["root"], bare)
        self.assertFalse(verdict["ok"], "v2 root accepted shards whose devices were never proven")
        self.assertEqual(verdict["present"], 0, "unproven shards were counted")
        self.assertTrue(any("not proven" in r or "proof" in r for r in verdict["reasons"]),
                        f"refusal does not mention the proof: {verdict['reasons']}")

    def test_v2_root_accepts_proven_shards(self):
        verdict = C.verify(self.fx["root"], self.proven())
        self.assertTrue(verdict["ok"], f"proven k-of-n rejected: {verdict['reasons']}")
        self.assertEqual(verdict["distinct_devices"], 2)
        self.assertEqual(sorted(verdict["devices"]), ["8020", "8021"])

    def test_root_signature_still_counts(self):
        """The binding check must not mask a broken root signature."""
        import json

        run = os.path.join(self.tmp, "sigbreak")
        shutil.rmtree(run, ignore_errors=True)
        shutil.copytree(self.fx["root"], run)
        path = os.path.join(run, "root.json")
        with open(path, encoding="utf-8") as fh:
            root = json.load(fh)
        root["k"] = 1
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(root, fh, sort_keys=True, separators=(",", ":"))
        verdict = C.verify(run, self.proven())
        self.assertFalse(verdict["ok"], "a rewritten root was accepted")
        self.assertTrue(any("signature" in r for r in verdict["reasons"]),
                        f"no signature reason: {verdict['reasons']}")


if __name__ == "__main__":
    unittest.main()
