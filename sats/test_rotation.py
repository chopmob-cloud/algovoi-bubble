"""Gate for c1: rotate a shard set and revoke a device — without re-keying the root.

Rotation means: the *secret* stays the same, the *operator key* stays the same, only the shares and
their commitments change. Revocation means: a device the operator withdraws stops counting even
though its shard is intact and its device proof still verifies — and the system fails closed rather
than quietly lowering k.

The module under test is `rotation`, with exactly two functions:

    rotate(rootdir, shard_dirs, operator_priv_path, out_dir) -> dict
    revoke(rootdir, device, operator_priv_path) -> dict

Both raise ValueError on refusal. Neither may write the reconstructed secret anywhere.
"""

from __future__ import annotations

import json
import os
import shutil
import tempfile
import unittest

import constellation as C
import device_nonce as D
import fixture_kit as F
import shards as S

try:
    import rotation as R
except Exception as exc:  # noqa: BLE001
    raise SystemExit(f"rotation did not import: {exc}")


class RotationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="rot-")
        cls.fx = F.build_fixture(cls.tmp)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    # ---- helpers -----------------------------------------------------------------
    def copies(self, tag, indices=(0, 1, 2)):
        out = []
        for i in indices:
            src = os.path.join(self.tmp, "constellation", "shards", f"shard-{i}")
            dst = os.path.join(self.tmp, "work", tag, f"shard-{i}")
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.rmtree(dst, ignore_errors=True)
            shutil.copytree(src, dst)
            out.append(dst)
        return out

    def proven(self, dirs, rootdir=None):
        rootdir = rootdir or self.fx["root"]
        for d, dev in zip(dirs, ("8020", "8021", "workstation")):
            D.challenge(rootdir, d)
            D.respond(d, self.fx["device_priv"][dev], dev)
        return dirs

    def secret_from(self, dirs):
        blobs = []
        for d in dirs[:2]:
            with open(os.path.join(d, "shard.bin"), "rb") as fh:
                blobs.append(fh.read())
        return S.combine(blobs, 2)

    def root_bytes(self, rootdir):
        with open(os.path.join(rootdir, "root.json"), "rb") as fh:
            return fh.read()

    # ---- rotation ------------------------------------------------------------------
    def test_rotate_changes_shares_but_not_the_secret(self):
        src = self.proven(self.copies("rot-src"))
        before = self.secret_from(src)
        out = os.path.join(self.tmp, "rotated")
        res = R.rotate(self.fx["root"], src, self.fx["operator_priv"], out)

        new = [os.path.join(out, "shards", f"shard-{i}") for i in range(3)]
        for d in new:
            self.assertTrue(os.path.exists(os.path.join(d, "shard.bin")), f"missing {d}/shard.bin")
        after = self.secret_from(new)
        self.assertEqual(before, after, "rotation changed the secret itself")
        self.assertNotEqual(self.root_bytes(self.fx["root"]), self.root_bytes(out),
                            "rotation did not produce a new root")
        self.assertGreater(res["version"], 2, "version did not advance")

    def test_rotate_replaces_every_commitment(self):
        src = self.proven(self.copies("rot-comm"))
        out = os.path.join(self.tmp, "rotated2")
        R.rotate(self.fx["root"], src, self.fx["operator_priv"], out)
        with open(os.path.join(self.fx["root"], "root.json"), encoding="utf-8") as fh:
            old = json.load(fh)
        with open(os.path.join(out, "root.json"), encoding="utf-8") as fh:
            new = json.load(fh)
        self.assertEqual(len(set(old["commitments"]) & set(new["commitments"])), 0,
                         "a rotated share kept its old commitment")
        self.assertEqual(new["pub_pem"].strip(), old["pub_pem"].strip(),
                         "rotation re-keyed the secret")

    def test_rotate_leaves_no_secret_on_disk(self):
        src = self.proven(self.copies("rot-leak"))
        out = os.path.join(self.tmp, "rotated3")
        R.rotate(self.fx["root"], src, self.fx["operator_priv"], out)
        for root, _dirs, files in os.walk(out):
            for name in files:
                path = os.path.join(root, name)
                with open(path, "rb") as fh:
                    head = fh.read(64)
                self.assertNotIn(b"BEGIN PRIVATE KEY", head, f"secret material written to {path}")

    def test_rotated_set_verifies_with_device_proofs(self):
        src = self.proven(self.copies("rot-verify"))
        out = os.path.join(self.tmp, "rotated4")
        R.rotate(self.fx["root"], src, self.fx["operator_priv"], out)
        new = self.proven([os.path.join(out, "shards", f"shard-{i}") for i in range(2)], rootdir=out)
        verdict = C.verify(out, new)
        self.assertTrue(verdict["ok"], f"rotated root did not verify: {verdict['reasons']}")

    def test_old_shards_stop_counting_after_rotation(self):
        src = self.proven(self.copies("rot-old"))
        out = os.path.join(self.tmp, "rotated5")
        R.rotate(self.fx["root"], src, self.fx["operator_priv"], out)
        stale = self.proven(self.copies("rot-stale"))
        verdict = C.verify(out, stale)
        self.assertFalse(verdict["ok"], "pre-rotation shards still satisfied the new root")
        self.assertEqual(verdict["present"], 0, "a stale commitment was counted")

    def test_rotate_refuses_without_k_valid_shards(self):
        src = self.proven(self.copies("rot-thin", indices=(0,)))
        out = os.path.join(self.tmp, "rotated6")
        with self.assertRaises(ValueError):
            R.rotate(self.fx["root"], src, self.fx["operator_priv"], out)
        self.assertFalse(os.path.exists(os.path.join(out, "root.json")),
                         "a refused rotation still published a root")

    # ---- revocation ------------------------------------------------------------------
    def test_revoked_device_stops_counting_even_with_a_valid_proof(self):
        run = os.path.join(self.tmp, "rev")
        shutil.rmtree(run, ignore_errors=True)
        shutil.copytree(self.fx["root"], run)
        dirs = self.proven(self.copies("rev-shards"))
        self.assertTrue(C.verify(run, dirs)["ok"], "precondition: fixture should verify")

        res = R.revoke(run, "8021", self.fx["operator_priv"])
        self.assertIn("8021", res["revoked"])

        # A new root version is a new constellation id: every device re-answers the challenge.
        self.proven(dirs, rootdir=run)
        verdict = C.verify(run, dirs)
        self.assertTrue(verdict["ok"], "k=2 should still be met by 8020 + workstation")
        self.assertEqual(sorted(verdict["devices"]), ["8020", "workstation"],
                         "revoked device still counted")
        self.assertEqual(verdict["present"], 2)

    def test_revocation_fails_closed_below_k(self):
        run = os.path.join(self.tmp, "rev2")
        shutil.rmtree(run, ignore_errors=True)
        shutil.copytree(self.fx["root"], run)
        R.revoke(run, "8021", self.fx["operator_priv"])
        before = self.root_bytes(run)
        with self.assertRaises(ValueError):
            R.revoke(run, "workstation", self.fx["operator_priv"])   # only 8020 would remain
        self.assertEqual(before, self.root_bytes(run), "a refused revocation still rewrote the root")

    def test_revoke_unknown_device_is_refused(self):
        run = os.path.join(self.tmp, "rev3")
        shutil.rmtree(run, ignore_errors=True)
        shutil.copytree(self.fx["root"], run)
        with self.assertRaises(ValueError):
            R.revoke(run, "not-a-device", self.fx["operator_priv"])


if __name__ == "__main__":
    unittest.main()
