"""T21 gate: the constellation — a root bubble that cannot sign alone.

Root bubble: public key, shard commitments, threshold, device map. No secret.
Reconstruction: k shards on k *different devices*, audited in a hash chain, key erased afterwards.
"""
from __future__ import annotations

import json
import os
import shutil
import tempfile
import unittest

import sats_domain as DOM

import constellation as C
import sats_seal as L
import shards as S

N, K = 3, 2


def _canon(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


class ConstellationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.root = tempfile.mkdtemp(prefix="const-")
        self.addCleanup(shutil.rmtree, self.root, True)

        keys = os.path.join(self.root, "keys")
        os.makedirs(keys)
        self.priv_path, self.pub_path = L.write_keypair(keys)
        self.pem = open(self.priv_path, "rb").read()

        self.operator_dir = os.path.join(self.root, "operator")
        os.makedirs(self.operator_dir)
        self.op_priv, self.op_pub = L.write_keypair(self.operator_dir)

        parts = S.split(self.pem, N, K)
        self.commitments = parts["commitments"]
        self.devices = ["8020", "8021", "workstation"]

        # shard bundles on their own "devices" (directories here)
        self.shards_dir = os.path.join(self.root, "devices")
        self.shard_dirs = []
        for i, shard in enumerate(parts["shards"]):
            d = os.path.join(self.shards_dir, f"dev-{i}")
            os.makedirs(d)
            with open(os.path.join(d, "shard.bin"), "wb") as fh:
                fh.write(shard)
            with open(os.path.join(d, "commitment.txt"), "w", encoding="utf-8") as fh:
                fh.write(self.commitments[i] + "\n")
            with open(os.path.join(d, "device.txt"), "w", encoding="utf-8") as fh:
                fh.write(self.devices[i] + "\n")
            self.shard_dirs.append(d)

        self.dest = os.path.join(self.root, "root-bubble")
        self.audit = os.path.join(self.root, "audit.jsonl")
        self.root_obj = {"pub_pem": open(self.pub_path, encoding="utf-8").read(),
                         "commitments": self.commitments, "devices": self.devices,
                         "n": N, "k": K}

    # ---- publish -------------------------------------------------------

    def test_publish_writes_a_verifiable_root(self) -> None:
        res = C.publish(self.dest, self.root_obj, self.op_priv)
        self.assertTrue(res["ok"])
        for name in ("root.json", "root.sig", "operator.pub.pem"):
            self.assertTrue(os.path.isfile(os.path.join(self.dest, name)), name)

        stored = json.loads(open(os.path.join(self.dest, "root.json"), encoding="utf-8").read())
        sig = bytes.fromhex(open(os.path.join(self.dest, "root.sig"), encoding="utf-8").read().strip())
        op = L.load_pub(os.path.join(self.dest, "operator.pub.pem"))
        # root signatures are domain-tagged from E2 on; pre-E2 roots verify the legacy way
        if not DOM.verify(op, "root", _canon(stored), sig):
            op.verify(sig, _canon(stored))             # raises if the root was edited

    def test_root_contains_no_private_material(self) -> None:
        C.publish(self.dest, self.root_obj, self.op_priv)
        blob = open(os.path.join(self.dest, "root.json"), encoding="utf-8").read()
        self.assertNotIn("PRIVATE KEY", blob)
        for piece in S.split(self.pem, N, K)["shards"]:
            self.assertNotIn(piece.hex()[:32], blob)

    def test_edited_root_is_detected(self) -> None:
        C.publish(self.dest, self.root_obj, self.op_priv)
        p = os.path.join(self.dest, "root.json")
        obj = json.loads(open(p, encoding="utf-8").read())
        obj["k"] = 1                                     # downgrade the threshold
        open(p, "w", encoding="utf-8").write(json.dumps(obj, sort_keys=True, separators=(",", ":")))
        r = C.verify(self.dest, self.shard_dirs)
        self.assertFalse(r["ok"])
        self.assertTrue(any("signature" in x.lower() or "root" in x.lower() for x in r["reasons"]))

    # ---- verify --------------------------------------------------------

    def test_verify_counts_present_shards(self) -> None:
        C.publish(self.dest, self.root_obj, self.op_priv)
        r = C.verify(self.dest, self.shard_dirs)
        self.assertTrue(r["ok"], r)
        self.assertEqual((r["present"], r["k"], r["distinct_devices"]), (N, K, N))

    def test_verify_survives_one_captured_shard(self) -> None:
        C.publish(self.dest, self.root_obj, self.op_priv)
        r = C.verify(self.dest, self.shard_dirs[1:])
        self.assertTrue(r["ok"], r)
        self.assertEqual((r["present"], r["distinct_devices"]), (K, K))

    def test_verify_fails_below_k(self) -> None:
        C.publish(self.dest, self.root_obj, self.op_priv)
        r = C.verify(self.dest, self.shard_dirs[:1])
        self.assertFalse(r["ok"])
        self.assertEqual(r["present"], 1)

    def _dup_map(self) -> dict:
        """A constellation whose map places two shards on one box: 2 distinct devices, k=2, published."""
        obj = dict(self.root_obj)
        obj["devices"] = ["8020", "8020", "workstation"]
        return obj

    def test_publish_refuses_a_map_with_fewer_distinct_devices_than_k(self) -> None:
        obj = dict(self.root_obj)
        obj["devices"] = ["8020"] * N
        with self.assertRaises(ValueError):
            C.publish(self.dest, obj, self.op_priv)

    def test_two_shards_on_one_device_is_one_shard(self) -> None:
        """k shards on one box is one shard, even when the map said they were two."""
        C.publish(self.dest, self._dup_map(), self.op_priv)
        for d in self.shard_dirs[:2]:
            open(os.path.join(d, "device.txt"), "w", encoding="utf-8").write("8020\n")
        r = C.verify(self.dest, self.shard_dirs[:2])
        self.assertEqual(r["present"], 2)
        self.assertEqual(r["distinct_devices"], 1)
        self.assertFalse(r["ok"], "two devices are required, and only one is represented")

    def test_substituted_shard_is_not_counted(self) -> None:
        """A foreign shard is excluded; the remaining k on distinct devices still verify."""
        C.publish(self.dest, self.root_obj, self.op_priv)
        other = S.split(b"x" * len(self.pem), N, K)
        with open(os.path.join(self.shard_dirs[0], "shard.bin"), "wb") as fh:
            fh.write(other["shards"][0])
        r = C.verify(self.dest, self.shard_dirs)
        self.assertEqual(r["present"], N - 1)
        self.assertTrue(r["reasons"], "a refused shard must be reported, not silently dropped")
        below = C.verify(self.dest, [self.shard_dirs[0], self.shard_dirs[1]])
        self.assertFalse(below["ok"], "substituted shard must not count toward k")

    def test_shard_with_foreign_commitment_is_refused(self) -> None:
        C.publish(self.dest, self.root_obj, self.op_priv)
        with open(os.path.join(self.shard_dirs[2], "commitment.txt"), "w", encoding="utf-8") as fh:
            fh.write("00" * 32 + "\n")
        r = C.verify(self.dest, self.shard_dirs)
        self.assertEqual(r["present"], N - 1)
        self.assertFalse(C.verify(self.dest, self.shard_dirs[2:])["ok"])

    # ---- reconstruct ---------------------------------------------------

    def test_reconstruct_signs_verifies_erases_and_audits(self) -> None:
        C.publish(self.dest, self.root_obj, self.op_priv)
        out_key = os.path.join(self.root, "live.pem")
        rec = C.reconstruct(self.dest, self.shard_dirs, out_key,
                            operator="operator-1", reason="quarterly seal",
                            audit_path=self.audit)

        self.assertTrue(rec["erase"])
        self.assertFalse(os.path.exists(out_key), "reconstructed key must not survive the call")
        self.assertEqual(len(rec["devices"]), len(set(rec["devices"])))

        rec2 = json.loads(open(self.audit, encoding="utf-8").read().splitlines()[0])
        self.assertEqual(rec2["seq"], 1)
        self.assertEqual(rec2["operator"], "operator-1")
        self.assertTrue(C.verify_audit(self.audit)["ok"])

    def test_reconstructed_key_matches_the_published_public_key(self) -> None:
        """Proof that the shards really rebuild *this* key: sign with it, verify with the root's pubkey."""
        C.publish(self.dest, self.root_obj, self.op_priv)
        out_key = os.path.join(self.root, "usable.pem")
        rec = C.reconstruct(self.dest, self.shard_dirs, out_key, operator="op",
                            reason="proof", audit_path=self.audit)
        self.assertTrue(rec["key_fingerprint"])

        sh = [open(os.path.join(d, "shard.bin"), "rb").read() for d in self.shard_dirs[:K]]
        pem = S.combine(sh, K)
        self.assertEqual(pem, self.pem)
        p = os.path.join(self.root, "check.pem")
        open(p, "wb").write(pem)
        priv = L.load_priv(p)

        stored = json.loads(open(os.path.join(self.dest, "root.json"), encoding="utf-8").read())
        real_pub = os.path.join(self.root, "published.pub.pem")
        open(real_pub, "w", encoding="utf-8").write(stored["pub_pem"])
        msg = b"SATS/1 constellation"
        L.load_pub(real_pub).verify(priv.sign(msg), msg)   # the root's key signs, and it verifies

    def test_reconstruct_refuses_below_k(self) -> None:
        C.publish(self.dest, self.root_obj, self.op_priv)
        with self.assertRaises(ValueError):
            C.reconstruct(self.dest, self.shard_dirs[:1], os.path.join(self.root, "k.pem"),
                          operator="op", reason="too few", audit_path=self.audit)
        self.assertFalse(os.path.exists(os.path.join(self.root, "k.pem")))

    def test_reconstruct_refuses_shards_from_one_device(self) -> None:
        C.publish(self.dest, self._dup_map(), self.op_priv)
        for d in self.shard_dirs[:2]:
            open(os.path.join(d, "device.txt"), "w", encoding="utf-8").write("8020\n")
        with self.assertRaises(ValueError):
            C.reconstruct(self.dest, self.shard_dirs[:2], os.path.join(self.root, "dup.pem"),
                          operator="op", reason="same box", audit_path=self.audit)
        self.assertFalse(os.path.exists(os.path.join(self.root, "dup.pem")))

    def test_reconstruct_refuses_when_rebuilt_key_is_not_the_published_one(self) -> None:
        """Belt and braces: if the rebuilt key does not match the root's public key, refuse and clean up."""
        keys2 = os.path.join(self.root, "keys2")
        os.makedirs(keys2)
        other_priv, other_pub = L.write_keypair(keys2)
        impostor = dict(self.root_obj)
        impostor["pub_pem"] = open(other_pub, encoding="utf-8").read()
        C.publish(self.dest, impostor, self.op_priv)
        out_key = os.path.join(self.root, "impostor.pem")
        with self.assertRaises(ValueError):
            C.reconstruct(self.dest, self.shard_dirs, out_key, operator="op",
                          reason="mismatch", audit_path=self.audit)
        self.assertFalse(os.path.exists(out_key), "a failed reconstruction must not leave key material")

    def test_audit_chain_detects_edits(self) -> None:
        C.publish(self.dest, self.root_obj, self.op_priv)
        for i in range(2):
            C.reconstruct(self.dest, self.shard_dirs, os.path.join(self.root, f"k{i}.pem"),
                          operator="op", reason=f"run {i}", audit_path=self.audit)
        self.assertTrue(C.verify_audit(self.audit)["ok"])
        self.assertEqual(C.verify_audit(self.audit)["records"], 2)

        lines = open(self.audit, encoding="utf-8").read().splitlines()
        rec = json.loads(lines[0])
        rec["reason"] = "edited"
        lines[0] = json.dumps(rec, sort_keys=True, separators=(",", ":"))
        open(self.audit, "w", encoding="utf-8").write("\n".join(lines) + "\n")
        self.assertFalse(C.verify_audit(self.audit)["ok"])

    def test_audit_records_bind_to_the_key_used(self) -> None:
        C.publish(self.dest, self.root_obj, self.op_priv)
        rec = C.reconstruct(self.dest, self.shard_dirs, os.path.join(self.root, "fp.pem"),
                            operator="op", reason="fp", audit_path=self.audit)
        stored = json.loads(open(os.path.join(self.dest, "root.json"), encoding="utf-8").read())
        pub_path = os.path.join(self.root, "pub-for-fp.pem")
        open(pub_path, "w", encoding="utf-8").write(stored["pub_pem"])
        import hashlib
        expect = hashlib.sha256(stored["pub_pem"].encode("utf-8")).hexdigest()
        self.assertEqual(rec["key_fingerprint"], expect,
                         "the audit must record which key was materialised")


if __name__ == "__main__":
    unittest.main(verbosity=2)
