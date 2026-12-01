"""Gate for Phase C: a shard's device must be *proven*, not asserted.

`device.txt` is a line of text the holder writes. Anyone who copies `shard-0` can write
`8021` into it and the current verifier believes them. This gate requires a challenge/response:
the verifier issues a fresh nonce bound to (constellation, commitment), the device signs it with
its enrolled ML-DSA key, and the verifier checks the signature against the key in the signed root.

The module under test is `device_nonce`, with exactly these three functions:

    challenge(rootdir, shard_dir, ttl_s=300) -> dict
    respond(shard_dir, device_priv_path, device_name) -> dict
    verify_proof(rootdir, shard_dir, now=None) -> dict

`verify_proof` returns {"ok": bool, "device": str|None, "reasons": [str]}. A catch is only a catch
if the artefact exists and the refusal is about identity — an I/O error is not a verdict.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import tempfile
import time
import unittest

import fixture_kit as F

try:
    import device_nonce as D
except Exception as exc:  # noqa: BLE001
    raise SystemExit(f"device_nonce did not import: {exc}")

IO_REASON = re.compile(r"no such file|not found|permission denied|traceback|cannot open|does not exist", re.I)


class DeviceNonceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="devnonce-")
        cls.fx = F.build_fixture(cls.tmp)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    # ---- helpers -----------------------------------------------------------------
    def fresh(self, name="run"):
        """A complete copy of shard-0 to attack, with its honest device.txt intact."""
        return F.stage_copy(self.tmp, name)

    def assert_rejected_for_identity(self, verdict, why):
        self.assertFalse(verdict["ok"], f"{why}: proof was accepted")
        self.assertTrue(verdict.get("reasons"), f"{why}: rejected with no reason")
        self.assertIsNone(IO_REASON.search(verdict["reasons"][0]),
                          f"{why}: rejected by an I/O error, not by identity: {verdict['reasons'][0]}")

    # ---- the challenge ------------------------------------------------------------
    def test_challenge_is_fresh_and_bound(self):
        run = self.fresh("challenge")
        before = int(time.time())
        ch = D.challenge(self.fx["root"], run["shard"])
        after = int(time.time())

        self.assertRegex(ch["nonce"], r"^[0-9a-f]{64}$", "nonce must be 32 bytes of hex")
        self.assertEqual(ch["constellation"], F.root_sha256(self.fx["root"]),
                         "challenge must be bound to the constellation root actually published")
        with open(os.path.join(run["shard"], "commitment.txt"), encoding="utf-8") as fh:
            self.assertEqual(ch["commitment"], fh.read().strip(),
                             "challenge must be bound to this shard's commitment")
        self.assertTrue(before <= int(ch["issued"]) <= after,
                        "issued must be a unix timestamp taken at issue time")
        on_disk = os.path.join(run["shard"], "challenge.json")
        self.assertTrue(os.path.exists(on_disk), "challenge must be written where the device reads it")
        with open(on_disk, encoding="utf-8") as fh:
            self.assertEqual(json.load(fh)["nonce"], ch["nonce"])

    def test_nonces_are_not_reused(self):
        run = self.fresh("twice")
        a = D.challenge(self.fx["root"], run["shard"])
        b = D.challenge(self.fx["root"], run["shard"])
        self.assertNotEqual(a["nonce"], b["nonce"], "a second challenge repeated the nonce")

    # ---- the honest path ----------------------------------------------------------
    def test_valid_proof_accepted(self):
        run = self.fresh("honest")
        D.challenge(self.fx["root"], run["shard"])
        D.respond(run["shard"], self.fx["device_priv"]["8020"], "8020")
        verdict = D.verify_proof(self.fx["root"], run["shard"])
        self.assertTrue(verdict["ok"], f"honest device was rejected: {verdict.get('reasons')}")
        self.assertEqual(verdict["device"], "8020")

    def test_proof_survives_a_second_verification(self):
        run = self.fresh("repeat")
        D.challenge(self.fx["root"], run["shard"])
        D.respond(run["shard"], self.fx["device_priv"]["8020"], "8020")
        first = D.verify_proof(self.fx["root"], run["shard"])
        second = D.verify_proof(self.fx["root"], run["shard"])
        self.assertTrue(first["ok"] and second["ok"], "verification is not repeatable")

    # ---- the attacks --------------------------------------------------------------
    def test_unsigned_device_txt_rejected(self):
        """The old model: write the device name, no proof at all."""
        run = self.fresh("unsigned")
        with open(os.path.join(run["shard"], "device.txt"), "w", encoding="utf-8") as fh:
            fh.write("8020\n")
        verdict = D.verify_proof(self.fx["root"], run["shard"])
        self.assert_rejected_for_identity(verdict, "device.txt with no signature")

    def test_forged_device_txt_rejected(self):
        """Copy a shard and claim to be a *different* enrolled device."""
        run = self.fresh("forged")
        D.challenge(self.fx["root"], run["shard"])
        D.respond(run["shard"], self.fx["device_priv"]["8020"], "8020")
        with open(os.path.join(run["shard"], "device.txt"), "w", encoding="utf-8") as fh:
            fh.write("8021\n")
        verdict = D.verify_proof(self.fx["root"], run["shard"])
        self.assert_rejected_for_identity(verdict, "device name swapped after signing")

    def test_wrong_key_signature_rejected(self):
        """Sign as 8021, claim to be 8020: the root's key for 8020 must be what decides."""
        run = self.fresh("wrongkey")
        D.challenge(self.fx["root"], run["shard"])
        D.respond(run["shard"], self.fx["device_priv"]["8021"], "8020")
        verdict = D.verify_proof(self.fx["root"], run["shard"])
        self.assert_rejected_for_identity(verdict, "signature made by a key the root did not enrol for that name")

    def test_unenrolled_device_rejected(self):
        """A device with a valid keypair that the operator never enrolled in the root."""
        run = self.fresh("stranger")
        ddir = os.path.join(self.tmp, "devices", "stranger")
        os.makedirs(ddir, exist_ok=True)
        import sats_seal as L
        priv, _ = L.write_keypair(ddir)
        D.challenge(self.fx["root"], run["shard"])
        D.respond(run["shard"], priv, "stranger")
        verdict = D.verify_proof(self.fx["root"], run["shard"])
        self.assert_rejected_for_identity(verdict, "device absent from root device_keys")

    def test_tampered_challenge_rejected(self):
        """Sign one nonce, present another."""
        run = self.fresh("tampered")
        D.challenge(self.fx["root"], run["shard"])
        D.respond(run["shard"], self.fx["device_priv"]["8020"], "8020")
        cpath = os.path.join(run["shard"], "challenge.json")
        with open(cpath, encoding="utf-8") as fh:
            ch = json.load(fh)
        ch["nonce"] = "00" * 32
        with open(cpath, "w", encoding="utf-8") as fh:
            json.dump(ch, fh)
        verdict = D.verify_proof(self.fx["root"], run["shard"])
        self.assert_rejected_for_identity(verdict, "challenge rewritten after signing")

    def test_stale_challenge_rejected(self):
        """Replay yesterday's proof: the nonce must have a lifetime."""
        run = self.fresh("stale")
        D.challenge(self.fx["root"], run["shard"], ttl_s=60)
        D.respond(run["shard"], self.fx["device_priv"]["8020"], "8020")
        verdict = D.verify_proof(self.fx["root"], run["shard"], now=time.time() + 3600)
        self.assert_rejected_for_identity(verdict, "proof presented an hour after issue")

    def test_commitment_binding_rejected(self):
        """A valid proof for shard-0 does not authorise shard-1's bytes."""
        run = self.fresh("rebind")
        D.challenge(self.fx["root"], run["shard"])
        D.respond(run["shard"], self.fx["device_priv"]["8020"], "8020")
        other = os.path.join(self.tmp, "constellation", "shards", "shard-1")
        with open(os.path.join(other, "shard.bin"), "rb") as fh:
            shard1 = fh.read()
        with open(os.path.join(run["shard"], "shard.bin"), "wb") as fh:
            fh.write(shard1)
        with open(os.path.join(other, "commitment.txt"), encoding="utf-8") as fh:
            commit1 = fh.read()
        with open(os.path.join(run["shard"], "commitment.txt"), "w", encoding="utf-8") as fh:
            fh.write(commit1)
        verdict = D.verify_proof(self.fx["root"], run["shard"])
        self.assert_rejected_for_identity(verdict, "shard bytes swapped under a proof issued for another commitment")


if __name__ == "__main__":
    unittest.main()
