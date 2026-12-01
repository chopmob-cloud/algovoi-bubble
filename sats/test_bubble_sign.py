"""Gate for d1: the bubble manifest must be signed by the operator key.

c2 shipped a manifest that is hashed but not authenticated: the ledger's own signatures pin each
artifact, yet nothing pins the manifest, so a forger can drop an artifact entry and still produce a
bubble that verifies. Signing the manifest closes that.

The module under test is `bubble_sign`, with exactly two functions:

    sign_manifest(bubble_dir, operator_priv_path) -> dict
    verify_manifest(bubble_dir, operator_pub_path) -> dict
"""

from __future__ import annotations

import json
import os
import shutil
import tempfile
import unittest

import sats_seal as L
import seal_bubble as E

try:
    import bubble_sign as B
except Exception as exc:  # noqa: BLE001
    raise SystemExit(f"bubble_sign did not import: {exc}")


STAGES = list(L.REQUIRED_STAGES)


def build_bubble(base: str) -> tuple[str, str, str]:
    """A sealed bubble plus its operator keypair. Returns (bubble_dir, priv_path, pub_path)."""
    src = os.path.join(base, "src")
    os.makedirs(os.path.join(src, "artifacts"), exist_ok=True)
    os.makedirs(os.path.join(src, "logs"), exist_ok=True)
    priv_path, pub_path = L.write_keypair(os.path.join(src, "keys"))
    priv = L.load_priv(priv_path)
    ledger = os.path.join(src, "ledger.jsonl")
    for i, stage in enumerate(STAGES):
        art = os.path.join(src, "artifacts", f"{stage}.txt")
        with open(art, "w", encoding="utf-8") as fh:
            fh.write(f"{stage} artifact {i}\n")
        log = os.path.join(src, "logs", f"{stage}.log")
        with open(log, "w", encoding="utf-8") as fh:
            fh.write(f"{stage}: ok\n")
        L.add_stage(ledger, priv, stage=stage, artifact_path=art, gate_cmd=f"gate-{stage}",
                    gate_rc=0, gate_log_path=log, model_id="fixture", host="fixture",
                    residual_risk=0.0)
    out = os.path.join(base, "bubble")
    E.emit(ledger, out)
    return out, priv_path, pub_path


class BubbleSignTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="bsign-")
        self.bubble, self.priv, self.pub = build_bubble(self.tmp)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def read_manifest(self):
        with open(os.path.join(self.bubble, "manifest.json"), encoding="utf-8") as fh:
            return json.load(fh)

    def write_manifest(self, obj):
        with open(os.path.join(self.bubble, "manifest.json"), "w", encoding="utf-8") as fh:
            json.dump(obj, fh, indent=2, sort_keys=True)

    # ---- happy path ------------------------------------------------------------------
    def test_signed_manifest_verifies(self):
        res = B.sign_manifest(self.bubble, self.priv)
        self.assertTrue(res["ok"])
        self.assertTrue(os.path.exists(os.path.join(self.bubble, "manifest.sig")),
                        "no signature file was written")
        verdict = B.verify_manifest(self.bubble, self.pub)
        self.assertTrue(verdict["ok"], f"signature did not verify: {verdict['reasons']}")

    def test_signature_is_a_hex_string(self):
        B.sign_manifest(self.bubble, self.priv)
        with open(os.path.join(self.bubble, "manifest.sig"), encoding="utf-8") as fh:
            sig = fh.read().strip()
        self.assertGreater(len(sig), 100, "signature is implausibly short")
        int(sig, 16)  # raises if not hex

    def test_signing_does_not_disturb_the_bubble(self):
        before = os.path.getmtime(os.path.join(self.bubble, "manifest.json"))
        with open(os.path.join(self.bubble, "manifest.json"), "rb") as fh:
            digest = fh.read()
        B.sign_manifest(self.bubble, self.priv)
        with open(os.path.join(self.bubble, "manifest.json"), "rb") as fh:
            self.assertEqual(fh.read(), digest, "sign_manifest rewrote the manifest")
        self.assertEqual(os.path.getmtime(os.path.join(self.bubble, "manifest.json")), before)
        self.assertTrue(E.verify_bubble(self.bubble)["ok"], "the bubble stopped verifying after signing")

    # ---- the attacks ------------------------------------------------------------------
    def test_unsigned_bubble_is_rejected_by_verify_manifest(self):
        verdict = B.verify_manifest(self.bubble, self.pub)
        self.assertFalse(verdict["ok"], "a manifest with no signature was accepted")
        self.assertTrue(any("sign" in r.lower() for r in verdict["reasons"]),
                        f"rejection does not name the missing signature: {verdict['reasons']}")

    def test_added_artifact_entry_is_rejected(self):
        B.sign_manifest(self.bubble, self.priv)
        man = self.read_manifest()
        man["artifacts"].append({"path": "artifacts/plan.txt", "sha256": "0" * 64})
        self.write_manifest(man)
        verdict = B.verify_manifest(self.bubble, self.pub)
        self.assertFalse(verdict["ok"], "an appended artifact entry kept the manifest valid")

    def test_raised_k_is_rejected(self):
        """A manifest edit that loosens nothing in the ledger still must not pass unnoticed."""
        B.sign_manifest(self.bubble, self.priv)
        man = self.read_manifest()
        man["blocks"] = man["blocks"] + 1
        self.write_manifest(man)
        self.assertFalse(B.verify_manifest(self.bubble, self.pub)["ok"],
                         "an edited block count kept the manifest valid")

    def test_wrong_key_is_rejected(self):
        B.sign_manifest(self.bubble, self.priv)
        other_priv, other_pub = L.write_keypair(os.path.join(self.tmp, "other"))
        verdict = B.verify_manifest(self.bubble, other_pub)
        self.assertFalse(verdict["ok"], "a manifest verified under a key that did not sign it")

    def test_signature_from_another_bubble_is_rejected(self):
        B.sign_manifest(self.bubble, self.priv)
        with open(os.path.join(self.bubble, "manifest.sig"), encoding="utf-8") as fh:
            sig = fh.read()
        other = os.path.join(self.tmp, "other-bubble")
        shutil.copytree(self.bubble, other)
        with open(os.path.join(other, "manifest.json"), "w", encoding="utf-8") as fh:
            json.dump({"version": 1, "artifacts": []}, fh, sort_keys=True)
        with open(os.path.join(other, "manifest.sig"), "w", encoding="utf-8") as fh:
            fh.write(sig)
        self.assertFalse(B.verify_manifest(other, self.pub)["ok"],
                         "a transplanted signature verified a different manifest")


if __name__ == "__main__":
    unittest.main()
