# SPDX-License-Identifier: Apache-2.0
"""Gate for the E2 wiring: the call sites, not just the module.

`sats_domain` can be perfect and still protect nothing if the call sites keep signing untagged. This
gate pins the wiring end to end:

- new ledger blocks carry `sig_domain: "block"` inside the signed claim;
- pre-E2 blocks — which have no tag and can never be re-signed, because their hashes are already in
  the archive — still verify;
- a block whose `sig_domain` has been relabelled is rejected;
- a signature made for one artefact type does not verify as another, at the real APIs.
"""

from __future__ import annotations

import json
import os
import shutil
import tempfile
import unittest

from cryptography.exceptions import InvalidSignature

import bubble_sign as B
import sats_domain as D
import sats_seal as L

STAGES = list(L.REQUIRED_STAGES)


def _canonical(claim: dict) -> bytes:
    """The module's own canonical encoder, so a legacy fixture is byte-faithful to the old writer."""
    return L._canonical_bytes(claim)


class DomainWiringTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="wiring-")
        self.src = os.path.join(self.tmp, "src")
        for sub in ("artifacts", "logs", "transcripts", "keys"):
            os.makedirs(os.path.join(self.src, sub), exist_ok=True)
        priv_path, pub_path = L.write_keypair(os.path.join(self.tmp, "keys"))
        self.priv = L.load_priv(priv_path)
        self.pub = L.load_pub(pub_path)
        self.ledger = os.path.join(self.src, "ledger.jsonl")
        self._seal_all_stages()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _seal_all_stages(self):
        for i, stage in enumerate(STAGES):
            art = os.path.join(self.src, "artifacts", f"{stage}.txt")
            with open(art, "w", encoding="utf-8") as fh:
                fh.write(f"{stage} {i}\n")
            log = os.path.join(self.src, "logs", f"{stage}.log")
            with open(log, "w", encoding="utf-8") as fh:
                fh.write(f"{stage}: ok\n")
            L.add_stage(self.ledger, self.priv, stage=stage, artifact_path=art,
                        gate_cmd=f"gate-{stage}", gate_rc=0, gate_log_path=log,
                        model_id="fixture", host="fixture", residual_risk=0.0)

    def _blocks(self):
        with open(self.ledger, encoding="utf-8") as fh:
            return [json.loads(line) for line in fh if line.strip()]

    def _write_blocks(self, blocks):
        with open(self.ledger, "w", encoding="utf-8", newline="") as fh:
            for blk in blocks:
                fh.write(json.dumps(blk, sort_keys=True) + "\n")

    # ---- new blocks are tagged ----------------------------------------------------------
    def test_new_stage_blocks_carry_the_block_domain(self):
        blocks = self._blocks()
        for blk in blocks:
            self.assertEqual(blk.get("sig_domain"), D.TAGS["block"], "a new block was sealed untagged")
        first = blocks[0]
        claim = {k: v for k, v in first.items() if k not in ("sig", "block_hash")}
        canonical = _canonical(claim)
        sig = bytes.fromhex(first["sig"])
        with self.assertRaises(InvalidSignature):
            self.pub.verify(sig, canonical)
        self.assertTrue(D.verify(self.pub, "block", canonical, sig))

    def test_new_reproduction_blocks_carry_the_block_domain(self):
        tr = os.path.join(self.src, "transcripts", "plan.json")
        with open(tr, "w", encoding="utf-8") as fh:
            json.dump({"stage": "plan"}, fh)
        with open(tr, "rb") as fh:
            digest = L._sha256_hex(fh.read())
        blk = L.add_reproduction(self.ledger, self.priv, stage="plan", host="verifier",
                                 verdict="PASS", transcript_sha256=digest,
                                 transcript_path=tr, model_id="fixture")
        self.assertEqual(blk.get("sig_domain"), D.TAGS["block"])
        claim = {k: v for k, v in blk.items() if k not in ("sig", "block_hash")}
        canonical = _canonical(claim)
        sig = bytes.fromhex(blk["sig"])
        with self.assertRaises(InvalidSignature):
            self.pub.verify(sig, canonical)
        self.assertTrue(D.verify(self.pub, "block", canonical, sig))

    def test_sealed_ledger_verifies(self):
        verdict = L.verify(self.ledger, self.pub)
        self.assertTrue(verdict["ok"], verdict["reasons"][:3])

    # ---- relabelling is caught ----------------------------------------------------------
    def test_relabelled_domain_is_rejected(self):
        blocks = self._blocks()
        blk = blocks[0]
        blk["sig_domain"] = D.TAGS["manifest"]
        claim = {k: v for k, v in blk.items() if k not in ("sig", "block_hash")}
        canonical = _canonical(claim)
        sig = D.sign(self.priv, "manifest", canonical)
        blk["sig"] = sig.hex()
        blk["block_hash"] = L._sha512_hex(bytes.fromhex(claim["prev_hash"]) + canonical + sig)
        self._write_blocks(blocks)
        verdict = L.verify(self.ledger, self.pub)
        self.assertFalse(verdict["ok"], "a block relabelled as a manifest was accepted")
        self.assertTrue(any("sig_domain" in r for r in verdict["reasons"]), verdict["reasons"])

    # ---- pre-E2 blocks still verify -----------------------------------------------------
    def test_legacy_untagged_block_still_verifies(self):
        """Build a block the way the pre-E2 code did: no tag, plain signature over the claim."""
        prev_hash = "00" * 64
        art = os.path.join(self.src, "artifacts", "plan.txt")
        with open(art, "rb") as fh:
            art_sha = L._sha256_hex(fh.read())
        claim = {
            "index": 0, "prev_hash": prev_hash, "stage": "plan",
            "artifact_path": "artifacts/plan.txt", "subject_sha256": art_sha,
            "gate_cmd": "gate-plan", "gate_rc": 0, "gate_log_path": "logs/plan.log",
            "gate_log_sha256": L._sha256_hex(open(os.path.join(self.src, "logs", "plan.log"), "rb").read()),
            "model_id": "fixture", "host": "fixture", "ts": "2026-12-01T00:00:00Z",
            "residual_risk": 0.0,
        }
        canonical = _canonical(claim)
        sig = self.priv.sign(canonical)
        block = dict(claim, sig=sig.hex(),
                     block_hash=L._sha512_hex(bytes.fromhex(prev_hash) + canonical + sig))
        legacy = os.path.join(self.src, "legacy.jsonl")
        with open(legacy, "w", encoding="utf-8", newline="") as fh:
            fh.write(json.dumps(block, sort_keys=True) + "\n")
        verdict = L.verify(legacy, self.pub)
        # One stage only, so the stage-sequence rule fails the ledger; the *block* must be sound.
        self.assertTrue(verdict["checks"], "the legacy block produced no check entry")
        self.assertTrue(verdict["checks"][0]["ok"],
                        f"a pre-E2 block no longer verifies: {verdict['reasons'][:2]}")
        # An untagged block with a forged signature must still fail its own check.
        bad_sig = self.priv.sign(b"not the block claim")
        bad_block = dict(block, sig=bad_sig.hex(),
                         block_hash=L._sha512_hex(bytes.fromhex(prev_hash) + canonical + bad_sig))
        legacy_bad = os.path.join(self.src, "legacy-bad.jsonl")
        with open(legacy_bad, "w", encoding="utf-8", newline="") as fh:
            fh.write(json.dumps(bad_block, sort_keys=True) + "\n")
        bad_verdict = L.verify(legacy_bad, self.pub)
        self.assertFalse(bad_verdict["checks"][0]["ok"],
                         "a legacy block with a forged signature passed its check")
        self.assertTrue(any("signature verification failed" in r for r in bad_verdict["reasons"]),
                        bad_verdict["reasons"])

    def test_mixed_legacy_and_domain_signed_ledger_verifies(self) -> None:
        blocks = self._blocks()
        prev = "0" * 128
        for i, blk in enumerate(blocks):
            blk["prev_hash"] = prev
            if i == 0:
                blk.pop("sig_domain", None)
            else:
                blk["sig_domain"] = D.TAGS["block"]
            claim = {k: v for k, v in blk.items() if k not in ("sig", "block_hash")}
            canonical = _canonical(claim)
            sig = self.priv.sign(canonical) if i == 0 else D.sign(self.priv, "block", canonical)
            blk["sig"] = sig.hex()
            blk["block_hash"] = L._sha512_hex(bytes.fromhex(prev) + canonical + sig)
            prev = blk["block_hash"]
        self._write_blocks(blocks)
        verdict = L.verify(self.ledger, self.pub)
        self.assertTrue(verdict["ok"], verdict["reasons"][:3])

    def test_legacy_signature_cannot_be_relabelled_as_domain_signed(self):
        """The attack this wiring closes: take an untagged signature, claim it was domain-signed."""
        blocks = self._blocks()
        blk = blocks[0]
        claim = {k: v for k, v in blk.items() if k not in ("sig", "block_hash")}
        canonical = _canonical(claim)
        legacy_sig = self.priv.sign(canonical)          # signed without the tag
        blk["sig"] = legacy_sig.hex()
        blk["sig_domain"] = D.TAGS["block"]             # but claims the tag
        blk["block_hash"] = L._sha512_hex(bytes.fromhex(blk["prev_hash"]) + canonical + legacy_sig)
        self._write_blocks(blocks)
        verdict = L.verify(self.ledger, self.pub)
        self.assertFalse(verdict["ok"], "an untagged signature passed as domain-signed")
        self.assertTrue(any("domain signature verification failed" in r for r in verdict["reasons"]),
                        verdict["reasons"])

    # ---- cross-artefact, at the real APIs ------------------------------------------------
    def test_root_signature_is_not_a_block_signature(self):
        root_bytes = b'{"k": 2, "n": 3}'
        sig = D.sign(self.priv, "root", root_bytes)
        self.assertFalse(D.verify(self.pub, "block", root_bytes, sig))
        self.assertFalse(D.verify(self.pub, "manifest", root_bytes, sig))

    def test_manifest_signature_is_not_a_block_signature(self):
        bubble = os.path.join(self.tmp, "bubble")
        os.makedirs(bubble, exist_ok=True)
        manifest_path = os.path.join(bubble, "manifest.json")
        with open(manifest_path, "w", encoding="utf-8") as fh:
            json.dump({"version": 1, "stages": STAGES}, fh, indent=2, sort_keys=True)
        priv_path = os.path.join(self.tmp, "keys", "key.priv.pem")
        pub_path = os.path.join(self.tmp, "keys", "key.pub.pem")
        res = B.sign_manifest(bubble, priv_path)
        self.assertTrue(res["ok"])
        with open(manifest_path, "rb") as fh:
            manifest_bytes = fh.read()
        with open(os.path.join(bubble, "manifest.sig"), encoding="utf-8") as fh:
            sig = bytes.fromhex(fh.read().strip())
        self.assertFalse(D.verify(self.pub, "block", manifest_bytes, sig),
                         "a manifest signature verified as a block signature")
        self.assertTrue(D.verify(self.pub, "manifest", manifest_bytes, sig))
        verdict = B.verify_manifest(bubble, pub_path)
        self.assertTrue(verdict["ok"], verdict.get("reasons"))
        # An untagged legacy signature is refused by default and accepted only with opt-in.
        legacy = self.priv.sign(manifest_bytes)
        with open(os.path.join(bubble, "manifest.sig"), "w", encoding="utf-8") as fh:
            fh.write(legacy.hex())
        default = B.verify_manifest(bubble, pub_path)
        self.assertFalse(default["ok"], "an untagged manifest signature passed by default")
        opted = B.verify_manifest(bubble, pub_path, allow_legacy=True)
        self.assertTrue(opted["ok"], opted.get("reasons"))
        # allow_legacy accepts a correct untagged signature, never a forged one.
        forged = self.priv.sign(b"tampered manifest")
        with open(os.path.join(bubble, "manifest.sig"), "w", encoding="utf-8") as fh:
            fh.write(forged.hex())
        forged_opted = B.verify_manifest(bubble, pub_path, allow_legacy=True)
        self.assertFalse(forged_opted["ok"], "a forged legacy manifest signature was accepted")
        # A correctly domain-signed manifest still verifies when legacy signatures are allowed.
        self.assertTrue(B.sign_manifest(bubble, priv_path)["ok"])
        self.assertTrue(B.verify_manifest(bubble, pub_path, allow_legacy=True)["ok"])
        # A signature from another domain must not verify as a manifest signature.
        wrong_domain = D.sign(self.priv, "block", manifest_bytes)
        with open(os.path.join(bubble, "manifest.sig"), "w", encoding="utf-8") as fh:
            fh.write(wrong_domain.hex())
        self.assertFalse(B.verify_manifest(bubble, pub_path, allow_legacy=True)["ok"],
                         "a block-domain signature was accepted as a manifest signature")


if __name__ == "__main__":
    unittest.main()
