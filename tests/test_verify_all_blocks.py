# SPDX-License-Identifier: Apache-2.0
"""Gate for d3b: `sats_seal.verify` must enforce every block, not only stage blocks.

Found by the property/fuzz harness. `verify` appends to `checks` only inside the
`kind == "stage"` branch, and computes

    overall_ok = (risk <= tau) and all(chk["ok"] for chk in checks) and (stage_order_seen == REQUIRED_STAGES)

Reproduction blocks never reach `checks`. Because reproductions are always appended after the stage
sequence, they are the tail of the ledger, so the *last* blocks are the unenforced ones: mutate a
reproduction's `host`, `ts`, `subject_block` or its `block_hash`, and `verify` returns `ok: True` while
its own `reasons` list says `block_hash mismatch at index 13; signature verification failed at index 13`.

Rule this gate enforces: **a non-empty `reasons` list means the ledger is not ok**, and every block in
the file gets a `checks` entry.
"""

from __future__ import annotations

import json
import os
import shutil
import tempfile
import unittest

import sats_domain as D
import sats_seal as L

STAGES = list(L.REQUIRED_STAGES)


def build(base: str, residual: float = 0.0) -> tuple[str, str]:
    """A complete ledger: 7 stage blocks, then 7 reproduction blocks."""
    src = os.path.join(base, "src")
    for sub in ("artifacts", "logs", "transcripts", "keys"):
        os.makedirs(os.path.join(src, sub), exist_ok=True)
    keys = os.path.join(base, "keys")
    priv_path, pub_path = L.write_keypair(keys)
    for name in ("key.priv.pem", "key.pub.pem"):
        shutil.copy2(os.path.join(keys, name), os.path.join(src, "keys", name))
    priv = L.load_priv(priv_path)
    ledger = os.path.join(src, "ledger.jsonl")
    for i, stage in enumerate(STAGES):
        art = os.path.join(src, "artifacts", f"{stage}.txt")
        with open(art, "w", encoding="utf-8") as fh:
            fh.write(f"{stage} {i}\n")
        log = os.path.join(src, "logs", f"{stage}.log")
        with open(log, "w", encoding="utf-8") as fh:
            fh.write(f"{stage}: ok\n")
        L.add_stage(ledger, priv, stage=stage, artifact_path=art, gate_cmd=f"gate-{stage}",
                    gate_rc=0, gate_log_path=log, model_id="fixture", host="fixture",
                    residual_risk=residual)
    for stage in STAGES:
        tr = os.path.join(src, "transcripts", f"{stage}.json")
        with open(tr, "w", encoding="utf-8") as fh:
            json.dump({"stage": stage, "ok": True}, fh)
        with open(tr, "rb") as fh:
            digest = L._sha256_hex(fh.read())
        L.add_reproduction(ledger, priv, stage=stage, host="verifier", verdict="PASS",
                           transcript_sha256=digest, transcript_path=tr, model_id="fixture")
    return ledger, pub_path


def blocks_of(ledger: str) -> list[dict]:
    with open(ledger, encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


def write_blocks(ledger: str, blocks: list[dict]) -> None:
    with open(ledger, "w", encoding="utf-8", newline="") as fh:
        for blk in blocks:
            fh.write(json.dumps(blk, sort_keys=True) + "\n")


class AllBlocksVerifiedTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="allblocks-")
        self.ledger, pub_path = build(self.tmp)
        self.pub = L.load_pub(pub_path)
        self.priv = L.load_priv(os.path.join(self.tmp, "src", "keys", "key.priv.pem"))
        self.pristine = blocks_of(self.ledger)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def mutate(self, index: int, field: str, value) -> dict:
        blocks = json.loads(json.dumps(self.pristine))
        blocks[index][field] = value
        write_blocks(self.ledger, blocks)
        return L.verify(self.ledger, self.pub)

    # ---- pristine -----------------------------------------------------------------------
    def test_pristine_ledger_is_ok(self):
        verdict = L.verify(self.ledger, self.pub)
        self.assertTrue(verdict["ok"], f"a freshly sealed ledger failed: {verdict['reasons'][:3]}")
        self.assertEqual(verdict["reasons"], [], "a clean ledger reported reasons")

    def test_every_block_gets_a_check(self):
        verdict = L.verify(self.ledger, self.pub)
        self.assertEqual(len(verdict["checks"]), len(self.pristine),
                         f"only {len(verdict['checks'])} of {len(self.pristine)} blocks were checked")

    # ---- the tail of the ledger ---------------------------------------------------------
    def test_last_block_is_enforced(self):
        verdict = self.mutate(len(self.pristine) - 1, "host", "attacker")
        self.assertFalse(verdict["ok"],
                         "mutating the final (reproduction) block is still accepted")
        self.assertTrue(verdict["reasons"], "the mutation produced no reason")

    def test_every_block_is_enforced(self):
        """Walk the whole ledger: mutating any single block must be rejected."""
        accepted = []
        for i, blk in enumerate(self.pristine):
            field = "host" if "host" in blk else "model_id"
            verdict = self.mutate(i, field, str(blk[field]) + "-tampered")
            if verdict["ok"]:
                accepted.append(i)
        write_blocks(self.ledger, self.pristine)
        self.assertEqual(accepted, [], f"blocks accepted after mutation: {accepted}")

    def test_last_block_hash_is_enforced(self):
        last = self.pristine[-1]["block_hash"]
        flipped = ("f" if last[0] != "f" else "e") + last[1:]
        verdict = self.mutate(len(self.pristine) - 1, "block_hash", flipped)
        self.assertFalse(verdict["ok"], "the final block_hash is not bound to anything")

    def test_last_block_timestamp_is_enforced(self):
        verdict = self.mutate(len(self.pristine) - 1, "ts", str(self.pristine[-1]["ts"]) + "-x")
        self.assertFalse(verdict["ok"], "the final block's timestamp is not bound")

    # ---- the invariant ------------------------------------------------------------------
    def mutate_signed(self, index: int, field: str, value) -> dict:
        """Change one field, refresh chain links and reproduction subjects, and re-sign every block."""
        blocks = json.loads(json.dumps(self.pristine))
        blocks[index][field] = value
        stage_hashes = {}
        for i, blk in enumerate(blocks):
            if i > 0:
                blk["prev_hash"] = blocks[i - 1]["block_hash"]
            if blk.get("kind") == "reproduction":
                st = blk.get("stage")
                if st in stage_hashes:
                    blk["subject_block"] = stage_hashes[st]
            claim = {k: v for k, v in blk.items() if k not in ("sig", "block_hash")}
            canonical = L._canonical_bytes(claim)
            sig = D.sign(self.priv, "block", canonical)
            blk["sig"] = sig.hex()
            blk["block_hash"] = L._sha512_hex(bytes.fromhex(claim["prev_hash"]) + canonical + sig)
            if blk.get("kind", "stage") == "stage":
                stage_hashes[blk.get("stage")] = blk["block_hash"]
        write_blocks(self.ledger, blocks)
        return L.verify(self.ledger, self.pub)

    def test_resigning_without_changes_keeps_the_ledger_valid(self) -> None:
        try:
            normal = self.mutate_signed(len(self.pristine) - 1, "host", self.pristine[-1]["host"])
            self.assertTrue(normal["ok"], normal["reasons"])
        finally:
            write_blocks(self.ledger, self.pristine)

    def test_semantic_mutations_with_valid_signatures_still_fail(self):
        """Targeted semantic guards refuse a re-signed ledger for their own reason."""
        cases = [
            (0, "gate_rc", 7, "gate_rc invalid"),
            (1, "residual_risk", 2.0, "invalid residual_risk"),
            (2, "artifact_path", "../escape.txt", "artifact_path escapes"),
            (len(self.pristine) - 1, "stage", "bogus", "invalid stage"),
            (len(self.pristine) - 1, "transcript_sha256", "0" * 64, "transcript hash mismatch"),
        ]
        try:
            for index, field, value, reason in cases:
                verdict = self.mutate_signed(index, field, value)
                self.assertFalse(verdict["ok"], f"index {index} field {field}: ok with a valid signature")
                self.assertTrue(any(reason in r for r in verdict["reasons"]),
                                f"index {index} field {field}: {verdict['reasons']}")
        finally:
            write_blocks(self.ledger, self.pristine)

    def test_truncated_stage_sequence_is_rejected(self):
        write_blocks(self.ledger, self.pristine[:6])
        verdict = L.verify(self.ledger, self.pub)
        self.assertFalse(verdict["ok"], "an incomplete stage sequence was accepted")

    def test_reproduction_policy_still_applies(self) -> None:
        """Turning reproductions on must still require them: a stage-only ledger fails."""
        blocks = [b for b in self.pristine if b.get("kind") != "reproduction"]
        write_blocks(self.ledger, blocks)
        self.assertTrue(L.verify(self.ledger, self.pub)["ok"],
                        "the stage-only ledger no longer passes by default")
        self.assertFalse(L.verify(self.ledger, self.pub, require_reproductions=True)["ok"],
                         "a ledger with no reproductions passed with require_reproductions=True")
        write_blocks(self.ledger, self.pristine)
        self.assertTrue(L.verify(self.ledger, self.pub, require_reproductions=True)["ok"],
                        f"a complete ledger was rejected with require_reproductions=True: "
                        f"{L.verify(self.ledger, self.pub, require_reproductions=True)['reasons'][:3]}")

    def test_risk_threshold_still_applies(self):
        risky, pub_path = build(os.path.join(self.tmp, "risky"), residual=0.1)
        self.assertTrue(L.verify(risky, L.load_pub(pub_path), tau=0.9)["ok"],
                        "a 0.1-per-stage ledger (cumulative ~0.52) was rejected under tau=0.9")
        verdict = L.verify(risky, L.load_pub(pub_path), tau=0.01)
        self.assertFalse(verdict["ok"], "tau=0.01 accepted a ledger with cumulative risk ~0.52")


if __name__ == "__main__":
    unittest.main()
