# SPDX-License-Identifier: Apache-2.0
"""Gate for SATS-SEAL v1.1: distinct-host reproduction attestation.

With `require_reproductions=True`, every stage must carry at least one PASS
reproduction recorded by a host label other than the one that produced the stage,
bound to that stage's block hash, with its transcript hashed.

Trust boundary: one operator key signs every block, including reproductions. A
distinct `host` string is an operator-attested consistency label, not proof that a
second independent operator or machine exists; genuinely independent custody
requires separate keys or an external trust root.

The original 10 seal tests still run (backward compatible default), so this
file assumes sats_seal.py keeps `verify(..., require_reproductions=False)`
working exactly as before.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import tempfile
import unittest

import sats_domain as D
import sats_seal as L

STAGES = ["plan", "build", "test", "validate", "security", "hack", "bench"]


class ReproBase(unittest.TestCase):
    def setUp(self) -> None:
        self.dir = tempfile.mkdtemp(prefix="repro-")
        self.addCleanup(shutil.rmtree, self.dir, True)
        priv_path, pub_path = L.write_keypair(os.path.join(self.dir, "keys"))
        self.priv = L.load_priv(priv_path)
        self.pub = L.load_pub(pub_path)
        self.ledger = os.path.join(self.dir, "ledger.jsonl")
        self.arts = {}
        for st in STAGES:
            p = os.path.join(self.dir, f"{st}.bin")
            with open(p, "wb") as fh:
                fh.write(st.encode() * 4)
            self.arts[st] = p
        self.stage_blocks = {}
        for st in STAGES:
            self.stage_blocks[st] = L.add_stage(
                self.ledger, self.priv, stage=st, artifact_path=self.arts[st],
                gate_cmd=f"gate-{st}", gate_rc=0, gate_log_path=None,
                model_id="gpt-oss:120b", host="cg66", residual_risk=0.005,
            )
        self._repro_seq = 0

    def add_repro(self, stage: str, host: str = "8020", verdict: str = "PASS") -> dict:
        """Append a reproduction whose transcript exists and matches its recorded hash."""
        self._repro_seq += 1
        transcript = os.path.join(self.dir, f"transcript-{self._repro_seq}-{stage}-{host}.log")
        with open(transcript, "w", encoding="utf-8") as fh:
            fh.write(f"stage={stage} host={host} verdict={verdict} seq={self._repro_seq}\n")
        digest = hashlib.sha256(open(transcript, "rb").read()).hexdigest()
        return L.add_reproduction(
            self.ledger, self.priv, stage=stage, host=host, verdict=verdict,
            transcript_sha256=digest, transcript_path=transcript, model_id="gpt-oss:120b",
        )

    def reproduce_all(self, verdict: str = "PASS", host: str = "8020") -> None:
        for st in STAGES:
            self.add_repro(st, host=host, verdict=verdict)

    def lines(self) -> list[dict]:
        with open(self.ledger, encoding="utf-8") as fh:
            return [json.loads(x) for x in fh if x.strip()]

    def rewrite(self, blocks: list[dict]) -> None:
        with open(self.ledger, "w", encoding="utf-8") as fh:
            for b in blocks:
                fh.write(json.dumps(b, sort_keys=True) + "\n")


class ReproTests(ReproBase):
    def test_operator_attested_reproduction_passes(self) -> None:
        self.reproduce_all()
        r = L.verify(self.ledger, self.pub, require_reproductions=True)
        self.assertTrue(r["ok"], r["reasons"])

    def test_add_reproduction_waits_for_the_ledger_lock(self) -> None:
        import hashlib
        import threading
        from unittest import mock

        transcript = os.path.join(self.dir, "lock-transcript.log")
        with open(transcript, "w", encoding="utf-8") as fh:
            fh.write("lock test transcript\n")
        with open(transcript, "rb") as fh:
            digest = hashlib.sha256(fh.read()).hexdigest()
        result: dict = {}

        def writer() -> None:
            try:
                result["block"] = L.add_reproduction(
                    self.ledger, self.priv, stage="plan", host="8020", verdict="PASS",
                    transcript_sha256=digest, transcript_path=transcript, model_id="m",
                )
            except BaseException as exc:
                result["error"] = exc

        original = L._load_last_block_hash
        called = threading.Event()

        def marker(path: str) -> str:
            called.set()
            return original(path)

        with mock.patch.object(L, "_load_last_block_hash", side_effect=marker):
            with L._ledger_lock(self.ledger):
                thread = threading.Thread(target=writer, daemon=True)
                thread.start()
                self.assertFalse(
                    called.wait(0.5),
                    "add_reproduction read the ledger while another writer held the lock")
            self.assertTrue(called.wait(5),
                            "add_reproduction did not proceed after the lock was released")
            thread.join(5)
        self.assertFalse(thread.is_alive())
        self.assertNotIn("error", result)
        self.assertEqual(len(self.lines()), 8)

    def test_reproduction_with_unhashable_stage_is_rejected_without_crashing(self) -> None:
        self.reproduce_all()
        blocks = self.lines()
        b = blocks[-1]
        b["stage"] = []
        claim = {k: v for k, v in b.items() if k not in ("sig", "block_hash")}
        canonical = L._canonical_bytes(claim)
        sig = L.D.sign(self.priv, "block", canonical)
        b["sig"] = sig.hex()
        b["block_hash"] = L._sha512_hex(bytes.fromhex(b["prev_hash"]) + canonical + sig)
        self.rewrite(blocks)
        r = L.verify(self.ledger, self.pub, require_reproductions=True)
        self.assertFalse(r["ok"])
        self.assertTrue(any("invalid stage" in x for x in r["reasons"]), r["reasons"])

    def test_add_reproduction_refuses_stage_block_without_block_hash(self) -> None:
        blocks = self.lines()
        del blocks[0]["block_hash"]
        self.rewrite(blocks)
        digest = __import__("hashlib").sha256(open(self.arts["plan"], "rb").read()).hexdigest()
        before = open(self.ledger, encoding="utf-8").read()
        with self.assertRaises(L.SealError) as ctx:
            L.add_reproduction(
                self.ledger, self.priv, stage="plan", host="8020", verdict="PASS",
                transcript_sha256=digest, transcript_path=self.arts["plan"], model_id="x",
            )
        self.assertIn("block_hash", str(ctx.exception))
        self.assertEqual(open(self.ledger, encoding="utf-8").read(), before)

    def test_missing_reproduction_fails(self) -> None:
        self.add_repro("build", host="8020")
        r = L.verify(self.ledger, self.pub, require_reproductions=True)
        self.assertFalse(r["ok"])
        self.assertTrue(any("reproduc" in x.lower() for x in r["reasons"]))

    def test_same_host_reproduction_fails(self) -> None:
        self.reproduce_all(host="cg66")
        r = L.verify(self.ledger, self.pub, require_reproductions=True)
        self.assertFalse(r["ok"])

    def test_failed_verdict_fails(self) -> None:
        # every stage but hack reproduces cleanly; hack is only reproduced with FAIL
        for st in STAGES:
            if st != "hack":
                self.add_repro(st, host="8020", verdict="PASS")
        self.add_repro("hack", host="8021", verdict="FAIL")
        r = L.verify(self.ledger, self.pub, require_reproductions=True)
        self.assertFalse(r["ok"])

    def test_tampered_repro_transcript_fails(self) -> None:
        self.reproduce_all()
        blocks = self.lines()
        repro = [b for b in blocks if b.get("kind") == "reproduction"][0]
        transcript = os.path.join(self.dir, repro["transcript_path"])
        with open(transcript, "ab") as fh:
            fh.write(b"tampered\n")
        r = L.verify(self.ledger, self.pub, require_reproductions=True)
        self.assertFalse(r["ok"])
        self.assertTrue(any("transcript hash mismatch" in x for x in r["reasons"]), r["reasons"])

    def test_repro_for_unknown_stage_is_refused(self) -> None:
        # refusing at write time is the defence; nothing may be appended
        before = len(self.lines())
        with self.assertRaises(ValueError):
            self.add_repro("deploy", host="8021")
        self.assertEqual(len(self.lines()), before)

    def test_repro_before_stages_fails(self) -> None:
        # Build a validly re-chained and re-signed ledger whose reproduction comes before the stages.
        self.reproduce_all()
        blocks = self.lines()
        repro = blocks.pop()
        ordered = [repro] + blocks
        prev = "0" * 128
        for index, blk in enumerate(ordered):
            blk["index"] = index
            blk["prev_hash"] = prev
            claim = {k: v for k, v in blk.items() if k not in ("sig", "block_hash")}
            canonical = L._canonical_bytes(claim)
            sig = D.sign(self.priv, "block", canonical)
            blk["sig"] = sig.hex()
            blk["block_hash"] = L._sha512_hex(bytes.fromhex(prev) + canonical + sig)
            prev = blk["block_hash"]
        self.rewrite(ordered)
        r = L.verify(self.ledger, self.pub, require_reproductions=True)
        self.assertFalse(r["ok"])
        # A hash chain cannot bind a reproduction to a later stage block without changing the
        # stage hash, so a re-chained pre-stage reproduction must fail both binding and counting.
        self.assertTrue(any("subject_block mismatch" in x for x in r["reasons"]), r["reasons"])
        self.assertTrue(any("stage 'bench' has 0 distinct-host" in x for x in r["reasons"]),
                        r["reasons"])

    def test_reproduction_must_reference_its_stage_block_hash(self) -> None:
        self.reproduce_all()
        blocks = self.lines()
        blk = blocks[-1]
        blk["subject_block"] = "0" * 128
        claim = {k: v for k, v in blk.items() if k not in ("sig", "block_hash")}
        canonical = L._canonical_bytes(claim)
        sig = D.sign(self.priv, "block", canonical)
        blk["sig"] = sig.hex()
        blk["block_hash"] = L._sha512_hex(bytes.fromhex(blk["prev_hash"]) + canonical + sig)
        self.rewrite(blocks)
        r = L.verify(self.ledger, self.pub, require_reproductions=True)
        self.assertFalse(r["ok"])
        self.assertTrue(any("subject_block mismatch" in x for x in r["reasons"]), r["reasons"])

    def test_malformed_block_fails_not_raises(self) -> None:
        blocks = self.lines()
        del blocks[3]["block_hash"]
        self.rewrite(blocks)
        r = L.verify(self.ledger, self.pub, require_reproductions=True)
        self.assertFalse(r["ok"])

    def test_two_hosts_stronger(self) -> None:
        self.reproduce_all(host="8020")
        self.reproduce_all(host="8021")
        r = L.verify(self.ledger, self.pub, require_reproductions=True, min_reproductions=2)
        self.assertTrue(r["ok"], r["reasons"])

    def test_transcript_file_tamper_fails(self) -> None:
        log = os.path.join(self.dir, "t.log")
        with open(log, "w", encoding="utf-8") as fh:
            fh.write("Ran 25 tests\nOK\n")
        sha = hashlib.sha256(open(log, "rb").read()).hexdigest()
        for st in STAGES:
            L.add_reproduction(self.ledger, self.priv, stage=st, host="8020",
                               verdict="PASS", transcript_sha256=sha,
                               transcript_path=log, model_id="x")
        r = L.verify(self.ledger, self.pub, require_reproductions=True)
        self.assertTrue(r["ok"], r["reasons"])
        with open(log, "a", encoding="utf-8") as fh:
            fh.write("tampered\n")
        r = L.verify(self.ledger, self.pub, require_reproductions=True)
        self.assertFalse(r["ok"])

    def test_missing_transcript_file_is_refused_at_seal(self) -> None:
        ghost = os.path.join(self.dir, "ghost.log")
        with self.assertRaises(L.SealError):
            L.add_reproduction(self.ledger, self.priv, stage="plan", host="8020",
                               verdict="PASS", transcript_sha256="a" * 64,
                               transcript_path=ghost, model_id="x")

    def test_mismatched_transcript_digest_is_refused_at_seal(self) -> None:
        log = os.path.join(self.dir, "t.log")
        with open(log, "w", encoding="utf-8") as fh:
            fh.write("Ran 25 tests\nOK\n")
        with self.assertRaises(ValueError):
            L.add_reproduction(self.ledger, self.priv, stage="plan", host="8020",
                               verdict="PASS", transcript_sha256="a" * 64,
                               transcript_path=log, model_id="x")


    def test_duplicate_host_does_not_count_twice(self) -> None:
        self.reproduce_all(host="8020")
        self.reproduce_all(host="8020")
        r = L.verify(self.ledger, self.pub, require_reproductions=True, min_reproductions=2)
        self.assertFalse(r["ok"])
        self.assertTrue(any("stage 'plan' has 1 distinct-host" in x for x in r["reasons"]))


if __name__ == "__main__":
    unittest.main(verbosity=2)
