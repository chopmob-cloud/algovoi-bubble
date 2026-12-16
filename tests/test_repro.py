# SPDX-License-Identifier: Apache-2.0
"""Gate for SATS-SEAL v1.1: independent reproduction.

A stage PASS is only worth what a second host can confirm. With
`require_reproductions=True`, every stage must carry at least one PASS
reproduction recorded by a host other than the one that produced the stage,
bound to that stage's block hash, with its transcript hashed.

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
    def test_independent_reproduction_passes(self) -> None:
        self.reproduce_all()
        r = L.verify(self.ledger, self.pub, require_reproductions=True)
        self.assertTrue(r["ok"], r["reasons"])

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
        blocks[-1]["transcript_sha256"] = "d" * 64
        self.rewrite(blocks)
        r = L.verify(self.ledger, self.pub, require_reproductions=True)
        self.assertFalse(r["ok"])

    def test_repro_for_unknown_stage_is_refused(self) -> None:
        # refusing at write time is the defence; nothing may be appended
        before = len(self.lines())
        with self.assertRaises(Exception):
            self.add_repro("deploy", host="8021")
        self.assertEqual(len(self.lines()), before)

    def test_repro_before_stages_fails(self) -> None:
        # take a well-formed reproduction, then move it ahead of the stage sequence
        self.reproduce_all()
        blocks = self.lines()
        repro = blocks.pop()
        blocks.insert(0, repro)
        self.rewrite(blocks)
        r = L.verify(self.ledger, self.pub, require_reproductions=True)
        self.assertFalse(r["ok"])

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

    def test_missing_transcript_file_fails(self) -> None:
        ghost = os.path.join(self.dir, "ghost.log")
        for st in STAGES:
            L.add_reproduction(self.ledger, self.priv, stage=st, host="8020",
                               verdict="PASS", transcript_sha256="a" * 64,
                               transcript_path=ghost, model_id="x")
        r = L.verify(self.ledger, self.pub, require_reproductions=True)
        self.assertFalse(r["ok"])


    def test_duplicate_host_does_not_count_twice(self) -> None:
        self.reproduce_all(host="8020")
        self.reproduce_all(host="8020")
        r = L.verify(self.ledger, self.pub, require_reproductions=True, min_reproductions=2)
        self.assertFalse(r["ok"])
        self.assertTrue(any("has 1 independent" in x for x in r["reasons"]))


if __name__ == "__main__":
    unittest.main(verbosity=2)
