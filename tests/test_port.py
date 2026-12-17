# SPDX-License-Identifier: Apache-2.0
"""T1 gate: SATS-SEAL v1.3 — the ledger must travel.

A seal that only verifies on the machine that wrote it is an audit trail in name only.
Paths recorded in blocks must resolve relative to the ledger's own directory, so moving the
ledger (with its artifacts and transcripts) to another host still verifies; legacy absolute
paths keep working; a path that escapes the ledger root is refused.
"""
from __future__ import annotations

import json
import os
import shutil
import tempfile
import unittest

import sats_domain as D
import sats_seal as L

STAGES = ["plan", "build", "test", "validate", "security", "hack", "bench"]


class PortableBase(unittest.TestCase):
    def setUp(self) -> None:
        self.root = tempfile.mkdtemp(prefix="port-")
        self.addCleanup(shutil.rmtree, self.root, True)
        self.dir = os.path.join(self.root, "seal-a")
        os.makedirs(os.path.join(self.dir, "logs"))
        priv, pub = L.write_keypair(os.path.join(self.dir, "keys"))
        self.priv, self.pub = L.load_priv(priv), L.load_pub(pub)
        self.ledger = os.path.join(self.dir, "ledger.jsonl")
        for st in STAGES:
            art = os.path.join(self.dir, f"{st}.bin")
            with open(art, "wb") as fh:
                fh.write(st.encode() * 8)
            log = os.path.join(self.dir, "logs", f"{st}.log")
            with open(log, "w", encoding="utf-8") as fh:
                fh.write(f"Ran gate {st}\nOK\n")
            L.add_stage(self.ledger, self.priv, stage=st, artifact_path=art,
                        gate_cmd=f"gate-{st}", gate_rc=0, gate_log_path=log,
                        model_id="gpt-oss:120b", host="cg66", residual_risk=0.005)

    def reproduce(self) -> None:
        for st in STAGES:
            log = os.path.join(self.dir, "logs", f"{st}.log")
            L.add_reproduction(self.ledger, self.priv, stage=st, host="8020",
                               verdict="PASS", transcript_sha256=_sha(log),
                               transcript_path=log, model_id="gpt-oss:120b")


def _sha(path: str) -> str:
    import hashlib
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


class PortabilityTests(PortableBase):
    def test_ledger_verifies_after_move(self) -> None:
        self.reproduce()
        self.assertTrue(L.verify(self.ledger, self.pub, require_reproductions=True)["ok"])
        moved = os.path.join(self.root, "seal-b")
        shutil.move(self.dir, moved)
        r = L.verify(os.path.join(moved, "ledger.jsonl"), self.pub, require_reproductions=True)
        self.assertTrue(r["ok"], r["reasons"])

    def test_paths_are_stored_relative(self) -> None:
        self.reproduce()
        for line in open(self.ledger, encoding="utf-8"):
            b = json.loads(line)
            keys = (("artifact_path", "gate_log_path")
                    if b.get("kind", "stage") == "stage" else ("transcript_path",))
            for key in keys:
                v = b.get(key)
                self.assertTrue(v, f"{key} missing from block")
                self.assertFalse(os.path.isabs(v), f"{key} stored absolute: {v}")
                self.assertNotIn("\\", v, f"{key} not normalised: {v}")

    def test_missing_transcript_still_fails_after_move(self) -> None:
        self.reproduce()
        moved = os.path.join(self.root, "seal-missing")
        shutil.move(self.dir, moved)
        os.remove(os.path.join(moved, "logs", "hack.log"))
        r = L.verify(os.path.join(moved, "ledger.jsonl"), self.pub, require_reproductions=True)
        self.assertFalse(r["ok"])
        self.assertTrue(any("transcript file missing" in x for x in r["reasons"]), r["reasons"])

    def test_escape_path_refused(self) -> None:
        outside = os.path.join(self.root, "outside.bin")
        with open(outside, "wb") as fh:
            fh.write(b"Ran gate\nOK\n")
        self.reproduce()
        before = open(self.ledger, encoding="utf-8").read()
        relative = os.path.relpath(outside, self.dir)
        self.assertFalse(os.path.isabs(relative))
        for path in (outside, relative):
            with self.subTest(path=path):
                with self.assertRaises(L.SealError) as ctx:
                    L.add_reproduction(self.ledger, self.priv, stage="hack", host="8021",
                                       verdict="PASS", transcript_sha256=_sha(outside),
                                       transcript_path=path, model_id="x")
                self.assertIn("outside ledger root", str(ctx.exception))
                self.assertEqual(open(self.ledger, encoding="utf-8").read(), before,
                                 "refused reproduction modified the ledger")
        link = os.path.join(self.dir, "link-outside.bin")
        try:
            os.symlink(outside, link)
        except (OSError, NotImplementedError):
            self.skipTest("symlink creation is not supported on this platform")
        with self.assertRaises(L.SealError):
            L.add_reproduction(self.ledger, self.priv, stage="hack", host="8021",
                               verdict="PASS", transcript_sha256=_sha(outside),
                               transcript_path=link, model_id="x")
        self.assertEqual(open(self.ledger, encoding="utf-8").read(), before)

    def _rewrite_last_repro_absolute(self, abs_path: str) -> None:
        blocks = [json.loads(x) for x in open(self.ledger, encoding="utf-8") if x.strip()]
        b = blocks[-1]
        self.assertEqual(b["kind"], "reproduction")
        b["transcript_path"] = abs_path
        claim = {k: v for k, v in b.items() if k not in ("sig", "block_hash")}
        canonical = L._canonical_bytes(claim)
        sig = D.sign(self.priv, "block", canonical)
        b["sig"] = sig.hex()
        b["block_hash"] = L._sha512_hex(bytes.fromhex(b["prev_hash"]) + canonical + sig)
        with open(self.ledger, "w", encoding="utf-8", newline="") as fh:
            for blk in blocks:
                fh.write(json.dumps(blk, sort_keys=True) + "\n")

    def test_legacy_absolute_path_verifies(self) -> None:
        self.reproduce()
        log = os.path.abspath(os.path.join(self.dir, "logs", "bench.log"))
        self.assertTrue(os.path.isabs(log))
        self._rewrite_last_repro_absolute(log)
        r = L.verify(self.ledger, self.pub, require_reproductions=True)
        self.assertTrue(r["ok"], r["reasons"])

    def test_legacy_absolute_path_outside_root_is_refused(self) -> None:
        self.reproduce()
        outside = os.path.abspath(os.path.join(self.root, "outside.log"))
        with open(outside, "w", encoding="utf-8") as fh:
            fh.write("outside\n")
        self._rewrite_last_repro_absolute(outside)
        r = L.verify(self.ledger, self.pub, require_reproductions=True)
        self.assertFalse(r["ok"])
        self.assertTrue(any("escapes ledger root" in x for x in r["reasons"]), r["reasons"])

    def test_reproductions_survive_move(self) -> None:
        self.reproduce()
        moved = os.path.join(self.root, "seal-c")
        shutil.move(self.dir, moved)
        moved_ledger = os.path.join(moved, "ledger.jsonl")
        # the transcript that moved with the ledger must still hash correctly
        r = L.verify(moved_ledger, self.pub, require_reproductions=True)
        self.assertTrue(r["ok"], r["reasons"])
        with open(os.path.join(moved, "logs", "test.log"), "a", encoding="utf-8") as fh:
            fh.write("tampered after move\n")
        r = L.verify(moved_ledger, self.pub, require_reproductions=True)
        self.assertFalse(r["ok"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
