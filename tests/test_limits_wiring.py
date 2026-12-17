# SPDX-License-Identifier: Apache-2.0
"""Gate for the E6 wiring: the caps have to bite at the boundary, not just exist as constants.

A limit module that nobody calls protects nothing. These tests drive the real seal and verifier with
hostile inputs and require refusal *before* the work happens:

- an artefact above the size cap is refused with a stat, not read;
- a ledger above the size cap is refused before a line is parsed;
- a ledger with more than MAX_BLOCKS blocks is refused mid-parse;
- a block whose stored `artifact_path` is `../../etc/passwd` — otherwise perfectly signed — is refused,
  because the path is validated as a string before it is joined to the root;
- legitimate paths still resolve, so the guard is not simply "refuse everything".
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import tempfile
import unittest
from unittest import mock

import sats_domain as D
import sats_limits as LIM
import sats_seal as L

STAGES = list(L.REQUIRED_STAGES)


class LimitWiringTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="limits-")
        self.src = os.path.join(self.tmp, "src")
        for sub in ("artifacts", "logs"):
            os.makedirs(os.path.join(self.src, sub), exist_ok=True)
        priv_path, pub_path = L.write_keypair(os.path.join(self.tmp, "keys"))
        self.priv = L.load_priv(priv_path)
        self.pub = L.load_pub(pub_path)
        self.ledger = os.path.join(self.src, "ledger.jsonl")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _stage(self, stage, size=16, name=None):
        art = os.path.join(self.src, "artifacts", name or f"{stage}.txt")
        with open(art, "wb") as fh:
            fh.write(b"x" * size)
        log = os.path.join(self.src, "logs", f"{stage}.log")
        with open(log, "w", encoding="utf-8") as fh:
            fh.write(f"{stage}: ok\n")
        return art

    # ---- artefact size ------------------------------------------------------------------
    def test_oversized_artefact_is_refused_before_it_is_read(self):
        """A sparse file of cap+1 bytes: if the guard used read() it would try to load 64 MB."""
        art = os.path.join(self.src, "artifacts", "huge.bin")
        with open(art, "wb") as fh:
            fh.truncate(LIM.MAX_ARTEFACT_BYTES + 1)
        log = os.path.join(self.src, "logs", "plan.log")
        with open(log, "w", encoding="utf-8") as fh:
            fh.write("ok\n")
        real_open = open

        class _NoRead:
            def __init__(self, fh):
                self._fh = fh
            def __enter__(self):
                return self
            def __exit__(self, *exc):
                self._fh.close()
            def fileno(self):
                return self._fh.fileno()
            def read(self, *args, **kwargs):
                raise AssertionError("oversized artefact was read before size refusal")

        def guarded_open(path, *args, **kwargs):
            fh = real_open(path, *args, **kwargs)
            if os.path.abspath(str(path)) == os.path.abspath(art):
                return _NoRead(fh)
            return fh

        with mock.patch("builtins.open", side_effect=guarded_open):
            with self.assertRaises(L.SealError) as ctx:
                L.add_stage(self.ledger, self.priv, stage="plan", artifact_path=art,
                            gate_cmd="g", gate_rc=0, gate_log_path=log,
                            model_id="fixture", host="fixture", residual_risk=0.0)
        # wording is the module's business; the behaviour is "refused, and no block written"
        self.assertTrue(str(ctx.exception).strip(), "refused without a reason")
        self.assertFalse(os.path.exists(self.ledger), "an oversized artefact still produced a block")

    def test_artefact_exactly_at_the_cap_is_accepted(self):
        art = os.path.join(self.src, "artifacts", "atcap.bin")
        with open(art, "wb") as fh:
            fh.truncate(LIM.MAX_ARTEFACT_BYTES)
        log = os.path.join(self.src, "logs", "plan.log")
        with open(log, "w", encoding="utf-8") as fh:
            fh.write("ok\n")
        blk = L.add_stage(self.ledger, self.priv, stage="plan", artifact_path=art,
                          gate_cmd="g", gate_rc=0, gate_log_path=log,
                          model_id="fixture", host="fixture", residual_risk=0.0)
        self.assertEqual(blk["index"], 0)

    # ---- ledger size and block count ----------------------------------------------------
    def test_oversized_ledger_is_refused_before_parsing(self):
        with open(self.ledger, "wb") as fh:
            fh.truncate(LIM.MAX_LEDGER_BYTES + 1)
        real_open = open

        def forbidden_open(path, *args, **kwargs):
            if os.path.abspath(str(path)) == os.path.abspath(self.ledger):
                raise AssertionError("oversized ledger was opened/parsed")
            return real_open(path, *args, **kwargs)

        with mock.patch("builtins.open", side_effect=forbidden_open):
            verdict = L.verify(self.ledger, self.pub)
        self.assertFalse(verdict["ok"])
        self.assertTrue(any("refused before parsing" in r for r in verdict["reasons"]), verdict["reasons"])

    def test_too_many_blocks_are_refused_mid_parse(self):
        # MAX_BLOCKS+50 minimal lines: refused at block MAX_BLOCKS+1 without reading the rest.
        with open(self.ledger, "w", encoding="utf-8", newline="") as fh:
            for i in range(LIM.MAX_BLOCKS + 50):
                fh.write(json.dumps({"index": i}) + "\n")
        real_open = open

        class _Counting:
            def __init__(self, fh):
                self._fh = fh
                self.count = 0
            def __enter__(self):
                return self
            def __exit__(self, *exc):
                self._fh.close()
            def __iter__(self):
                return self
            def __next__(self):
                if self.count >= LIM.MAX_BLOCKS + 1:
                    raise AssertionError("verify read past the block cap instead of refusing mid-parse")
                self.count += 1
                return next(self._fh)

        def counting_open(path, *args, **kwargs):
            fh = real_open(path, *args, **kwargs)
            if os.path.abspath(str(path)) == os.path.abspath(self.ledger):
                return _Counting(fh)
            return fh

        with mock.patch("builtins.open", side_effect=counting_open):
            verdict = L.verify(self.ledger, self.pub)
        self.assertFalse(verdict["ok"])
        self.assertTrue(any(f"refused at line {LIM.MAX_BLOCKS + 1}" in r for r in verdict["reasons"]), verdict["reasons"])

    def test_oversized_ledger_is_refused_before_load_last_hash_reads_it(self):
        with open(self.ledger, "wb") as fh:
            fh.write(b"x" * 100)
        real_open = open

        def forbidden_open(path, *args, **kwargs):
            if os.path.abspath(str(path)) == os.path.abspath(self.ledger):
                raise AssertionError("ledger opened before the size cap was checked")
            return real_open(path, *args, **kwargs)

        with mock.patch.object(LIM, "MAX_LEDGER_BYTES", 10):
            with mock.patch("builtins.open", side_effect=forbidden_open):
                with self.assertRaises(L.SealError) as ctx:
                    L._load_last_block_hash(self.ledger)
        self.assertIn("ledger size", str(ctx.exception))

    def test_oversized_ledger_is_refused_before_add_reproduction_parses_it(self):
        with open(self.ledger, "w", encoding="utf-8") as fh:
            fh.write("{}\n" + " " * 20 + "\n")
        art = self._stage("plan")
        with mock.patch.object(LIM, "MAX_LEDGER_BYTES", 10):
            with self.assertRaises(L.SealError) as ctx:
                L.add_reproduction(
                    self.ledger, self.priv, stage="plan", host="fixture", verdict="PASS",
                    transcript_sha256="a" * 64, transcript_path=art,
                )
        self.assertIn("ledger size", str(ctx.exception))

    def test_too_many_blocks_are_refused_on_the_write_paths(self):
        with open(self.ledger, "w", encoding="utf-8") as fh:
            fh.write("{}\n{}\n")
        art = self._stage("plan")
        with mock.patch.object(LIM, "MAX_BLOCKS", 1):
            with self.assertRaises(L.SealError) as ctx:
                L._load_last_block_hash(self.ledger)
            self.assertIn("block count", str(ctx.exception))
            with self.assertRaises(L.SealError) as ctx2:
                L.add_reproduction(
                    self.ledger, self.priv, stage="plan", host="fixture", verdict="PASS",
                    transcript_sha256="a" * 64, transcript_path=art,
                )
            self.assertIn("block count", str(ctx2.exception))

    def test_an_append_that_would_exceed_the_size_cap_is_refused(self):
        art = self._stage("plan")
        log = os.path.join(self.src, "logs", "plan.log")
        L.add_stage(
            self.ledger, self.priv, stage="plan", artifact_path=art, gate_cmd="g", gate_rc=0,
            gate_log_path=log, model_id="fixture", host="fixture", residual_risk=0.0,
        )
        current = os.path.getsize(self.ledger)
        build_art = self._stage("build")
        build_log = os.path.join(self.src, "logs", "build.log")
        with mock.patch.object(LIM, "MAX_LEDGER_BYTES", current + 1):
            with self.assertRaises(L.SealError) as ctx:
                L.add_stage(
                    self.ledger, self.priv, stage="build", artifact_path=build_art,
                    gate_cmd="g", gate_rc=0, gate_log_path=build_log,
                    model_id="fixture", host="fixture", residual_risk=0.0,
                )
        self.assertIn("size cap", str(ctx.exception))
        self.assertEqual(sum(1 for line in open(self.ledger, encoding="utf-8") if line.strip()), 1)

    def test_an_append_that_would_exceed_the_block_cap_is_refused(self):
        for stage in STAGES:
            art = self._stage(stage)
            log = os.path.join(self.src, "logs", f"{stage}.log")
            L.add_stage(
                self.ledger, self.priv, stage=stage, artifact_path=art, gate_cmd="g", gate_rc=0,
                gate_log_path=log, model_id="fixture", host="fixture", residual_risk=0.0,
            )
        art = self._stage("plan")
        with mock.patch.object(LIM, "MAX_BLOCKS", len(STAGES)):
            with self.assertRaises(L.SealError) as ctx:
                L.add_reproduction(
                    self.ledger, self.priv, stage="plan", host="fixture", verdict="PASS",
                    transcript_sha256=hashlib.sha256(b"x" * 16).hexdigest(), transcript_path=art,
                )
        self.assertIn("block cap", str(ctx.exception))
        self.assertEqual(
            sum(1 for line in open(self.ledger, encoding="utf-8") if line.strip()), len(STAGES)
        )

    def test_ledger_append_uses_lf_line_endings(self):
        art = self._stage("plan")
        log = os.path.join(self.src, "logs", "plan.log")
        L.add_stage(
            self.ledger, self.priv, stage="plan", artifact_path=art, gate_cmd="g", gate_rc=0,
            gate_log_path=log, model_id="fixture", host="fixture", residual_risk=0.0,
        )
        with open(self.ledger, "rb") as fh:
            blob = fh.read()
        self.assertNotIn(b"\r\n", blob)
        self.assertTrue(blob.endswith(b"\n"))

    def test_append_limit_counts_exact_encoded_bytes(self):
        with open(self.ledger, "wb") as fh:
            fh.write(b"12345\n")
        line = '{"x":"y"}'
        exact = len(b"12345\n") + len((line + "\n").encode("utf-8"))
        with mock.patch.object(LIM, "MAX_LEDGER_BYTES", exact):
            L._check_append_limits(self.ledger, line, 1)
        with mock.patch.object(LIM, "MAX_LEDGER_BYTES", exact - 1):
            with self.assertRaises(L.SealError):
                L._check_append_limits(self.ledger, line, 1)

    # ---- hostile stored paths -----------------------------------------------------------
    def _valid_block_with_path(self, stored_path: str) -> dict:
        if os.path.exists(self.ledger):
            os.remove(self.ledger)
        art = self._stage("plan")
        blk = L.add_stage(self.ledger, self.priv, stage="plan", artifact_path=art,
                          gate_cmd="g", gate_rc=0, gate_log_path=os.path.join(self.src, "logs", "plan.log"),
                          model_id="fixture", host="fixture", residual_risk=0.0)
        # re-sign the block with the hostile path so the *only* defect is the path itself
        claim = {k: v for k, v in blk.items() if k not in ("sig", "block_hash")}
        claim["artifact_path"] = stored_path
        canonical = L._canonical_bytes(claim)
        sig = D.sign(self.priv, "block", canonical)
        forged = dict(claim, sig=sig.hex(),
                      block_hash=L._sha512_hex(bytes.fromhex(claim["prev_hash"]) + canonical + sig))
        with open(self.ledger, "w", encoding="utf-8", newline="") as fh:
            fh.write(json.dumps(forged, sort_keys=True) + "\n")
        return forged

    def test_traversal_in_a_signed_block_is_refused(self):
        for hostile in ("../../etc/passwd", "/etc/passwd", "a/../../b", "C:/windows/win.ini",
                        "artifacts/CON", "artifacts/plan.txt" + "\x00"):
            self._valid_block_with_path(hostile)
            self.assertIsNone(L._resolve_path(hostile, self.ledger), hostile)
            verdict = L.verify(self.ledger, self.pub)
            self.assertFalse(verdict["ok"], f"a signed block with artifact_path={hostile!r} verified")
            self.assertTrue(any("artifact_path escapes ledger root" in r for r in verdict["reasons"]),
                            f"{hostile!r}: {verdict['reasons']}")

    def test_resolve_path_refuses_hostile_strings_and_keeps_legitimate_ones(self):
        self.assertIsNone(L._resolve_path("../../etc/passwd", self.ledger))
        self.assertIsNone(L._resolve_path("/etc/passwd", self.ledger))
        self.assertIsNone(L._resolve_path("a/\x00b", self.ledger))
        ok = L._resolve_path("artifacts/plan.txt", self.ledger)
        self.assertIsNotNone(ok)
        self.assertTrue(ok.endswith(os.path.join("artifacts", "plan.txt")))


if __name__ == "__main__":
    unittest.main()
