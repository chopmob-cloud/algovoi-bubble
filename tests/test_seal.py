# SPDX-License-Identifier: Apache-2.0
"""Acceptance gate for sats_seal.py - the signed evidence ledger that secures the
whole SATS pipeline (plan -> build -> test -> validate -> security -> hack -> bench).

The property under test: no artifact, verdict or stage can be altered, dropped,
reordered or self-certified without the mathematical acceptance predicate failing.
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


class SealBase(unittest.TestCase):
    def setUp(self) -> None:
        self.dir = tempfile.mkdtemp(prefix="seal-")
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.priv_path, self.pub_path = L.write_keypair(os.path.join(self.dir, "keys"))
        self.priv = L.load_priv(self.priv_path)
        self.pub = L.load_pub(self.pub_path)
        self.ledger = os.path.join(self.dir, "ledger.jsonl")
        self.artifacts = {}
        for st in STAGES:
            p = os.path.join(self.dir, f"{st}.txt")
            with open(p, "w", encoding="utf-8") as fh:
                fh.write(f"artifact for {st}\n")
            self.artifacts[st] = p
        self.blocks = []
        for st in STAGES:
            self.blocks.append(
                L.add_stage(
                    self.ledger,
                    self.priv,
                    stage=st,
                    artifact_path=self.artifacts[st],
                    gate_cmd=f"gate-{st}",
                    gate_rc=0,
                    gate_log_path=None,
                    model_id="gpt-oss:120b",
                    host="cg66",
                    residual_risk=0.001,
                )
            )

    def lines(self) -> list[dict]:
        with open(self.ledger, encoding="utf-8") as fh:
            return [json.loads(ln) for ln in fh if ln.strip()]

    def rewrite(self, blocks: list[dict]) -> None:
        with open(self.ledger, "w", encoding="utf-8") as fh:
            for b in blocks:
                fh.write(json.dumps(b, sort_keys=True) + "\n")


class SealTests(SealBase):
    def test_malformed_json_line_is_reported_as_a_failure_not_raised(self) -> None:
        with open(self.ledger, "w", encoding="utf-8") as fh:
            fh.write('{"trunc":\n')
        r = L.verify(self.ledger, self.pub)
        self.assertFalse(r["ok"])
        self.assertTrue(any("non-canonical" in x.lower() for x in r["reasons"]), r["reasons"])

    def test_valid_ledger_passes(self) -> None:
        r = L.verify(self.ledger, self.pub)
        self.assertTrue(r["ok"], r["reasons"])
        self.assertEqual(len(r["checks"]), len(STAGES))
        self.assertLessEqual(r["risk"], 0.05)

    def test_tampered_artifact_fails(self) -> None:
        with open(self.artifacts["security"], "a", encoding="utf-8") as fh:
            fh.write("injected\n")
        r = L.verify(self.ledger, self.pub)
        self.assertFalse(r["ok"])
        self.assertTrue(any("artifact" in x.lower() for x in r["reasons"]))

    def test_tampered_claim_fails(self) -> None:
        blocks = self.lines()
        blk = blocks[-1]
        blk["residual_risk"] = 0.002
        claim = {k: v for k, v in blk.items() if k not in ("sig", "block_hash")}
        canonical = L._canonical_bytes(claim)
        old_sig = bytes.fromhex(blk["sig"])
        blk["block_hash"] = L._sha512_hex(bytes.fromhex(blk["prev_hash"]) + canonical + old_sig)
        self.rewrite(blocks)
        r = L.verify(self.ledger, self.pub)
        self.assertFalse(r["ok"])
        self.assertTrue(any("signature verification failed" in x for x in r["reasons"]), r["reasons"])

    def test_dropped_stage_fails(self) -> None:
        blocks = self.lines()
        del blocks[3]
        self.rewrite(blocks)
        r = L.verify(self.ledger, self.pub)
        self.assertFalse(r["ok"])

    def test_reordered_stages_fail(self) -> None:
        blocks = self.lines()
        blocks[1], blocks[2] = blocks[2], blocks[1]
        prev = "0" * 128
        for i, blk in enumerate(blocks):
            blk["index"] = i
            blk["prev_hash"] = prev
            claim = {k: v for k, v in blk.items() if k not in ("sig", "block_hash")}
            canonical = L._canonical_bytes(claim)
            sig = D.sign(self.priv, "block", canonical)
            blk["sig"] = sig.hex()
            blk["block_hash"] = L._sha512_hex(bytes.fromhex(prev) + canonical + sig)
            prev = blk["block_hash"]
        self.rewrite(blocks)
        r = L.verify(self.ledger, self.pub)
        self.assertFalse(r["ok"])
        self.assertTrue(any("Stage order invalid" in x for x in r["reasons"]), r["reasons"])

    def test_wrong_key_fails(self) -> None:
        other = os.path.join(self.dir, "other")
        L.write_keypair(other)
        r = L.verify(self.ledger, L.load_pub(os.path.join(other, "key.pub.pem")))
        self.assertFalse(r["ok"])

    @unittest.skipUnless(os.name == "posix", "POSIX permission and symlink semantics")
    def test_write_keypair_replaces_existing_permissive_private_key(self) -> None:
        d = os.path.join(self.dir, "existing-keys")
        os.makedirs(d)
        p = os.path.join(d, "key.priv.pem")
        with open(p, "wb") as fh:
            fh.write(b"old material")
        os.chmod(p, 0o644)
        old_ino = os.stat(p).st_ino
        priv, pub = L.write_keypair(d)
        st = os.stat(priv)
        self.assertNotEqual(st.st_ino, old_ino,
                            "write_keypair wrote through the existing inode instead of replacing it")
        self.assertEqual(st.st_mode & 0o777, 0o600)
        L.load_priv(priv)
        L.load_pub(pub)

    @unittest.skipUnless(os.name == "posix", "POSIX permission and symlink semantics")
    def test_write_keypair_does_not_write_through_symlink(self) -> None:
        d = os.path.join(self.dir, "symlink-keys")
        os.makedirs(d)
        victim = os.path.join(self.dir, "victim.txt")
        with open(victim, "wb") as fh:
            fh.write(b"do not touch")
        os.chmod(victim, 0o644)
        os.symlink(victim, os.path.join(d, "key.priv.pem"))
        priv, pub = L.write_keypair(d)
        self.assertFalse(os.path.islink(priv))
        with open(victim, "rb") as fh:
            self.assertEqual(fh.read(), b"do not touch")
        self.assertEqual(os.stat(victim).st_mode & 0o777, 0o644)
        self.assertEqual(os.stat(priv).st_mode & 0o777, 0o600)
        L.load_priv(priv)
        L.load_pub(pub)

    def test_add_stage_waits_for_the_ledger_lock(self) -> None:
        import threading
        from unittest import mock

        ledger = os.path.join(self.dir, "lock-wait.jsonl")
        result: dict = {}

        def writer() -> None:
            try:
                result["block"] = L.add_stage(
                    ledger, self.priv, stage="plan", artifact_path=self.artifacts["plan"],
                    gate_cmd="gate-plan", gate_rc=0, gate_log_path=None,
                    model_id="m", host="h", residual_risk=0.001,
                )
            except BaseException as exc:
                result["error"] = exc

        original = L._load_last_block_hash
        called = threading.Event()

        def marker(path: str) -> str:
            called.set()
            return original(path)

        with mock.patch.object(L, "_load_last_block_hash", side_effect=marker):
            with L._ledger_lock(ledger):
                thread = threading.Thread(target=writer, daemon=True)
                thread.start()
                self.assertFalse(
                    called.wait(0.5),
                    "add_stage read the ledger while another writer held the lock")
            self.assertTrue(called.wait(5), "add_stage did not proceed after the lock was released")
            thread.join(5)
        self.assertFalse(thread.is_alive())
        self.assertNotIn("error", result)
        with open(ledger, encoding="utf-8") as fh:
            self.assertEqual(len([ln for ln in fh if ln.strip()]), 1)

    def test_a_root_relative_or_empty_stored_path_is_refused(self) -> None:
        for stored in (".", "", "sub/.."):
            with self.subTest(stored=stored):
                self.assertIsNone(L._resolve_path(stored, self.ledger))

    def test_ledger_lock_times_out_when_held(self) -> None:
        import threading
        from unittest import mock

        errors: list = []

        def second() -> None:
            try:
                with L._ledger_lock(self.ledger):
                    errors.append(RuntimeError("lock acquired while already held"))
            except BaseException as exc:
                errors.append(exc)

        with mock.patch.object(L, "LEDGER_LOCK_TIMEOUT", 0.2):
            with L._ledger_lock(self.ledger):
                thread = threading.Thread(target=second, daemon=True)
                thread.start()
                thread.join(5)
                self.assertFalse(thread.is_alive(), "second lock waited past the timeout")
        self.assertEqual(len(errors), 1)
        self.assertIsInstance(errors[0], L.SealError)

    def test_failed_gate_fails(self) -> None:
        ledger2 = os.path.join(self.dir, "ledger2.jsonl")
        for i, st in enumerate(STAGES):
            L.add_stage(
                ledger2,
                self.priv,
                stage=st,
                artifact_path=self.artifacts[st],
                gate_cmd=f"gate-{st}",
                gate_rc=(1 if st == "hack" else 0),
                gate_log_path=None,
                model_id="gpt-oss:120b",
                host="cg66",
                residual_risk=0.001,
            )
        r = L.verify(ledger2, self.pub)
        self.assertFalse(r["ok"])
        self.assertTrue(any("gate" in x.lower() for x in r["reasons"]))

    def test_risk_over_threshold_fails(self) -> None:
        ledger3 = os.path.join(self.dir, "ledger3.jsonl")
        for st in STAGES:
            L.add_stage(
                ledger3,
                self.priv,
                stage=st,
                artifact_path=self.artifacts[st],
                gate_cmd=f"gate-{st}",
                gate_rc=0,
                gate_log_path=None,
                model_id="gpt-oss:120b",
                host="cg66",
                residual_risk=0.5,
            )
        r = L.verify(ledger3, self.pub, tau=0.05)
        self.assertFalse(r["ok"])
        self.assertGreater(r["risk"], 0.05)

    def test_gate_log_tamper_fails(self) -> None:
        log = os.path.join(self.dir, "hack.log")
        with open(log, "w", encoding="utf-8") as fh:
            fh.write("ATTACK 1 transcript: BLOCKED (DecodeError)\nSUMMARY: 8/8 blocked\n")
        ledger5 = os.path.join(self.dir, "ledger5.jsonl")
        for st in STAGES:
            L.add_stage(
                ledger5,
                self.priv,
                stage=st,
                artifact_path=self.artifacts[st],
                gate_cmd=f"gate-{st}",
                gate_rc=0,
                gate_log_path=(log if st == "hack" else None),
                model_id="gpt-oss:120b",
                host="cg66",
                residual_risk=0.001,
            )
        r = L.verify(ledger5, self.pub)
        self.assertTrue(r["ok"], r["reasons"])
        with open(log, "a", encoding="utf-8") as fh:
            fh.write("SUMMARY: 0/8 blocked\n")
        r = L.verify(ledger5, self.pub)
        self.assertFalse(r["ok"])

    def test_incomplete_pipeline_fails(self) -> None:
        ledger4 = os.path.join(self.dir, "ledger4.jsonl")
        for st in STAGES[:4]:
            L.add_stage(
                ledger4,
                self.priv,
                stage=st,
                artifact_path=self.artifacts[st],
                gate_cmd=f"gate-{st}",
                gate_rc=0,
                gate_log_path=None,
                model_id="gpt-oss:120b",
                host="cg66",
                residual_risk=0.001,
            )
        r = L.verify(ledger4, self.pub)
        self.assertFalse(r["ok"])

    def test_non_canonical_line_refused_cleanly(self) -> None:
        # A non-canonical ledger line (here a duplicate key) must be refused with a
        # clean ok=False result naming the line, not crash verify() with an internal
        # UnboundLocalError surfaced as "Failed to read ledger".
        bad = os.path.join(self.dir, "bad.jsonl")
        with open(bad, "w", encoding="utf-8") as fh:
            fh.write('{"a": 1, "a": 2}\n')
        r = L.verify(bad, self.pub)
        self.assertFalse(r["ok"])
        self.assertTrue(any("non-canonical" in x.lower() for x in r["reasons"]))

    def test_stage_block_missing_subject_sha256_refused_cleanly(self) -> None:
        # A validly signed last stage block lacking subject_sha256 must be refused with the
        # artifact-hash reason, not KeyError from reading the key inside the signed claim.
        blocks = self.lines()
        b = blocks[-1]
        del b["subject_sha256"]
        claim = {k: v for k, v in b.items() if k not in ("sig", "block_hash")}
        canonical = L._canonical_bytes(claim)
        sig = L.D.sign(self.priv, "block", canonical)
        b["sig"] = sig.hex()
        b["block_hash"] = L._sha512_hex(bytes.fromhex(b["prev_hash"]) + canonical + sig)
        self.rewrite(blocks)
        r = L.verify(self.ledger, self.pub)
        self.assertFalse(r["ok"])
        self.assertTrue(any("artifact hash mismatch" in x for x in r["reasons"]), r["reasons"])

    def test_non_canonical_signature_hex_refused(self) -> None:
        # The signature hex must be canonical lowercase: bytes.fromhex is
        # case-insensitive and sig is excluded from the signed claim, so an
        # uppercase hex digit would otherwise verify unchanged and leave the
        # ledger byte-malleable in sig without detection.
        blocks = self.lines()
        sig = blocks[0]["sig"]
        j = next(i for i, c in enumerate(sig) if c in "abcdef")
        blocks[0]["sig"] = sig[:j] + sig[j].upper() + sig[j + 1:]
        self.rewrite(blocks)
        r = L.verify(self.ledger, self.pub)
        self.assertFalse(r["ok"])

    def test_blank_line_does_not_desync_block_index(self) -> None:
        # add_stage must index by block count, not raw line count: a blank
        # line otherwise inflates the stage index and collides with the
        # reproduction index (which counts parsed blocks).
        led = os.path.join(self.dir, "blank.jsonl")
        art = os.path.join(self.dir, "a.txt"); open(art, "w").write("x")
        gl = os.path.join(self.dir, "g.log"); open(gl, "w").write("ok\n")
        L.add_stage(led, self.priv, stage="plan", artifact_path=art, gate_cmd="g",
                    gate_rc=0, gate_log_path=gl, model_id="m", host="h", residual_risk=0.001)
        with open(led, "a") as f:
            f.write("\n")
        L.add_stage(led, self.priv, stage="build", artifact_path=art, gate_cmd="g",
                    gate_rc=0, gate_log_path=gl, model_id="m", host="h", residual_risk=0.001)
        blocks = [json.loads(x) for x in open(led) if x.strip()]
        self.assertEqual([b["index"] for b in blocks], [0, 1])


class HardeningTests(SealBase):
    def _resign_last(self, **changes):
        blocks = self.lines()
        b = blocks[-1]
        b.update(changes)
        claim = {k: v for k, v in b.items() if k not in ("sig", "block_hash")}
        canonical = L._canonical_bytes(claim)
        sig = L.D.sign(self.priv, "block", canonical)
        b["sig"] = sig.hex()
        b["block_hash"] = L._sha512_hex(bytes.fromhex(b["prev_hash"]) + canonical + sig)
        self.rewrite(blocks)

    def test_add_stage_rejects_out_of_range_residual_risk(self) -> None:
        for bad in (-0.1, 1.1, float("nan"), float("inf"), "0.5", True):
            with self.subTest(bad=bad):
                with self.assertRaises(L.SealError):
                    L.add_stage(
                        os.path.join(self.dir, "bad-risk.jsonl"), self.priv, stage="plan",
                        artifact_path=self.artifacts["plan"], gate_cmd="g", gate_rc=0,
                        gate_log_path=None, model_id="m", host="h", residual_risk=bad,
                    )

    def test_verify_rejects_signed_out_of_range_residual_risk(self) -> None:
        for bad in (-1.0, 1.5, True, "0.5"):
            with self.subTest(bad=bad):
                self._resign_last(residual_risk=bad)
                r = L.verify(self.ledger, self.pub)
                self.assertFalse(r["ok"])
                self.assertTrue(any("invalid residual_risk" in x for x in r["reasons"]), r["reasons"])

    def test_verify_rejects_signed_string_residual_risk(self) -> None:
        self._resign_last(residual_risk="-inf")
        r = L.verify(self.ledger, self.pub)
        self.assertFalse(r["ok"])
        self.assertTrue(any("invalid residual_risk" in x for x in r["reasons"]))

    def test_verify_rejects_a_non_finite_residual_risk_literal(self) -> None:
        raw = open(self.ledger, encoding="utf-8").read().replace('"residual_risk": 0.001',
                                                                   '"residual_risk": NaN', 1)
        with open(self.ledger, "w", encoding="utf-8", newline="") as fh:
            fh.write(raw)
        r = L.verify(self.ledger, self.pub)
        self.assertFalse(r["ok"])
        self.assertTrue(any("non-canonical" in x for x in r["reasons"]), r["reasons"])

    def test_verify_rejects_bad_tau(self) -> None:
        for bad in (-0.1, 1.1, float("nan"), "0.05", True):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    L.verify(self.ledger, self.pub, tau=bad)

    def test_add_stage_rejects_non_integer_gate_rc(self) -> None:
        for bad in (True, False, "0", 0.0, None):
            with self.subTest(bad=bad):
                with self.assertRaises(L.SealError):
                    L.add_stage(
                        os.path.join(self.dir, "bad-rc.jsonl"), self.priv, stage="plan",
                        artifact_path=self.artifacts["plan"], gate_cmd="g", gate_rc=bad,  # type: ignore[arg-type]
                        gate_log_path=None, model_id="m", host="h", residual_risk=0.001,
                    )

    def test_verify_rejects_bool_gate_rc(self) -> None:
        self._resign_last(gate_rc=False)
        r = L.verify(self.ledger, self.pub)
        self.assertFalse(r["ok"])
        self.assertTrue(any("gate_rc" in x for x in r["reasons"]))

    def test_verify_rejects_bad_min_reproductions(self) -> None:
        for bad in (0, -1, True, False, "2", 1.5):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    L.verify(self.ledger, self.pub, require_reproductions=True,
                             min_reproductions=bad)  # type: ignore[arg-type]

    def test_add_stage_refuses_non_canonical_ledger_tail(self) -> None:
        led = os.path.join(self.dir, "noncanonical.jsonl")
        with open(led, "w", encoding="utf-8") as fh:
            fh.write('{"block_hash": "%s", "block_hash": "%s"}\n' % ("a" * 128, "b" * 128))
        with self.assertRaises(L.SealError) as ctx:
            L.add_stage(
                led, self.priv, stage="plan", artifact_path=self.artifacts["plan"],
                gate_cmd="g", gate_rc=0, gate_log_path=None, model_id="m", host="h",
                residual_risk=0.001,
            )
        self.assertIn("duplicate key", str(ctx.exception))

    def test_add_stage_refuses_malformed_previous_block_hash(self) -> None:
        led = os.path.join(self.dir, "bad-prev.jsonl")
        with open(led, "w", encoding="utf-8") as fh:
            fh.write('{"block_hash": "not-a-128-hex-hash"}\n')
        with self.assertRaises(L.SealError):
            L.add_stage(
                led, self.priv, stage="plan", artifact_path=self.artifacts["plan"],
                gate_cmd="g", gate_rc=0, gate_log_path=None, model_id="m", host="h",
                residual_risk=0.001,
            )

    def test_a_non_object_ledger_line_is_reported_not_crashed(self) -> None:
        for line in ("5", "[]", '"text"'):
            with self.subTest(line=line):
                with open(self.ledger, "w", encoding="utf-8") as fh:
                    fh.write(line + "\n")
                r = L.verify(self.ledger, self.pub)
                self.assertFalse(r["ok"])
                self.assertTrue(any(
                    "not a JSON object" in x or "top level JSON value must be an object" in x
                    for x in r["reasons"]), r["reasons"])

    def test_store_path_rejects_a_path_verify_would_refuse(self) -> None:
        with self.assertRaises(L.SealError):
            L._store_path(os.path.join(self.dir, "bad\nname"), self.ledger)
        outside_dir = tempfile.mkdtemp(prefix="seal-outside-")
        self.addCleanup(shutil.rmtree, outside_dir, True)
        outside = os.path.join(outside_dir, "victim.txt")
        with open(outside, "w", encoding="utf-8") as fh:
            fh.write("outside\n")
        with self.assertRaises(L.SealError):
            L._store_path(outside, self.ledger)
        with self.assertRaises(L.SealError):
            L._store_path(os.path.join(outside_dir, "..", os.path.basename(outside_dir),
                                       "victim.txt"), self.ledger)
        link = os.path.join(self.dir, "link.txt")
        try:
            os.symlink(outside, link)
        except (OSError, NotImplementedError):
            return
        with self.assertRaises(L.SealError):
            L._store_path(link, self.ledger)

    def test_add_reproduction_requires_the_complete_stage_sequence(self) -> None:
        led = os.path.join(self.dir, "partial.jsonl")
        L.add_stage(led, self.priv, stage="plan", artifact_path=self.artifacts["plan"],
                    gate_cmd="g", gate_rc=0, gate_log_path=None, model_id="m", host="h",
                    residual_risk=0.001)
        log = os.path.join(self.dir, "partial.log")
        with open(log, "w", encoding="utf-8") as fh:
            fh.write("repro\n")
        digest = __import__("hashlib").sha256(open(log, "rb").read()).hexdigest()
        with self.assertRaises(ValueError):
            L.add_reproduction(led, self.priv, stage="plan", host="8020", verdict="PASS",
                               transcript_sha256=digest, transcript_path=log)
        self.assertEqual(sum(1 for _ in open(led, encoding="utf-8")), 1)

    @unittest.skipUnless(os.name == "posix", "symlink semantics are POSIX-only")
    def test_write_keypair_replaces_a_symlinked_public_key_without_touching_target(self) -> None:
        d = os.path.join(self.dir, "symlink-keys")
        os.makedirs(d)
        victim = os.path.join(self.dir, "victim.txt")
        with open(victim, "w", encoding="utf-8") as fh:
            fh.write("untouched")
        os.symlink(victim, os.path.join(d, "key.pub.pem"))
        _, pub_path = L.write_keypair(d)
        self.assertEqual(open(victim, encoding="utf-8").read(), "untouched")
        self.assertFalse(os.path.islink(pub_path))
        self.assertIsNotNone(L.load_pub(pub_path))

    def test_a_stage_without_a_valid_host_cannot_anchor_a_reproduction(self) -> None:
        self._resign_last(host="")
        log = os.path.join(self.dir, "hostless.log")
        with open(log, "w", encoding="utf-8") as fh:
            fh.write("repro\n")
        digest = __import__("hashlib").sha256(open(log, "rb").read()).hexdigest()
        L.add_reproduction(self.ledger, self.priv, stage="bench", host="8020",
                           verdict="PASS", transcript_sha256=digest, transcript_path=log)
        r = L.verify(self.ledger, self.pub, require_reproductions=True, min_reproductions=1)
        self.assertFalse(r["ok"])
        self.assertTrue(any("invalid host in stage" in x for x in r["reasons"]), r["reasons"])
        self.assertTrue(any("stage 'bench' has 0 distinct-host" in x for x in r["reasons"]), r["reasons"])

    def test_verify_refuses_wrong_typed_block_fields_without_crashing(self) -> None:
        self._resign_last(artifact_path=123)
        r = L.verify(self.ledger, self.pub)
        self.assertFalse(r["ok"])
        self.assertTrue(any("artifact_path escapes" in x for x in r["reasons"]), r["reasons"])
        self._resign_last(artifact_path=self.artifacts["bench"], stage=["not", "a", "string"])
        r = L.verify(self.ledger, self.pub)
        self.assertFalse(r["ok"])
        self.assertTrue(any("invalid stage" in x for x in r["reasons"]), r["reasons"])
        self.assertIsNone(L._resolve_path(123, self.ledger))  # type: ignore[arg-type]
        self.assertIsNone(L._resolve_path(["x"], self.ledger))  # type: ignore[arg-type]

    def test_add_reproduction_refuses_non_object_ledger_line(self) -> None:
        import hashlib
        led = os.path.join(self.dir, "scalar-ledger.jsonl")
        with open(led, "w", encoding="utf-8") as fh:
            for blk in self.lines():
                fh.write(json.dumps(blk, sort_keys=True) + "\n")
            fh.write("5\n")
        digest = hashlib.sha256(open(self.artifacts["plan"], "rb").read()).hexdigest()
        with self.assertRaises(L.SealError) as ctx:
            L.add_reproduction(led, self.priv, stage="plan", host="8020",
                               verdict="PASS", transcript_sha256=digest,
                               transcript_path=self.artifacts["plan"], model_id="x")
        self.assertTrue("not a JSON object" in str(ctx.exception)
                        or "top level JSON value must be an object" in str(ctx.exception),
                        str(ctx.exception))

    def test_add_reproduction_requires_a_transcript_file_and_full_hash(self) -> None:
        import hashlib
        log = os.path.join(self.dir, "t.log")
        with open(log, "w", encoding="utf-8") as fh:
            fh.write("evidence\n")
        digest = hashlib.sha256(open(log, "rb").read()).hexdigest()
        with self.assertRaises(ValueError) as ctx:
            L.add_reproduction(self.ledger, self.priv, stage="plan", host="8020",
                               verdict="PASS", transcript_sha256=digest)
        self.assertIn("transcript_path is required", str(ctx.exception))
        with self.assertRaises(ValueError) as ctx:
            L.add_reproduction(self.ledger, self.priv, stage="plan", host="8020",
                               verdict="PASS", transcript_sha256="ab",
                               transcript_path=log)
        self.assertIn("64 lowercase hex", str(ctx.exception))
        with self.assertRaises(ValueError) as ctx:
            L.add_reproduction(self.ledger, self.priv, stage="plan", host="8020",
                               verdict="PASS", transcript_sha256=digest.upper(),
                               transcript_path=log)
        self.assertIn("64 lowercase hex", str(ctx.exception))

    def test_verify_accepts_reproductions_from_distinct_hosts(self) -> None:
        import hashlib
        log = os.path.join(self.dir, "repro-ok.log")
        with open(log, "w", encoding="utf-8") as fh:
            fh.write("reproduced evidence\n")
        digest = hashlib.sha256(open(log, "rb").read()).hexdigest()
        for index, stage in enumerate(STAGES):
            L.add_reproduction(self.ledger, self.priv, stage=stage, host=f"verifier-{index}",
                               verdict="PASS", transcript_sha256=digest, transcript_path=log)
        r = L.verify(self.ledger, self.pub, require_reproductions=True, min_reproductions=1)
        self.assertTrue(r["ok"], r["reasons"])

    def test_verify_refuses_a_tampered_reproduction_transcript(self) -> None:
        import hashlib
        log = os.path.join(self.dir, "repro-tamper.log")
        with open(log, "w", encoding="utf-8") as fh:
            fh.write("reproduced evidence\n")
        digest = hashlib.sha256(open(log, "rb").read()).hexdigest()
        L.add_reproduction(self.ledger, self.priv, stage="plan", host="8020",
                           verdict="PASS", transcript_sha256=digest, transcript_path=log)
        with open(log, "ab") as fh:
            fh.write(b"tampered\n")
        r = L.verify(self.ledger, self.pub, require_reproductions=True, min_reproductions=1)
        self.assertFalse(r["ok"])
        self.assertTrue(any("transcript hash mismatch" in x for x in r["reasons"]), r["reasons"])

    def test_verify_refuses_a_signed_reproduction_with_no_transcript_path(self) -> None:
        import hashlib
        log = os.path.join(self.dir, "repro.log")
        with open(log, "w", encoding="utf-8") as fh:
            fh.write("reproduced\n")
        digest = hashlib.sha256(open(log, "rb").read()).hexdigest()
        L.add_reproduction(self.ledger, self.priv, stage="plan", host="8020",
                           verdict="PASS", transcript_sha256=digest, transcript_path=log)
        self._resign_last(transcript_path=None)
        r = L.verify(self.ledger, self.pub)
        self.assertFalse(r["ok"])
        self.assertTrue(any("transcript_path missing" in x for x in r["reasons"]))

    def test_duplicate_reproduction_host_is_not_a_distinct_host(self) -> None:
        import hashlib
        log = os.path.join(self.dir, "dup.log")
        with open(log, "w", encoding="utf-8") as fh:
            fh.write("reproduced\n")
        digest = hashlib.sha256(open(log, "rb").read()).hexdigest()
        for _ in range(2):
            L.add_reproduction(self.ledger, self.priv, stage="plan", host="8020",
                               verdict="PASS", transcript_sha256=digest, transcript_path=log)
        r = L.verify(self.ledger, self.pub, require_reproductions=True, min_reproductions=2)
        self.assertFalse(r["ok"])
        self.assertTrue(any("stage 'plan' has 1 distinct-host" in x for x in r["reasons"]))

    def test_two_hosts_sharing_one_transcript_count_as_two(self) -> None:
        import hashlib
        log = os.path.join(self.dir, "shared.log")
        with open(log, "w", encoding="utf-8") as fh:
            fh.write("shared transcript\n")
        digest = hashlib.sha256(open(log, "rb").read()).hexdigest()
        for stage in STAGES:
            for host in ("8020", "8021"):
                L.add_reproduction(self.ledger, self.priv, stage=stage, host=host,
                                   verdict="PASS", transcript_sha256=digest, transcript_path=log)
        r = L.verify(self.ledger, self.pub, require_reproductions=True, min_reproductions=2)
        self.assertTrue(r["ok"], r["reasons"])

    def test_a_reproduction_from_the_stage_host_is_not_counted(self) -> None:
        import hashlib
        log = os.path.join(self.dir, "same-host.log")
        with open(log, "w", encoding="utf-8") as fh:
            fh.write("same host\n")
        digest = hashlib.sha256(open(log, "rb").read()).hexdigest()
        L.add_reproduction(self.ledger, self.priv, stage="plan", host="cg66",
                           verdict="PASS", transcript_sha256=digest, transcript_path=log)
        r = L.verify(self.ledger, self.pub, require_reproductions=True, min_reproductions=1)
        self.assertFalse(r["ok"])
        self.assertTrue(any("stage 'plan' has 0 distinct-host" in x for x in r["reasons"]),
                        r["reasons"])

    def test_a_failed_or_unknown_verdict_is_not_counted(self) -> None:
        import hashlib
        log = os.path.join(self.dir, "verdict.log")
        with open(log, "w", encoding="utf-8") as fh:
            fh.write("verdict\n")
        digest = hashlib.sha256(open(log, "rb").read()).hexdigest()
        L.add_reproduction(self.ledger, self.priv, stage="plan", host="8020",
                           verdict="FAIL", transcript_sha256=digest, transcript_path=log)
        r = L.verify(self.ledger, self.pub, require_reproductions=True, min_reproductions=1)
        self.assertFalse(r["ok"])
        self.assertTrue(any("stage 'plan' has 0 distinct-host" in x for x in r["reasons"]),
                        r["reasons"])
        self.assertFalse(any("invalid verdict" in x for x in r["reasons"]), r["reasons"])

    def test_verify_refuses_a_signed_unknown_verdict(self) -> None:
        import hashlib
        log = os.path.join(self.dir, "unknown-verdict.log")
        with open(log, "w", encoding="utf-8") as fh:
            fh.write("reproduced\n")
        digest = hashlib.sha256(open(log, "rb").read()).hexdigest()
        L.add_reproduction(self.ledger, self.priv, stage="plan", host="8020",
                           verdict="PASS", transcript_sha256=digest, transcript_path=log)
        self._resign_last(verdict="MAYBE")
        r = L.verify(self.ledger, self.pub)
        self.assertFalse(r["ok"])
        self.assertTrue(any("invalid verdict" in x for x in r["reasons"]), r["reasons"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
