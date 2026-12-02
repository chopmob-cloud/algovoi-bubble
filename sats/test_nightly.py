"""Gate for d1d: one nightly operation that cannot leave a broken bubble behind.

Sealing, emitting, signing and verifying are four scripts. Run by hand they get skipped; run in
sequence without a check they can publish a bubble that does not verify, and the archive then holds
evidence nobody has checked. The nightly does all four and refuses to keep its own output when it
fails.

The module under test is `nightly`:

    run(ledger_path, archive_root, operator_priv_path, operator_pub_path, stamp=None) -> dict
    main(argv) -> int
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

import bubble_sign as B
import sats_seal as L
import seal_bubble as E
import verify_all as V

try:
    import nightly as N
except Exception as exc:  # noqa: BLE001
    raise SystemExit(f"nightly did not import: {exc}")


STAGES = list(L.REQUIRED_STAGES)


def build_ledger(base: str, *, tamper: bool = False) -> tuple[str, str, str, str]:
    """Returns (ledger, priv_path, pub_path, src_dir)."""
    src = os.path.join(base, "src")
    os.makedirs(os.path.join(src, "artifacts"), exist_ok=True)
    os.makedirs(os.path.join(src, "logs"), exist_ok=True)
    os.makedirs(os.path.join(src, "keys"), exist_ok=True)
    priv_path, pub_path = L.write_keypair(os.path.join(src, "keys"))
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
                    residual_risk=0.0)
    if tamper:
        with open(ledger, encoding="utf-8") as fh:
            lines = fh.read().splitlines()
        blk = json.loads(lines[3])
        blk["stage"] = "validate" if blk.get("stage") != "validate" else "plan"
        lines[3] = json.dumps(blk, sort_keys=True)
        with open(ledger, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
    return ledger, priv_path, pub_path, src


class NightlyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="nightly-")
        self.ledger, self.priv, self.pub, self.src = build_ledger(self.tmp)
        self.archive = os.path.join(self.tmp, "archive")
        self.stamp = "2026-12-01"

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def bubble(self, stamp=None):
        return os.path.join(self.archive, stamp or self.stamp)

    # ---- the happy path ----------------------------------------------------------------
    def test_run_publishes_a_signed_bubble(self):
        res = N.run(self.ledger, self.archive, self.priv, self.pub, stamp=self.stamp)
        self.assertTrue(res["ok"], f"nightly failed: {res.get('reasons')}")
        b = self.bubble()
        for name in ("ledger.jsonl", "manifest.json", "manifest.sig", "key.pub.pem"):
            self.assertTrue(os.path.exists(os.path.join(b, name)), f"bubble has no {name}")
        self.assertTrue(B.verify_manifest(b, self.pub)["ok"], "bubble is not signed")

    def test_run_leaves_a_verifiable_archive(self):
        N.run(self.ledger, self.archive, self.priv, self.pub, stamp=self.stamp)
        res = V.scan(self.archive, self.pub)
        self.assertTrue(res["ok"], f"archive did not verify after the run: {res['reasons']}")
        self.assertEqual(res["count"], 1, "run logs must not be counted as bubbles")

    def test_run_records_a_log_entry(self):
        res = N.run(self.ledger, self.archive, self.priv, self.pub, stamp=self.stamp)
        log = os.path.join(self.archive, "_runs", f"{self.stamp}.json")
        self.assertTrue(os.path.exists(log), "no run log was written")
        with open(log, encoding="utf-8") as fh:
            entry = json.load(fh)
        self.assertTrue(entry["ok"])
        self.assertEqual(entry["stamp"], self.stamp)
        self.assertEqual(entry["bubbles"], 1)
        self.assertEqual(res["stamp"], self.stamp)

    def test_rerun_same_stamp_replaces_not_nests(self):
        N.run(self.ledger, self.archive, self.priv, self.pub, stamp=self.stamp)
        N.run(self.ledger, self.archive, self.priv, self.pub, stamp=self.stamp)
        entries = [e for e in os.listdir(self.bubble())]
        self.assertIn("manifest.json", entries)
        self.assertFalse([e for e in entries if e.startswith("manifest.json.")],
                         f"replacement left debris: {entries}")
        self.assertEqual(V.scan(self.archive, self.pub)["count"], 1, "re-run created a second bubble")

    # ---- refusals -----------------------------------------------------------------------
    def test_broken_ledger_publishes_nothing(self):
        bad, priv, pub, _ = build_ledger(os.path.join(self.tmp, "bad"), tamper=True)
        res = N.run(bad, self.archive, priv, pub, stamp=self.stamp)
        self.assertFalse(res["ok"], "a tampered ledger was published")
        self.assertTrue(res["reasons"], "refusal gave no reason")
        self.assertFalse(os.path.exists(os.path.join(self.bubble(), "manifest.json")),
                         "a refused run left a bubble behind")
        self.assertFalse(V.scan(self.archive, pub)["bubbles"], "a refused run left a bubble in the archive")

    def test_failed_run_does_not_destroy_the_previous_good_bubble(self):
        N.run(self.ledger, self.archive, self.priv, self.pub, stamp=self.stamp)
        good = os.path.join(self.bubble(), "manifest.json")
        with open(good, "rb") as fh:
            digest = fh.read()
        bad, priv, pub, _ = build_ledger(os.path.join(self.tmp, "bad2"), tamper=True)
        res = N.run(bad, self.archive, priv, pub, stamp=self.stamp)
        self.assertFalse(res["ok"])
        with open(good, "rb") as fh:
            self.assertEqual(fh.read(), digest, "a failed run replaced the previous good bubble")

    def test_failed_run_is_logged_as_failed(self):
        bad, priv, pub, _ = build_ledger(os.path.join(self.tmp, "bad3"), tamper=True)
        N.run(bad, self.archive, priv, pub, stamp=self.stamp)
        log = os.path.join(self.archive, "_runs", f"{self.stamp}.json")
        self.assertTrue(os.path.exists(log), "a failed run wrote no log entry")
        with open(log, encoding="utf-8") as fh:
            self.assertFalse(json.load(fh)["ok"], "a failed run was logged as ok")

    def test_missing_ledger_is_refused(self):
        res = N.run(os.path.join(self.tmp, "nope.jsonl"), self.archive, self.priv, self.pub,
                    stamp=self.stamp)
        self.assertFalse(res["ok"])

    def test_module_runs_as_a_script(self):
        """main() called in-process does not exercise the __main__ block or its imports."""
        script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "nightly.py")
        proc = subprocess.run([sys.executable, script, self.ledger, "--archive", self.archive,
                               "--priv", self.priv, "--pub", self.pub, "--stamp", self.stamp],
                              capture_output=True, text=True, timeout=120)
        self.assertEqual(proc.returncode, 0, f"script exit {proc.returncode}: {proc.stderr[-400:]}")
        self.assertIn(self.stamp, proc.stdout, f"no status line: {proc.stdout!r}")
        self.assertTrue(os.path.exists(os.path.join(self.bubble(), "manifest.sig")))

    def test_cli_exit_codes(self):
        self.assertEqual(N.main([self.ledger, "--archive", self.archive, "--priv", self.priv,
                                 "--pub", self.pub, "--stamp", self.stamp]), 0)
        bad, priv, pub, _ = build_ledger(os.path.join(self.tmp, "bad4"), tamper=True)
        self.assertEqual(N.main([bad, "--archive", self.archive, "--priv", priv, "--pub", pub,
                                 "--stamp", "2026-12-02"]), 1)


if __name__ == "__main__":
    unittest.main()


from slow import mark_slow_module as _mark_slow

_mark_slow(globals())
