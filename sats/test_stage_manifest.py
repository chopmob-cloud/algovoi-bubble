"""Gate for stage_manifest.py — does each recorded stage actually have evidence behind it?

Run from sats/:  python -W ignore -m unittest test_stage_manifest
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest

EMPTY = hashlib.sha256(b"").hexdigest()


def block(stage, rc=0, log=None, sha="a" * 64, index=0):
    return {"kind": "stage", "index": index, "stage": stage, "artifact_path": "art/%s.md" % stage,
            "gate_cmd": "python -m unittest test_%s" % stage, "gate_rc": rc,
            "gate_log_path": ("logs/%s.log" % stage) if log is None else log, "gate_log_sha256": sha}


def ledger(*blocks, extra=()):
    path = os.path.join(tempfile.mkdtemp(), "ledger.jsonl")
    with open(path, "w", encoding="utf-8") as fh:
        for b in list(blocks) + list(extra):
            fh.write(json.dumps(b) + "\n")
    return path


def run(*args):
    return subprocess.run([sys.executable, "stage_manifest.py", *args], capture_output=True, text=True)


class EvidenceTests(unittest.TestCase):
    def test_a_quiet_stage_is_not_ok_and_says_why(self) -> None:
        import stage_manifest as S
        row = S.stages(ledger(block("security", sha=EMPTY)))[0]
        self.assertFalse(row["ok"])
        self.assertTrue(row["quiet"])
        self.assertIn("transcript is empty", "; ".join(row["problems"]))

    def test_a_nonzero_gate_is_not_ok(self) -> None:
        import stage_manifest as S
        row = S.stages(ledger(block("build", rc=1)))[0]
        self.assertFalse(row["ok"])
        self.assertIn("gate_rc=1", "; ".join(row["problems"]))

    def test_a_stage_without_a_transcript_path_is_not_ok(self) -> None:
        import stage_manifest as S
        b = block("plan")
        b["gate_log_path"] = None
        b["gate_log_sha256"] = None
        row = S.stages(ledger(b))[0]
        self.assertFalse(row["ok"])
        self.assertIn("no transcript", "; ".join(row["problems"]))

    def test_an_unhashed_transcript_is_not_ok(self) -> None:
        import stage_manifest as S
        b = block("test")
        b["gate_log_sha256"] = None
        row = S.stages(ledger(b))[0]
        self.assertFalse(row["ok"])
        self.assertIn("not hashed", "; ".join(row["problems"]))

    def test_a_fully_evidenced_ledger_passes(self) -> None:
        r = run(ledger(block("plan", index=0), block("build", index=1)))
        self.assertEqual(r.returncode, 0)
        self.assertIn("2 stage(s), 0 not evidenced", r.stdout)

    def test_a_bad_stage_is_named_in_the_summary_line(self) -> None:
        r = run(ledger(block("plan"), block("security", sha=EMPTY, index=1)))
        self.assertEqual(r.returncode, 1)
        self.assertIn("not evidenced: security", r.stdout)

    def test_a_real_ledger_block_has_no_kind_field_and_must_still_count(self) -> None:
        """The estate's own ledger records a stage with `stage`, not with `kind: stage`.

        A filter on `kind` finds nothing in the real pack and reports "no stages recorded" — a
        view that silently sees zero stages is worse than no view.
        """
        import stage_manifest as S
        real = {"index": 4, "stage": "security", "artifact_path": "sats_security_review.md",
                "gate_cmd": "python -m unittest -q test_security", "gate_rc": 0,
                "gate_log_path": "logs/security.log", "gate_log_sha256": "b" * 64,
                "block_hash": "c" * 128, "prev_hash": "d" * 128, "host": "cg66", "ts": "2026-12-01T00:00:00Z"}
        rows = S.stages(ledger(real))
        self.assertEqual([r["stage"] for r in rows], ["security"])

    def test_reproduction_blocks_are_not_stages(self) -> None:
        import stage_manifest as S
        rows = S.stages(ledger(block("plan"), extra=[{"kind": "reproduction", "stage": "repro"}]))
        self.assertEqual([r["stage"] for r in rows], ["plan"])


class InterfaceTests(unittest.TestCase):
    def test_the_table_has_a_verdict_column(self) -> None:
        import stage_manifest as S
        self.assertIn("verdict", S.render(S.stages(ledger(block("plan")))))

    def test_a_missing_ledger_is_named(self) -> None:
        missing = os.path.join(tempfile.mkdtemp(), "ghost.jsonl")
        r = run(missing)
        self.assertEqual(r.returncode, 2)
        self.assertIn(missing, r.stdout)

    def test_an_empty_ledger_says_so(self) -> None:
        r = run(ledger())
        self.assertEqual(r.returncode, 2)
        self.assertIn("no stages recorded", r.stdout)


class JsonTests(unittest.TestCase):
    """The table is for a reader; the pipeline needs the same rows as data."""

    def _json(self, *args):
        return run(*args)

    def test_json_mode_prints_one_object_with_counts(self) -> None:
        r = self._json(ledger(block("plan"), block("build")), "--json")
        self.assertEqual(r.returncode, 0)
        doc = json.loads(r.stdout)
        self.assertTrue(doc["ok"])
        self.assertEqual(doc["counts"]["stages"], 2)
        self.assertEqual(doc["counts"]["not_evidenced"], 0)
        self.assertEqual([x["stage"] for x in doc["stages"]], ["plan", "build"])

    def test_a_stage_without_evidence_is_counted_and_exits_one(self) -> None:
        r = self._json(ledger(block("plan"), block("security", sha=EMPTY)), "--json")
        self.assertEqual(r.returncode, 1)
        doc = json.loads(r.stdout)
        self.assertFalse(doc["ok"])
        self.assertEqual(doc["counts"]["not_evidenced"], 1)
        bad = [x for x in doc["stages"] if not x["ok"]]
        self.assertEqual([x["stage"] for x in bad], ["security"])

    def test_the_flag_may_come_before_the_path(self) -> None:
        r = self._json("--json", ledger(block("plan")))
        self.assertEqual(r.returncode, 0)
        self.assertEqual(json.loads(r.stdout)["counts"]["stages"], 1)

    def test_json_mode_prints_no_table(self) -> None:
        r = self._json(ledger(block("plan")), "--json")
        self.assertNotIn("verdict", r.stdout, "the table belongs to text mode")

    def test_a_missing_ledger_still_exits_two_and_says_where_it_looked(self) -> None:
        missing = os.path.join(tempfile.mkdtemp(), "ghost.jsonl")
        r = self._json(missing, "--json")
        self.assertEqual(r.returncode, 2)
        self.assertIn(missing, r.stdout)

    def test_an_unknown_flag_is_a_usage_error(self) -> None:
        r = self._json(ledger(block("plan")), "--yaml")
        self.assertEqual(r.returncode, 2)


if __name__ == "__main__":
    unittest.main()
