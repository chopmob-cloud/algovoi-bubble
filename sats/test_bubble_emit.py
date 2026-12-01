"""Gate for c2: sealing must emit a self-contained bubble, not a ledger full of relative paths.

A lone `ledger.jsonl` verifies only while the tree it was written in still exists. Copy it elsewhere
— which is exactly what you do when you hand evidence to someone — and every artifact reference
dangles. The bubble fixes that: the ledger, the public key, every artifact and gate log it names,
plus a manifest of their hashes.

The module under test is `seal_bubble`, with exactly two functions:

    emit(ledger_path, out_dir) -> dict
    verify_bubble(out_dir) -> dict
"""

from __future__ import annotations

import json
import os
import shutil
import tempfile
import unittest

import sats_seal as L

try:
    import seal_bubble as E
except Exception as exc:  # noqa: BLE001
    raise SystemExit(f"seal_bubble did not import: {exc}")


STAGES = list(L.REQUIRED_STAGES)


def build_ledger(base: str) -> str:
    """A complete 7-stage ledger with artifacts and gate logs beside it (relative stored paths)."""
    os.makedirs(os.path.join(base, "artifacts"), exist_ok=True)
    os.makedirs(os.path.join(base, "logs"), exist_ok=True)
    priv_path, pub_path = L.write_keypair(os.path.join(base, "keys"))
    priv = L.load_priv(priv_path)
    ledger = os.path.join(base, "ledger.jsonl")
    for i, stage in enumerate(STAGES):
        art = os.path.join(base, "artifacts", f"{stage}.txt")
        with open(art, "w", encoding="utf-8") as fh:
            fh.write(f"{stage} artifact {i}\n")
        log = os.path.join(base, "logs", f"{stage}.log")
        with open(log, "w", encoding="utf-8") as fh:
            fh.write(f"{stage}: ok\n")
        L.add_stage(ledger, priv, stage=stage, artifact_path=art, gate_cmd=f"gate-{stage}",
                    gate_rc=0, gate_log_path=log, model_id="fixture", host="fixture",
                    residual_risk=0.0)
    # reproductions come after the full stage sequence
    for stage in STAGES:
        tr = os.path.join(base, "transcripts", f"{stage}.json")
        os.makedirs(os.path.dirname(tr), exist_ok=True)
        with open(tr, "w", encoding="utf-8") as fh:
            fh.write(json.dumps({"stage": stage, "host": "fixture", "ok": True}))
        L.add_reproduction(ledger, priv, stage=stage, host="fixture", verdict="PASS",
                           transcript_sha256=L._sha256_hex(open(tr, "rb").read()),
                           transcript_path=tr, model_id="fixture")
    return ledger, pub_path


class BubbleEmitTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="bub-")
        self.ledger, self.pub = build_ledger(os.path.join(self.tmp, "src"))
        self.out = os.path.join(self.tmp, "bubble")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    # ---- the bubble ------------------------------------------------------------------
    def test_emit_produces_a_verifiable_bubble(self):
        res = E.emit(self.ledger, self.out)
        for name in ("ledger.jsonl", "manifest.json", "key.pub.pem"):
            self.assertTrue(os.path.exists(os.path.join(self.out, name)), f"bubble has no {name}")
        self.assertTrue(res["ok"])
        verdict = L.verify(os.path.join(self.out, "ledger.jsonl"),
                           L.load_pub(os.path.join(self.out, "key.pub.pem")),
                           require_reproductions=False)
        self.assertTrue(verdict["ok"], f"emitted bubble does not verify: {verdict['reasons']}")

    def test_bubble_carries_every_referenced_artifact(self):
        E.emit(self.ledger, self.out)
        with open(self.ledger, encoding="utf-8") as fh:
            blocks = [json.loads(line) for line in fh if line.strip()]
        referenced = set()
        for b in blocks:
            for key, value in b.items():
                if key.endswith("_path") and isinstance(value, str) and value:
                    referenced.add(value)
        missing = [p for p in referenced if not os.path.exists(os.path.join(self.out, p))]
        self.assertEqual(missing, [], f"bubble does not contain {missing}")

    def test_bubble_survives_being_moved(self):
        E.emit(self.ledger, self.out)
        moved = os.path.join(self.tmp, "moved")
        shutil.move(self.out, moved)
        verdict = E.verify_bubble(moved)
        self.assertTrue(verdict["ok"], f"bubble failed after relocation: {verdict['reasons']}")

    def test_bubble_outlives_its_source_tree(self):
        """The point of the exercise: delete the tree the ledger was written in."""
        E.emit(self.ledger, self.out)
        shutil.rmtree(os.path.join(self.tmp, "src"))
        verdict = E.verify_bubble(self.out)
        self.assertTrue(verdict["ok"], f"bubble depends on the source tree: {verdict['reasons']}")
        self.assertTrue(L.verify(os.path.join(self.out, "ledger.jsonl"),
                                 L.load_pub(os.path.join(self.out, "key.pub.pem")),
                                 require_reproductions=False)["ok"])

    def test_bubble_carries_reproduction_transcripts(self):
        """reproduction blocks name transcripts: a bubble without them cannot be re-verified."""
        E.emit(self.ledger, self.out)
        for stage in STAGES:
            path = os.path.join(self.out, "transcripts", f"{stage}.json")
            self.assertTrue(os.path.exists(path), f"transcript for {stage} missing from the bubble")
        verdict = E.verify_bubble(self.out)
        self.assertTrue(verdict["ok"], f"bubble with transcripts does not verify: {verdict['reasons'][:3]}")

    def test_emit_refuses_when_a_transcript_is_missing(self):
        os.remove(os.path.join(self.tmp, "src", "transcripts", f"{STAGES[2]}.json"))
        with self.assertRaises(ValueError):
            E.emit(self.ledger, self.out)
        self.assertFalse(os.path.exists(os.path.join(self.out, "manifest.json")))

    # ---- the attacks ------------------------------------------------------------------
    def test_tampered_artifact_is_caught(self):
        E.emit(self.ledger, self.out)
        victim = os.path.join(self.out, "artifacts", f"{STAGES[0]}.txt")
        with open(victim, "a", encoding="utf-8") as fh:
            fh.write("tampered\n")
        verdict = E.verify_bubble(self.out)
        self.assertFalse(verdict["ok"], "a modified artifact passed the manifest check")
        self.assertTrue(verdict["reasons"], "tamper detected with no reason given")

    def test_missing_artifact_is_caught(self):
        E.emit(self.ledger, self.out)
        os.remove(os.path.join(self.out, "logs", f"{STAGES[1]}.log"))
        verdict = E.verify_bubble(self.out)
        self.assertFalse(verdict["ok"], "a missing artifact passed verification")

    def test_tampered_ledger_is_caught(self):
        E.emit(self.ledger, self.out)
        path = os.path.join(self.out, "ledger.jsonl")
        with open(path, encoding="utf-8") as fh:
            lines = fh.read().splitlines()
        block = json.loads(lines[2])
        block["residual_risk"] = 0.001
        lines[2] = json.dumps(block, sort_keys=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
        verdict = E.verify_bubble(self.out)
        self.assertFalse(verdict["ok"], "a rewritten block passed verification")

    def test_emit_refuses_when_an_artifact_is_missing(self):
        os.remove(os.path.join(self.tmp, "src", "artifacts", f"{STAGES[3]}.txt"))
        with self.assertRaises(ValueError):
            E.emit(self.ledger, self.out)
        self.assertFalse(os.path.exists(os.path.join(self.out, "manifest.json")),
                         "a refused emit still wrote a manifest")


if __name__ == "__main__":
    unittest.main()
