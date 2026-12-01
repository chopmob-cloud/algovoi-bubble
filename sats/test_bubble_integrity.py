"""Gate for d2b: a bubble must verify the transcripts it carries.

Found by the e2e attack harness: `transcript_missing` was not caught. `verify_bubble` calls
`sats_seal.verify(..., require_reproductions=False)`, so the reproduction blocks' transcript hashes are
never checked, and transcripts are not listed in `manifest["artifacts"]` either. Deleting
`transcripts/plan.json` from a signed bubble left it verifying — evidence suppression that the
toolchain reports as PASS.

The module under test is `seal_bubble.verify_bubble(out_dir)`, unchanged signature.
"""

from __future__ import annotations

import json
import os
import shutil
import tempfile
import unittest

import bubble_sign as B
import sats_seal as L
import seal_bubble as E
import verify_all as V

STAGES = list(L.REQUIRED_STAGES)


def build_bubble(base: str, *, transcripts: bool = True) -> tuple[str, str]:
    """A signed bubble plus the operator public key path."""
    keys = os.path.join(base, "keys")
    priv, pub = L.write_keypair(keys)
    priv_key = L.load_priv(priv)
    src = os.path.join(base, "src")
    for sub in ("artifacts", "logs", "transcripts", "keys"):
        os.makedirs(os.path.join(src, sub), exist_ok=True)
    for name in ("key.priv.pem", "key.pub.pem"):
        shutil.copy2(os.path.join(keys, name), os.path.join(src, "keys", name))
    ledger = os.path.join(src, "ledger.jsonl")
    for i, stage in enumerate(STAGES):
        art = os.path.join(src, "artifacts", f"{stage}.txt")
        with open(art, "w", encoding="utf-8") as fh:
            fh.write(f"{stage} {i}\n")
        log = os.path.join(src, "logs", f"{stage}.log")
        with open(log, "w", encoding="utf-8") as fh:
            fh.write(f"{stage}: ok\n")
        L.add_stage(ledger, priv_key, stage=stage, artifact_path=art, gate_cmd=f"gate-{stage}",
                    gate_rc=0, gate_log_path=log, model_id="fixture", host="fixture",
                    residual_risk=0.0)
    # reproductions come after the full stage sequence
    for i, stage in enumerate(STAGES):
        if transcripts:
            tr = os.path.join(src, "transcripts", f"{stage}.json")
            with open(tr, "w", encoding="utf-8") as fh:
                json.dump({"stage": stage, "ok": True}, fh)
            L.add_reproduction(ledger, priv_key, stage=stage, host="fixture", verdict="PASS",
                               transcript_sha256=L._sha256_hex(open(tr, "rb").read()),
                               transcript_path=tr, model_id="fixture")
    out = os.path.join(base, "bubble")
    E.emit(ledger, out)
    B.sign_manifest(out, priv)
    return out, pub


class BubbleIntegrityTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="integrity-")
        self.bubble, self.pub = build_bubble(self.tmp)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def transcript(self, name: str = "plan.json") -> str:
        return os.path.join(self.bubble, "transcripts", name)

    # ---- the bubble is intact ------------------------------------------------------------
    def test_intact_bubble_verifies(self):
        verdict = E.verify_bubble(self.bubble)
        self.assertTrue(verdict["ok"], f"a pristine bubble was rejected: {verdict['reasons']}")

    def test_relocated_bubble_verifies(self):
        """Verification must resolve paths inside the bubble, not wherever it was built."""
        moved = os.path.join(self.tmp, "moved", "elsewhere")
        os.makedirs(os.path.dirname(moved), exist_ok=True)
        shutil.copytree(self.bubble, moved)
        shutil.rmtree(self.bubble)
        verdict = E.verify_bubble(moved)
        self.assertTrue(verdict["ok"], f"a relocated bubble was rejected: {verdict['reasons'][:3]}")

    def test_bubble_without_reproductions_still_verifies(self):
        plain, _pub = build_bubble(os.path.join(self.tmp, "plain"), transcripts=False)
        verdict = E.verify_bubble(plain)
        self.assertTrue(verdict["ok"],
                        f"a ledger with no reproduction blocks must not be broken by this check: "
                        f"{verdict['reasons'][:3]}")

    # ---- the transcripts it carries ------------------------------------------------------
    def test_missing_transcript_is_rejected(self):
        os.remove(self.transcript())
        verdict = E.verify_bubble(self.bubble)
        self.assertFalse(verdict["ok"], "a bubble with a deleted transcript still verifies")
        joined = " ".join(verdict["reasons"]).lower()
        self.assertIn("transcript", joined, f"rejection does not name transcripts: {verdict['reasons']}")

    def test_altered_transcript_is_rejected(self):
        path = self.transcript()
        with open(path, "rb") as fh:
            original = fh.read()
        with open(path, "wb") as fh:
            fh.write(original.replace(b'"ok": true', b'"ok": false'))
        if open(path, "rb").read() == original:
            self.skipTest("fixture transcript did not contain the marker text")
        verdict = E.verify_bubble(self.bubble)
        self.assertFalse(verdict["ok"], "a bubble with altered transcript content still verifies")

    def test_every_reproduction_transcript_is_checked(self):
        """Deleting the last stage's transcript must fail as surely as the first."""
        os.remove(self.transcript(f"{STAGES[-1]}.json"))
        verdict = E.verify_bubble(self.bubble)
        self.assertFalse(verdict["ok"], "only the first transcript is checked")

    def test_transcript_outside_the_bubble_is_rejected(self):
        """A ledger path that climbs out of the bubble must not be followed."""
        ledger = os.path.join(self.bubble, "ledger.jsonl")
        with open(ledger, encoding="utf-8") as fh:
            lines = [json.loads(ln) for ln in fh if ln.strip()]
        for blk in lines:
            if blk.get("transcript_path"):
                blk["transcript_path"] = "../../escape.json"
                break
        with open(ledger, "w", encoding="utf-8") as fh:
            for blk in lines:
                fh.write(json.dumps(blk, sort_keys=True) + "\n")
        verdict = E.verify_bubble(self.bubble)
        self.assertFalse(verdict["ok"], "a transcript path escaping the bubble was accepted")

    # ---- the composition ----------------------------------------------------------------
    def test_verify_all_reports_the_missing_transcript(self):
        os.remove(self.transcript())
        res = V.scan(os.path.dirname(self.bubble), self.pub)
        self.assertFalse(res["ok"], "verify_all passed a bubble whose transcript was deleted")

    def test_artifact_tampering_still_rejected(self):
        """Regression guard: the checks that already worked must keep working."""
        art = os.path.join(self.bubble, "artifacts", f"{STAGES[0]}.txt")
        with open(art, "a", encoding="utf-8") as fh:
            fh.write("tampered\n")
        verdict = E.verify_bubble(self.bubble)
        self.assertFalse(verdict["ok"], "artifact integrity checking regressed")


if __name__ == "__main__":
    unittest.main()
