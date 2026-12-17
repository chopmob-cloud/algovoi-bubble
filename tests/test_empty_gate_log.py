# SPDX-License-Identifier: Apache-2.0
"""Gate: a gate log with no bytes is not evidence, and is refused at seal time.

The dot239 seal refuses an empty (or missing) gate log at the add_stage boundary
("Refuse at the boundary rather than rely on the reader to notice"), so an empty
transcript can never be recorded as a passed stage. The shipped 2026-12-01 pack's
block 4 (security) carries the sha256 of the empty string — the evidence that this
boundary matters. verify() also refuses an empty gate log at verification time, so
both the writer and the reader guard the boundary. A null gate_log_path (no log
recorded at all) is unchanged behaviour.
"""

import json
import os
import shutil
import tempfile
import unittest

import sats_seal as L

STAGES = ("plan", "build", "test", "validate", "security", "hack", "bench")


class EmptyGateLogTests(unittest.TestCase):
    def setUp(self) -> None:
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.priv_path, self.pub_path = L.write_keypair(os.path.join(self.dir, "k"))
        self.priv = L.load_priv(self.priv_path)
        self.pub = L.load_pub(self.pub_path)
        self.ledger = os.path.join(self.dir, "ledger.jsonl")
        os.makedirs(os.path.join(self.dir, "logs"), exist_ok=True)

    def _seal(self, empty_stage: str) -> None:
        for i, stage in enumerate(STAGES):
            art = os.path.join(self.dir, f"{stage}.txt")
            with open(art, "w", encoding="utf-8") as fh:
                fh.write(f"{stage} {i}\n")
            log = os.path.join(self.dir, "logs", f"{stage}.log")
            with open(log, "w", encoding="utf-8") as fh:
                if stage != empty_stage:
                    fh.write(f"{stage}: ok\n")
            L.add_stage(
                self.ledger,
                self.priv,
                stage=stage,
                artifact_path=art,
                gate_cmd=f"gate-{stage}",
                gate_rc=0,
                gate_log_path=log,
                model_id="fixture",
                host="fixture",
                residual_risk=0.005,
            )

    def test_empty_gate_log_is_refused(self) -> None:
        # dot239 contract: add_stage refuses the empty log at SEAL time, so the
        # empty security stage can never be sealed. Refused by name, on the stage
        # that is actually empty.
        with self.assertRaises(L.SealError) as cm:
            self._seal(empty_stage="security")
        msg = str(cm.exception)
        self.assertIn("gate log is empty", msg)
        self.assertIn("security", msg)
        after = [json.loads(ln) for ln in open(self.ledger, encoding="utf-8") if ln.strip()]
        self.assertEqual(len(after), STAGES.index("security"),
                         "the refused empty stage still appended a block")
        self.assertFalse(any(b.get("stage") == "security" for b in after))

    def test_missing_gate_log_is_refused(self) -> None:
        # The sibling boundary: a gate_log_path that does not exist is refused too.
        art = os.path.join(self.dir, "plan.txt")
        with open(art, "w", encoding="utf-8") as fh:
            fh.write("plan 0\n")
        with self.assertRaises(L.SealError) as cm:
            L.add_stage(
                self.ledger,
                self.priv,
                stage="plan",
                artifact_path=art,
                gate_cmd="gate-plan",
                gate_rc=0,
                gate_log_path=os.path.join(self.dir, "logs", "absent.log"),
                model_id="fixture",
                host="fixture",
                residual_risk=0.005,
            )
        self.assertIn("gate log does not exist", str(cm.exception))
        self.assertFalse(os.path.exists(self.ledger),
                         "a refused missing gate log still created the ledger")

    def test_non_empty_gate_logs_still_pass(self) -> None:
        """The control: the same ledger with every log carrying bytes."""
        self._seal(empty_stage="")
        r = L.verify(self.ledger, self.pub)
        self.assertTrue(r["ok"], r["reasons"])

    def test_null_gate_log_is_still_allowed(self) -> None:
        """A stage that records no log at all is unchanged behaviour."""
        for i, stage in enumerate(STAGES):
            art = os.path.join(self.dir, f"{stage}.txt")
            with open(art, "w", encoding="utf-8") as fh:
                fh.write(f"{stage} {i}\n")
            L.add_stage(
                self.ledger,
                self.priv,
                stage=stage,
                artifact_path=art,
                gate_cmd=f"gate-{stage}",
                gate_rc=0,
                gate_log_path=None,
                model_id="fixture",
                host="fixture",
                residual_risk=0.005,
            )
        r = L.verify(self.ledger, self.pub)
        self.assertTrue(r["ok"], r["reasons"])


    def test_verify_refuses_a_gate_log_emptied_after_sealing(self) -> None:
        self._seal(empty_stage="")
        security_log = os.path.join(self.dir, "logs", "security.log")
        open(security_log, "w").close()
        r = L.verify(self.ledger, self.pub)
        self.assertFalse(r["ok"])
        self.assertTrue(any("gate log is empty" in x for x in r["reasons"]))


if __name__ == "__main__":
    unittest.main()
