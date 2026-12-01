"""Gate: a recorded gate log with no bytes is not evidence.

`verify` compared the hash of each stage's gate log and accepted an empty file
because an empty file hashes to a known value (e3b0c442...). The shipped
security stage records exactly that, so a stage whose transcript is 0 bytes is
accepted as passed. A recorded log must carry output; a path that was never
recorded is already covered by the null-path branch.
"""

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
        self._seal(empty_stage="security")
        r = L.verify(self.ledger, self.pub)
        self.assertFalse(r["ok"])
        self.assertTrue(any("gate log is empty" in x for x in r["reasons"]), r["reasons"])
        # refused by name, on the stage that is actually empty
        self.assertTrue(any("security" in x for x in r["reasons"]), r["reasons"])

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


if __name__ == "__main__":
    unittest.main()
