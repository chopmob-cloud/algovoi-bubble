"""Gate for d3: a property/fuzz harness over the SATS pipeline.

Deliverable: `fuzz_verify.py` in the supplied tree.

    run(cases=40, seed=0, workdir=None, verifier=None) -> dict
        ok              bool   every property held
        cases           int    cases executed (== cases)
        failures        list   [{"case": int, "kind": str, "detail": str}]
        kinds           dict   {kind: count}
        distinct_ledgers int   distinct ledger digests built
        elapsed_s       float

Each case builds a random signed ledger and asserts a property about `sats_seal.verify`:
a pristine ledger verifies; a mutated one does not. `verifier` defaults to `sats_seal.verify`
(same signature) so the harness can be pointed at a weakened verifier — that is how the gate proves
the harness is not vacuous.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

import sats_seal as L

HERE = os.path.dirname(os.path.abspath(__file__))


def load_module():
    import fuzz_verify  # noqa: PLC0415

    return fuzz_verify


def always_ok(ledger_path, pub, **kwargs):
    return {"ok": True, "checks": [], "risk": 0.0, "reasons": []}


def always_fail(ledger_path, pub, **kwargs):
    return {"ok": False, "checks": [], "risk": 1.0, "reasons": ["blind refusal"]}


class FuzzContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_module()
        cls.tmp = tempfile.mkdtemp(prefix="fuzz-gate-")

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def workdir(self, name: str) -> str:
        path = os.path.join(self.tmp, name)
        shutil.rmtree(path, ignore_errors=True)
        os.makedirs(path)
        return path

    # ---- shape -------------------------------------------------------------------------
    def test_report_shape(self):
        res = self.mod.run(cases=8, seed=7, workdir=self.workdir("shape"))
        for key in ("ok", "cases", "failures", "kinds", "distinct_ledgers", "elapsed_s"):
            self.assertIn(key, res, f"report is missing '{key}'")
        self.assertEqual(res["cases"], 8, "the harness did not run the number of cases asked for")
        self.assertIsInstance(res["failures"], list)
        self.assertIsInstance(res["ok"], bool)

    def test_cases_cover_both_directions(self):
        """A suite that only ever checks 'bad ledger is rejected' would pass with a verifier that
        refuses everything, so pristine and mutated cases must both be present."""
        res = self.mod.run(cases=12, seed=3, workdir=self.workdir("directions"))
        kinds = res["kinds"]
        self.assertEqual(kinds.get("pristine"), res["cases"],
                         f"every case must also be checked in its pristine form: {kinds}")
        mutated = {k: v for k, v in kinds.items() if k != "pristine"}
        self.assertGreaterEqual(len(mutated), 2, f"only one kind of mutation was exercised: {kinds}")
        self.assertEqual(sum(mutated.values()), res["cases"],
                         f"mutation counts do not add up to the case count: {kinds}")

    def test_ledgers_are_distinct(self):
        res = self.mod.run(cases=10, seed=11, workdir=self.workdir("distinct"))
        self.assertGreaterEqual(res["distinct_ledgers"], 8,
                                f"the harness rebuilt the same ledger over and over: "
                                f"{res['distinct_ledgers']} distinct out of {res['cases']}")

    def test_same_seed_same_report(self):
        a = self.mod.run(cases=8, seed=5, workdir=self.workdir("det-a"))
        b = self.mod.run(cases=8, seed=5, workdir=self.workdir("det-b"))
        self.assertEqual(a["failures"], b["failures"], "the harness is not deterministic for a seed")
        self.assertEqual(a["distinct_ledgers"], b["distinct_ledgers"])
        self.assertEqual(a["ok"], b["ok"])

    # ---- honesty: the harness must notice a verifier that stopped working -----------------
    def test_detects_a_verifier_that_accepts_everything(self):
        res = self.mod.run(cases=10, seed=2, workdir=self.workdir("weak"), verifier=always_ok)
        self.assertFalse(res["ok"], "a verifier that accepts every mutation was reported as healthy")
        self.assertGreaterEqual(len(res["failures"]), 1,
                                "no failure was recorded against a verifier that accepts everything")

    def test_detects_a_verifier_that_refuses_everything(self):
        res = self.mod.run(cases=10, seed=2, workdir=self.workdir("blind"), verifier=always_fail)
        self.assertFalse(res["ok"], "a verifier that refuses pristine ledgers was reported as healthy")
        kinds = {f["kind"] for f in res["failures"]}
        self.assertTrue(any("pristine" in k for k in kinds),
                        f"the pristine direction is not checked; failing kinds were {kinds}")

    def test_failures_name_the_case(self):
        res = self.mod.run(cases=8, seed=2, workdir=self.workdir("naming"), verifier=always_ok)
        for f in res["failures"]:
            self.assertIn("case", f)
            self.assertTrue(str(f.get("detail", "")).strip(), f"a failure carries no detail: {f}")
            self.assertIsInstance(f["case"], int)

    # ---- robustness and budget ----------------------------------------------------------
    def test_corrupt_workdir_does_not_raise(self):
        work = self.workdir("corrupt")
        with open(os.path.join(work, "ledger.jsonl"), "wb") as fh:
            fh.write(b"\x00\x01not a ledger\n{\"kind\":")
        res = self.mod.run(cases=4, seed=9, workdir=work)
        self.assertIsInstance(res.get("ok"), bool, "a corrupt workdir produced no verdict")

    def test_time_budget(self):
        started = time.time()
        res = self.mod.run(cases=40, seed=1, workdir=self.workdir("budget"))
        elapsed = time.time() - started
        self.assertLess(elapsed, 60.0, f"40 cases took {elapsed:.1f}s; the budget is 60s")
        self.assertLessEqual(res["elapsed_s"], elapsed + 1.0)
        self.assertTrue(res["ok"], f"the harness reports failures on healthy ledgers: {res['failures'][:3]}")

    def test_cli(self):
        work = self.workdir("cli")
        proc = subprocess.run(
            [sys.executable, "-W", "ignore", os.path.join(HERE, "fuzz_verify.py"),
             "--cases", "6", "--seed", "4", "--workdir", work],
            capture_output=True, text=True, timeout=180, cwd=HERE,
        )
        self.assertEqual(proc.returncode, 0,
                         f"CLI exited {proc.returncode}\nstdout:\n{proc.stdout[-2000:]}\n"
                         f"stderr:\n{proc.stderr[-2000:]}")
        report = json.loads(proc.stdout[proc.stdout.index("{"):])
        self.assertEqual(report["cases"], 6)
        self.assertTrue(report["ok"])


if __name__ == "__main__":
    unittest.main()


from slow import mark_slow_module as _mark_slow

_mark_slow(globals())
