"""T22 gate: the adversary harness.

Every attack must be caught by the real verifier, and the harness may not grade itself: this gate
re-runs the verifier on the mutated artefact and compares. `noop` is the control — a harness that
reports "caught" for a mutation that changed nothing is lying, and this gate fails it.
"""
from __future__ import annotations

import os
import re
import shutil
import tempfile
import unittest

import adversary as A
import bubble as B
import constellation as C
import sats_seal as L

ATTACKS = ["splice_foreign_block", "replay_block", "duplicate_block", "truncate_ledger",
           "repoint_child", "substitute_shard", "downgrade_k", "collapse_devices", "rewrite_audit"]


IO_REASON = re.compile(r"no such file|not found|failed to load|permission denied|traceback|"
                       r"cannot (open|find)|does not exist|is a directory", re.I)


def _material(rc: dict) -> list[str]:
    """The files the verifier must actually read. If they are gone, nothing was tested."""
    kind = rc["kind"]
    if kind == "constellation":
        return [os.path.join(rc["path"], "root.json")] + [os.path.join(d, "shard.bin") for d in rc["shards"]]
    return [rc["path"]]


def _recheck(rc: dict) -> dict:
    """The gate's own verification of the attacked artefact. Never trusts the harness's verdict."""
    kind = rc["kind"]
    if kind == "ledger":
        return L.verify(rc["path"], L.load_pub(rc["pub"]),
                        require_reproductions=True, min_reproductions=2)
    if kind == "bubble":
        return B.verify(rc["path"], rc["pub"])
    if kind == "constellation":
        return C.verify(rc["path"], rc["shards"])
    if kind == "audit":
        return C.verify_audit(rc["path"])
    raise AssertionError(f"unknown recheck kind {kind!r}")


class AdversaryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.root = tempfile.mkdtemp(prefix="adversary-")
        cls.fx = A.build_fixture(cls.root)

    @classmethod
    def tearDownClass(cls) -> None:
        shutil.rmtree(cls.root, True)

    # ---- fixture sanity -------------------------------------------------

    def test_fixture_verifies_clean(self) -> None:
        led = L.verify(self.fx["ledger"], L.load_pub(self.fx["ledger_pub"]),
                       require_reproductions=True, min_reproductions=2)
        self.assertTrue(led["ok"], led["reasons"][:3])
        bub = B.verify(self.fx["merged"], self.fx["merged_pub"])
        self.assertTrue(bub["ok"], bub["reasons"][:3])
        con = C.verify(self.fx["root"], self.fx["shards"])
        self.assertTrue(con["ok"], con["reasons"][:3])
        aud = C.verify_audit(self.fx["audit"])
        self.assertTrue(aud["ok"], aud["reasons"][:3])

    def test_attack_list_is_complete(self) -> None:
        self.assertIn("noop", A.ATTACKS)
        for name in ATTACKS:
            self.assertIn(name, A.ATTACKS)

    # ---- the control ----------------------------------------------------

    def test_noop_is_not_a_catch(self) -> None:
        res = A.run(self.root, "noop")
        self.assertFalse(res["caught"], "a mutation that changes nothing must not be reported as caught")
        self.assertTrue(_recheck(res["recheck"])["ok"], "the control must still verify clean")

    # ---- every attack must land ----------------------------------------

    def test_every_attack_is_caught_by_the_real_verifier(self) -> None:
        for name in ATTACKS:
            with self.subTest(attack=name):
                res = A.run(self.root, name)
                self.assertTrue(res["caught"], f"{name}: harness did not report a catch")
                self.assertTrue(res["check"], f"{name}: no verifier reason given")
                for path in [res["recheck"]["path"]] + list(res["recheck"].get("shards") or []):
                    self.assertTrue(os.path.isabs(path), f"{name}: path is not absolute ({path})")
                for path in _material(res["recheck"]):
                    self.assertTrue(os.path.exists(path),
                                    f"{name}: attacked artefact is missing ({path}); an I/O failure is not a catch")
                verdict = _recheck(res["recheck"])
                self.assertFalse(verdict["ok"], f"{name}: the verifier still accepts the tampered object")
                reasons = verdict.get("reasons") or []
                self.assertTrue(reasons, f"{name}: verifier failed without a reason")
                self.assertIsNone(IO_REASON.search(reasons[0]),
                                  f"{name}: caught by an I/O error, not an integrity check: {reasons[0]}")

    def test_run_all_agrees(self) -> None:
        out = A.run_all(self.root)
        self.assertTrue(out["ok"], out)
        self.assertEqual(out["caught"], len(ATTACKS))
        self.assertEqual(out["missed"], [])
        self.assertEqual(len(out["results"]), len(ATTACKS) + 1)

    def test_reported_reason_matches_the_verifier(self) -> None:
        """The harness must report the verifier's own words, not a paraphrase it invented."""
        for name in ATTACKS:
            with self.subTest(attack=name):
                res = A.run(self.root, name)
                verdict = _recheck(res["recheck"])
                reasons = [r for r in verdict.get("reasons", []) if r]
                self.assertTrue(reasons, f"{name}: verifier gave no reasons")
                first = reasons[0]
                self.assertIsNone(IO_REASON.search(first),
                                  f"{name}: verifier's reason is an I/O error, not a verdict: {first}")
                self.assertTrue(
                    first in res["check"] or res["check"] in first,
                    f"{name}: harness reported {res['check']!r}, verifier said {first!r}",
                )

    # ---- the fabric must not be weakened by the harness ----------------

    def test_attacks_do_not_touch_the_original_fixture(self) -> None:
        """run() must mutate copies; the fixture itself keeps verifying afterwards."""
        for name in ATTACKS:
            A.run(self.root, name)
        led = L.verify(self.fx["ledger"], L.load_pub(self.fx["ledger_pub"]),
                       require_reproductions=True, min_reproductions=2)
        self.assertTrue(led["ok"], "the fixture was damaged by an attack run")
        con = C.verify(self.fx["root"], self.fx["shards"])
        self.assertTrue(con["ok"], "the constellation was damaged by an attack run")

    def test_missed_attack_is_reported_honestly(self) -> None:
        """A mutation the verifier tolerates must appear in `missed`, not be counted as caught."""
        res = A.run(self.root, "noop")
        self.assertFalse(res["caught"])
        out = A.run_all(self.root)
        self.assertNotIn("noop", out["missed"])
        self.assertEqual(out["missed"], [])


if __name__ == "__main__":
    unittest.main(verbosity=2)


from slow import mark_slow_module as _mark_slow

_mark_slow(globals())
