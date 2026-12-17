# SPDX-License-Identifier: Apache-2.0
"""Gate for key resolution: a ledger must never be judged under the wrong key.

The failure this prevents is the one that made a pack look forged: the shipped key belonged to epoch 2
and the ledger was sealed under epoch 1, so verification printed "signature verification failed".

    class LedgerKeyError(ValueError)
    resolve(ledger_path, candidates) -> {"anchor": path|None, "verified": bool, "tried": [paths], "reason": str}
    describe(ledger_path, candidates) -> str      # one line naming the key that sealed it

Rules: a candidate works only if the whole ledger verifies under it; the first working candidate is
returned; no working candidate is a *result* (verified False, reason says so), not an exception; an
unreadable or empty ledger raises LedgerKeyError.
"""

from __future__ import annotations

import os
import shutil
import tempfile
import unittest

def _estate() -> str:
    """The directory this module's own code lives in - never a parent that merely looks like an estate.

    Walking up from the cwd was a trap: with the edition copied to `/opt/sats/stage1`, the walk escaped
    to `/opt/sats`, appended it to sys.path, and the next test module imported from the *parent* copy -
    which discovery then rejected as "incorrectly imported". Staying local keeps one tree, one import.
    """
    here = os.path.dirname(os.path.abspath(__file__))
    for cand in (here, os.path.join(here, "sats")):
        if os.path.isfile(os.path.join(cand, "sats_seal.py")):
            return cand
    return here


import sys
sys.path.insert(0, _estate())   # the job's own file must win the import

import ledger_key as L   # noqa: E402
import sats_seal as S    # noqa: E402

def _make_fixture() -> str:
    """A self-contained seven-stage ledger sealed by a known key; no archive fixture needed."""
    tmp = tempfile.mkdtemp(prefix="ledger-key-")
    pack = os.path.join(tmp, "pack")
    os.makedirs(os.path.join(pack, "logs"), exist_ok=True)
    priv_path, pub_path = S.write_keypair(os.path.join(tmp, "keys"))
    priv = S.load_priv(priv_path)
    shutil.copyfile(pub_path, os.path.join(pack, "key.pub.pem"))
    stages = ["plan", "build", "test", "validate", "security", "hack", "bench"]
    for i, stage in enumerate(stages):
        art = os.path.join(pack, f"{stage}.txt")
        with open(art, "w", encoding="utf-8") as fh:
            fh.write(f"artifact {stage} {i}\n")
        log = os.path.join(pack, "logs", f"{stage}.log")
        with open(log, "w", encoding="utf-8") as fh:
            fh.write(f"{stage}: ok\n")
        S.add_stage(
            os.path.join(pack, "ledger.jsonl"), priv, stage=stage, artifact_path=art,
            gate_cmd=f"gate-{stage}", gate_rc=0, gate_log_path=log,
            model_id="fixture", host="fixture", residual_risk=0.001,
        )
    return pack


PACK = _make_fixture()
LEDGER = os.path.join(PACK, "ledger.jsonl")
GOOD = os.path.join(PACK, "key.pub.pem")


class ResolveTests(unittest.TestCase):
    def test_the_shipped_key_resolves(self) -> None:
        r = L.resolve(LEDGER, [GOOD])
        self.assertTrue(r["verified"])
        self.assertEqual(os.path.normcase(r["anchor"]), os.path.normcase(GOOD))

    def test_a_wrong_key_is_refused_by_name(self) -> None:
        d = tempfile.mkdtemp()
        priv, pub = S.write_keypair(d)
        r = L.resolve(LEDGER, [pub])
        self.assertFalse(r["verified"])
        self.assertIsNone(r["anchor"])
        self.assertTrue(r["reason"].strip(), "a refusal must say why")

    def test_the_wrong_key_comes_first_so_the_search_matters(self) -> None:
        d = tempfile.mkdtemp()
        _priv, pub = S.write_keypair(d)
        r = L.resolve(LEDGER, [pub, GOOD])
        self.assertTrue(r["verified"], "the search must continue past a candidate that fails")
        self.assertEqual(os.path.normcase(r["anchor"]), os.path.normcase(GOOD))
        self.assertEqual(len(r["tried"]), 2)

    def test_no_candidates_is_a_result_not_a_crash(self) -> None:
        r = L.resolve(LEDGER, [])
        self.assertFalse(r["verified"])
        self.assertTrue(r["reason"].strip(), "an empty key set must be explained, not silently unverified")

    def test_a_missing_ledger_is_refused_loudly(self) -> None:
        with self.assertRaises(L.LedgerKeyError):
            L.resolve(os.path.join(PACK, "no-such-ledger.jsonl"), [GOOD])

    def test_an_empty_ledger_is_refused_loudly(self) -> None:
        p = os.path.join(tempfile.mkdtemp(), "empty.jsonl")
        open(p, "w").close()
        with self.assertRaises(L.LedgerKeyError):
            L.resolve(p, [GOOD])

    def test_an_unreadable_ledger_is_refused_loudly(self) -> None:
        from unittest import mock
        with mock.patch("builtins.open", side_effect=PermissionError("denied")):
            with self.assertRaises(L.LedgerKeyError):
                L.resolve(LEDGER, [GOOD])

    def test_the_first_valid_candidate_is_returned(self) -> None:
        other = os.path.join(PACK, "later-valid.pub.pem")
        shutil.copyfile(GOOD, other)
        r = L.resolve(LEDGER, [GOOD, other])
        self.assertTrue(r["verified"])
        self.assertEqual(os.path.normcase(r["anchor"]), os.path.normcase(GOOD))
        self.assertEqual([os.path.normcase(p) for p in r["tried"]], [os.path.normcase(GOOD)])

    def test_all_verify_exceptions_are_a_verified_false_result(self) -> None:
        from unittest import mock
        with mock.patch.object(L.S, "verify", side_effect=RuntimeError("last candidate failed")):
            r = L.resolve(LEDGER, [GOOD])
        self.assertFalse(r["verified"])
        self.assertIsNone(r["anchor"])
        self.assertTrue(r["reason"].strip())
        self.assertEqual(len(r["tried"]), 1)

    def test_a_verify_exception_is_a_candidate_failure_not_fatal(self) -> None:
        from unittest import mock
        real = S.verify
        calls = []

        def flaky(path, pub):
            calls.append(path)
            if len(calls) == 1:
                raise RuntimeError("candidate failure")
            return real(path, pub)

        with mock.patch.object(L.S, "verify", side_effect=flaky):
            r = L.resolve(LEDGER, [GOOD, GOOD])
        self.assertTrue(r["verified"])
        self.assertEqual(len(r["tried"]), 2)


class DescribeTests(unittest.TestCase):
    def test_describe_names_the_key(self) -> None:
        line = L.describe(LEDGER, [GOOD])
        self.assertIn("verified under", line)
        self.assertIn(os.path.basename(GOOD), line)
        self.assertNotIn("not verified", line.lower())

    def test_describe_reports_the_successful_position_with_duplicate_candidates(self) -> None:
        from unittest import mock
        real = S.verify
        calls = []

        def fail_once(path, pub):
            calls.append(path)
            if len(calls) == 1:
                return {"ok": False}
            return real(path, pub)

        with mock.patch.object(L.S, "verify", side_effect=fail_once):
            line = L.describe(LEDGER, [GOOD, GOOD])
        self.assertIn("(candidate 2 of 2)", line, line)

    def test_describe_refuses_to_imply_a_key_when_none_fits(self) -> None:
        d = tempfile.mkdtemp()
        _p, pub = S.write_keypair(d)
        line = L.describe(LEDGER, [pub]).lower()
        self.assertIn("not verified", line, "an unattributed ledger must say so plainly")
        self.assertNotIn("verified under", line, "never imply a key that did not verify")
