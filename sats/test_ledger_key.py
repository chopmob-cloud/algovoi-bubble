"""Gate for key resolution: a ledger must never be judged under the wrong key.

The failure this prevents is the one that made a pack look forged: the shipped key belonged to epoch 2
and the ledger was sealed under epoch 1, so verification printed "signature verification failed".

    class LedgerKeyError(ValueError)
    resolve(ledger_path, candidates) -> {"key": path|None, "verified": bool, "tried": [paths], "reason": str}
    describe(ledger_path, candidates) -> str      # one line naming the key that sealed it

Rules: a candidate works only if the whole ledger verifies under it; the first working candidate is
returned; no working candidate is a *result* (verified False, reason says so), not an exception; an
unreadable or empty ledger raises LedgerKeyError.
"""

from __future__ import annotations

import os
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
import checkout  # noqa: E402

checkout.require_keys()   # the shipped ledger keys are host state, not part of the deploy
sys.path.append(_estate())   # the job's own file must win the import

import ledger_key as L   # noqa: E402
import sats_seal as S    # noqa: E402

def _pack() -> str:
    """Find the real day-pack wherever the runner put this file."""
    env = os.environ.get("LEDGER_PACK")
    if env and os.path.isdir(env):
        return env
    probe = os.getcwd()
    for _ in range(6):
        cand = os.path.join(probe, "archive", "2026-12-01")
        if os.path.isfile(os.path.join(cand, "ledger.jsonl")):
            return cand
        probe = os.path.dirname(probe)
    return os.path.join(os.getcwd(), "archive", "2026-12-01")


PACK = _pack()
LEDGER = os.path.join(PACK, "ledger.jsonl")
GOOD = os.path.join(PACK, "key.pub.pem")


class ResolveTests(unittest.TestCase):
    def test_the_shipped_key_resolves(self) -> None:
        r = L.resolve(LEDGER, [GOOD])
        self.assertTrue(r["verified"])
        self.assertEqual(os.path.normcase(r["key"]), os.path.normcase(GOOD))

    def test_a_wrong_key_is_refused_by_name(self) -> None:
        d = tempfile.mkdtemp()
        priv, pub = S.write_keypair(d)
        r = L.resolve(LEDGER, [pub])
        self.assertFalse(r["verified"])
        self.assertIsNone(r["key"])
        self.assertTrue(r["reason"].strip(), "a refusal must say why")

    def test_the_wrong_key_comes_first_so_the_search_matters(self) -> None:
        d = tempfile.mkdtemp()
        _priv, pub = S.write_keypair(d)
        r = L.resolve(LEDGER, [pub, GOOD])
        self.assertTrue(r["verified"], "the search must continue past a candidate that fails")
        self.assertEqual(os.path.normcase(r["key"]), os.path.normcase(GOOD))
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


class DescribeTests(unittest.TestCase):
    def test_describe_names_the_key(self) -> None:
        line = L.describe(LEDGER, [GOOD])
        self.assertIn(os.path.basename(GOOD), line)
        self.assertIn("verified", line.lower())

    def test_describe_refuses_to_imply_a_key_when_none_fits(self) -> None:
        d = tempfile.mkdtemp()
        _p, pub = S.write_keypair(d)
        line = L.describe(LEDGER, [pub]).lower()
        self.assertIn("not verified", line, "an unattributed ledger must say so plainly")
        self.assertNotIn("verified under", line, "never imply a key that did not verify")
