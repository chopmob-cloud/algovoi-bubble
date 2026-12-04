"""Run the part of the suite a worker can actually run, and say which part it cannot.

The local suite mixes two kinds of test: tests of the codec (envelopes, transcripts, downgrade,
supply, bounds) and tests of *this checkout* (docs references, the ledger in `keys/`, the
orchestrator's `dispatch.py` one directory up). A worker receives the codec and nothing else, so a
plain `unittest discover` there goes red for reasons that have nothing to do with the code's
correctness - and a gate that goes red for the wrong reason is as useless as one that stays green.

This wrapper runs discover minus a named, justified exclusion list, and prints both halves: what was
run, and what was skipped and why. The exclusion list is data, not prose, so the worker gate and the
plan can be checked against each other. It is empty as of 2026-12-03 because the tests now declare
their own dependencies; it exists so the next one cannot be silent.

    python3 worker_gate.py            # the runnable part
    python3 worker_gate.py --list     # just the exclusions

Exit code is 0 only when at least one test ran and nothing failed or errored.
"""

from __future__ import annotations

import pathlib
import sys
import unittest

HERE = pathlib.Path(__file__).resolve().parent

#: module -> why it cannot run outside a checkout of this repository.
#:
#: Empty since 2026-12-03. The eight modules that used to live here (docs references, dispatch, the
#: ledger keys, pack verification, the threat catalogue's control paths, the release gate, the plan
#: document and the supply audit) now skip themselves through `checkout.require_*()`, so the skip
#: appears in the transcript instead of being hidden in this file - and `test_portability` fails if a
#: ninth checkout-dependent test appears without one. The mechanism stays: a dead exclusion is worse
#: than none, and the moment a module genuinely cannot skip itself, it belongs here with a reason.
EXCLUDED: dict[str, str] = {}


def discover_names() -> tuple[list[str], list[str]]:
    names = sorted(p.stem for p in HERE.glob("test_*.py"))
    dead = [n for n in EXCLUDED if not (HERE / f"{n}.py").exists()]
    return [n for n in names if n not in EXCLUDED], dead


def build_suite(names: list[str]) -> tuple[unittest.TestSuite, list[str]]:
    loader = unittest.TestLoader()
    suite = unittest.TestSuite()
    broken = []
    for name in names:
        try:
            suite.addTests(loader.loadTestsFromName(name))
        except Exception as exc:                     # a module that cannot even import
            broken.append(f"{name}: {type(exc).__name__}: {exc}")
    return suite, broken


def tally(result: unittest.TestResult, total: int) -> dict[str, int]:
    """Outcome counts that add up to `total`. A skip is not a pass.

    `total - failures - errors` counts every skipped test inside the numerator, which publishes an
    N/N figure that the runner's own `OK (skipped=1)` line, printed just above it, contradicts.
    """
    failed = len(result.failures)
    errored = len(result.errors)
    skipped = len(result.skipped)
    return {"total": total, "passed": total - failed - errored - skipped,
            "failed": failed, "errored": errored, "skipped": skipped}


def summary(result: unittest.TestResult, total: int, excluded: dict[str, str],
            ok: bool | None = None) -> str:
    """The published line: passes, failures, errors, skips and exclusions, each stated separately.

    `ok` lets the caller fold in conditions the result object cannot see (import failures, dead
    exclusions, an empty suite) so the printed verdict and the exit code never disagree.
    """
    t = tally(result, total)
    if ok is None:
        ok = not (t["failed"] or t["errored"])
    return (f"WORKER GATE  {'PASS' if ok else 'FAIL'}  {t['passed']}/{t['total']} passed, "
            f"{t['failed']} failed, {t['errored']} errored, "
            f"{t['skipped']} skipped, {len(excluded)} excluded")


def skip_reasons(result: unittest.TestResult) -> list[tuple[str, str]]:
    """Every test that skipped itself, with the reason it gave.

    `EXCLUDED` covers only modules dropped before the run. A case that skips itself through
    `checkout.require_*()` or a platform `skipIf` is visible only here.
    """
    return [(test.id(), reason) for test, reason in result.skipped]


def main(argv: list[str]) -> int:
    sys.path.insert(0, str(HERE))
    names, dead = discover_names()
    for name in dead:
        print(f"DEAD EXCLUSION  {name}: no such module here - the list has drifted from the tree")
    if "--list" in argv:
        for module, reason in EXCLUDED.items():
            print(f"skipped  {module:<24} {reason}")
        print(f"run      {len(names)} module(s)")
        return 0

    suite, broken = build_suite(names)
    total = suite.countTestCases()
    print(f"modules  {len(names)}   tests  {total}")
    for line in broken:
        print(f"IMPORT FAILED  {line}")
    result = unittest.TextTestRunner(verbosity=1, stream=sys.stdout).run(suite)

    for module, reason in EXCLUDED.items():
        print(f"excluded {module:<24} {reason}")
    for name, why in skip_reasons(result):
        print(f"self-skipped  {name}: {why}")

    ok = not broken and not dead and result.wasSuccessful() and total > 0
    print(summary(result, total, EXCLUDED, ok))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
