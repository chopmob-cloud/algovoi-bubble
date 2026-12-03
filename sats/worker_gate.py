"""Run the part of the suite a worker can actually run, and say which part it cannot.

The local suite mixes two kinds of test: tests of the codec (envelopes, transcripts, downgrade,
supply, bounds) and tests of *this checkout* (docs references, the ledger in `keys/`, the
orchestrator's `dispatch.py` one directory up). A worker receives the codec and nothing else, so a
plain `unittest discover` there goes red for reasons that have nothing to do with the code's
correctness - and a gate that goes red for the wrong reason is as useless as one that stays green.

This wrapper runs discover minus a named, justified exclusion list, and prints both halves: what was
run, and what was skipped and why. The exclusion list is data, not prose, so the worker gate and the
plan can be checked against each other.

    python3 worker_gate.py            # the runnable part
    python3 worker_gate.py --list     # just the exclusions

Exit code is 0 only when at least one test ran and nothing failed or errored.
"""

from __future__ import annotations

import pathlib
import sys
import unittest

HERE = pathlib.Path(__file__).resolve().parent

#: module -> why it cannot run outside a checkout of this repository
EXCLUDED = {
    "test_docs_references": "reads docs/ and the path registry; the docs are not part of the deploy",
    "test_dispatch": "imports dispatch.py from the directory above, the orchestrator's tool",
    "test_ledger_key": "reads the shipped key material in keys/ and the ledger artefacts",
    "test_pack_verify": "same ledger and key dependency as test_ledger_key",
    "test_threat_model": "one control is ../dispatch.py, outside the deployed tree",
    "test_release_test": "drives release_test.py, which hashes the checkout's own artefacts",
    "test_plan": "asserts that the plan document exists beside the tree - a checkout artefact",
    "test_supply": "audits this checkout's own root (docs, dispatch.py, the transport), not the codec",
}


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
        print(f"skipped  {module:<24} {reason}")

    ok = not broken and not dead and result.wasSuccessful() and total > 0
    print(f"WORKER GATE  {'PASS' if ok else 'FAIL'}  "
          f"{total - len(result.failures) - len(result.errors)}/{total} passed, "
          f"{len(result.failures)} failed, {len(result.errors)} errored, {len(EXCLUDED)} excluded")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
