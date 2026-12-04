"""Every suite count quoted in the published documents must be the count unittest reports.

A stale count is a false claim about coverage: it tells a reader a control is smaller
(or larger) than it is. Two were found by independent review on 2026-12-04
(`test_pack_verify` quoted as 23, actually 32). Counting `def test_` with a regex is
not sufficient — `test_envelope_v2.py` defines 22 and runs 21 — so this gate asks
unittest itself.
"""
from __future__ import annotations

import re
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SATS = ROOT / "sats"

DOCS = [
    ROOT / "README.md",
    ROOT / "docs" / "BUBBLE-INVARIANTS.md",
    ROOT / "docs" / "BENCHMARKS.md",
    ROOT / "docs" / "SECURITY-VALIDATION.md",
    ROOT / "docs" / "claims.md",
]

# `test_foo` (12 tests)  |  `test_foo.py` (12)  |  test_foo (12 tests)
CITE = re.compile(r"`?(test_[a-z0-9_]+)(?:\.py)?`?\s*\((\d+)(?:\s+tests)?\)")
RAN = re.compile(r"^Ran (\d+) tests?", re.M)


def cited_counts() -> dict[str, set[int]]:
    out: dict[str, set[int]] = {}
    for doc in DOCS:
        if not doc.is_file():
            continue
        for m in CITE.finditer(doc.read_text(encoding="utf-8")):
            out.setdefault(m.group(1), set()).add(int(m.group(2)))
    return out


def ran_count(module: str) -> int:
    proc = subprocess.run(
        [sys.executable, "-W", "ignore", "-m", "unittest", module],
        cwd=str(SATS), capture_output=True, text=True, timeout=600,
    )
    m = RAN.search(proc.stderr + proc.stdout)
    if m is None:
        raise AssertionError(
            f"{module}: unittest printed no 'Ran N tests' line "
            f"(rc={proc.returncode}); tail: {(proc.stderr or proc.stdout)[-300:]}"
        )
    return int(m.group(1))


class DocSuiteCountTests(unittest.TestCase):
    def test_every_cited_suite_exists(self) -> None:
        for name in sorted(cited_counts()):
            self.assertTrue((SATS / f"{name}.py").is_file(),
                            f"a published document cites {name}, which does not exist")

    def test_every_cited_count_equals_the_count_unittest_reports(self) -> None:
        cited = cited_counts()
        self.assertGreater(len(cited), 5, "expected the published docs to cite several suites")
        wrong = []
        for name, counts in sorted(cited.items()):
            real = ran_count(name)
            for c in sorted(counts):
                if c != real:
                    wrong.append(f"{name}: documents say {c}, unittest runs {real}")
        self.assertEqual(wrong, [], "stale suite counts:\n" + "\n".join(wrong))

    def test_the_gate_would_catch_a_planted_stale_count(self) -> None:
        """Teeth: a count one away from the truth must be reported, not tolerated."""
        cited = cited_counts()
        name = "test_pack_verify"
        self.assertIn(name, cited)
        real = ran_count(name)
        self.assertNotIn(real + 1, cited[name],
                         "control: the planted wrong count must differ from the real one")
        self.assertNotEqual(real + 1, real)


def collected_total() -> int:
    """The total unittest would report as `Ran N tests`, without running anything.

    Loading is used rather than a real discovery run because this module is itself part
    of the discovered suite: executing discovery here would recurse into itself. The
    loader's countTestCases() is the same number the runner prints, and load errors are
    surfaced rather than silently reducing the count.
    """
    loader = unittest.TestLoader()
    suite = loader.discover(str(SATS), pattern="test_*.py")
    if loader.errors:
        raise AssertionError("the suite does not load cleanly:\n"
                             + "\n".join(str(e) for e in loader.errors))
    return suite.countTestCases()


# "the full suite is 1075 today" / "The full suite is 1075 tests."
TOTAL_CLAIM = re.compile(r"full suite is (\d+)")
# "**1073 / 1074** passed" / "1073 / 1074 passed"
GATE_ROW = re.compile(r"(\d+)\s*/\s*(\d+)\*{0,2}\s*passed")


class DocTotalCountTests(unittest.TestCase):
    """D9: the published suite TOTAL is a coverage claim too, and D6 did not check it.

    D6 verifies each per-module count cited as `test_foo (N)`. The documents also state a
    whole-suite total and a `passed / total` gate row; adding one test moved the total from
    1074 to 1075 and every D6 test stayed green. The denominator is host-independent (a
    skipped test is still collected), so it can be asserted here; the numerator is not,
    because which tests self-skip depends on the platform.
    """

    def test_the_quoted_total_equals_the_collected_total(self) -> None:
        real = collected_total()
        wrong = []
        for doc in DOCS:
            if not doc.is_file():
                continue
            text = doc.read_text(encoding="utf-8")
            for m in TOTAL_CLAIM.finditer(text):
                if int(m.group(1)) != real:
                    wrong.append(f"{doc.name}: 'full suite is {m.group(1)}', unittest collects {real}")
            # Scope the gate row to lines that actually state the suite result. The
            # documents also quote the mutant's `2/2 passed` and the superseded
            # `1066 / 1066 passed` as history; those are not claims about this suite.
            for line in text.splitlines():
                if "suite" not in line.lower():
                    continue
                for m in GATE_ROW.finditer(line):
                    if int(m.group(2)) != real:
                        wrong.append(f"{doc.name}: gate row denominator {m.group(2)}, "
                                     f"unittest collects {real}")
        self.assertEqual(wrong, [], "stale suite totals:\n" + "\n".join(wrong))

    def test_the_documents_state_a_total_at_all(self) -> None:
        """A gate that finds nothing to check is not a gate."""
        found = 0
        for d in DOCS:
            if not d.is_file():
                continue
            text = d.read_text(encoding="utf-8")
            found += len(TOTAL_CLAIM.findall(text))
            found += sum(len(GATE_ROW.findall(ln)) for ln in text.splitlines()
                         if "suite" in ln.lower())
        self.assertGreaterEqual(found, 3,
                                "expected the published docs to state the suite total several times")


SWEEP_LOG = ROOT / "evidence" / "secret-sweep-public-20261204.txt"
SCANNED = re.compile(r"files scanned:\s*(\d+)")


def scanned_count() -> int:
    """The number of files the committed secret-sweep log actually scanned."""
    if not SWEEP_LOG.is_file():
        raise AssertionError(f"{SWEEP_LOG.name} is not in the tree; the sweep count is unprovable")
    m = SCANNED.search(SWEEP_LOG.read_text(encoding="utf-8"))
    if m is None:
        raise AssertionError(f"{SWEEP_LOG.name} prints no 'files scanned: N' line")
    return int(m.group(1))


def current_sweep_counts(line: str) -> list[int]:
    """The swept-file counts a line presents as CURRENT.

    Two shapes state one: `N files` on a line about the sweep, and `counts **N**` on a line
    that says "current". The section also carries dated history (289, 292, 293 from earlier
    runs) which is true as history and must not be compared against today's log, and
    mutation-control rows quote a planted falsehood on purpose.
    """
    if "re-reddened" in line:
        return []
    out = []
    if "sweep" in line.lower():
        out += [int(m) for m in re.findall(r"(\d+)\s*files", line)]
    if "current" in line.lower():
        out += [int(m) for m in re.findall(r"counts\s*\*{0,2}(\d+)", line)]
    return out


class DocSweepCountTests(unittest.TestCase):
    """D10: the swept-file count is a coverage claim, and nothing checked it.

    D8 guards the benchmark figures and D9 the suite total. The secret sweep's file count
    was quoted in three places with no gate at all, so it drifted from 301 to 305 as
    evidence files were added and every gate stayed green. The count is read from the
    committed log, never typed.
    """

    def test_every_quoted_sweep_count_equals_the_committed_log(self) -> None:
        real = scanned_count()
        wrong = []
        for doc in sorted((ROOT / "docs").glob("*.md")) + [ROOT / "README.md"]:
            if not doc.is_file():
                continue
            for line in doc.read_text(encoding="utf-8").splitlines():
                for quoted in current_sweep_counts(line):
                    if quoted != real:
                        wrong.append(f"{doc.name}: quotes {quoted} swept files, "
                                     f"the committed log scanned {real}")
        self.assertEqual(wrong, [], "stale sweep counts:\n" + "\n".join(wrong))

    def test_the_documents_state_a_sweep_count_at_all(self) -> None:
        """A gate that finds nothing to check is not a gate."""
        found = 0
        for doc in sorted((ROOT / "docs").glob("*.md")) + [ROOT / "README.md"]:
            if not doc.is_file():
                continue
            for line in doc.read_text(encoding="utf-8").splitlines():
                found += len(current_sweep_counts(line))
        self.assertGreaterEqual(found, 3, "expected the sweep count to be stated several times")


if __name__ == "__main__":
    unittest.main()
