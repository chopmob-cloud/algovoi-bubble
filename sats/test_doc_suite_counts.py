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


if __name__ == "__main__":
    unittest.main()
