"""Gate the benchmark document against the evidence it claims to quote.

This closes a specific hole. The numeric and vocabulary gates both passed while
`docs/BENCHMARKS.md` said "the ratchet must scale linearly ... test_bench_bubble.py
enforces the harness contract" and the test asserted the opposite. Nothing compared
prose to code, and nothing compared a quoted figure to the JSON it came from.

So this module asserts three things mechanically:
  * every numeral in the benchmark tables equals the value in the cited evidence file,
    at the precision the document prints it;
  * the scaling band the document quotes is the band the harness exports;
  * the test count the document quotes is the count the suite actually has.

A model review is not a substitute for this: both model lanes cleared a planted
collision that this kind of check catches immediately.
"""
from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

import bench_bubble as B

ROOT = Path(__file__).resolve().parents[1]
DOC = ROOT / "docs" / "BENCHMARKS.md"
BUBBLE_JSON = ROOT / "evidence" / "bench-bubble-20261204.json"
SATS_JSON = ROOT / "evidence" / "bench-sats-20261203.json"

# doc row label -> path into the bubble report
BUBBLE_ROWS = {
    "`seal_per_s`": ("ops", "seal_per_s"),
    "`open_per_s`": ("ops", "open_per_s"),
    "`ratchet_per_s`": ("ops", "ratchet_per_s"),
    "`aead_mb_per_s`": ("ops", "aead_mb_per_s"),
    "ratchet steps": ("ratchet", "steps"),
    "ratchet per-step µs": ("ratchet", "per_step_us"),
    "ratchet scaling ratio": ("ratchet", "scaling_ratio"),
    "`header_bytes`": ("sizes", "header_bytes"),
    "`sealed_bytes`": ("sizes", "sealed_bytes"),
    "`payload_bytes`": ("sizes", "payload_bytes"),
    "`aead_overhead`": ("sizes", "aead_overhead"),
    "seal samples": ("samples", "seal"),
    "open samples": ("samples", "open"),
    "AEAD samples": ("samples", "aead"),
}
SATS_COLS = ("n", "median_ms", "mean_ms", "p95_ms", "ops_per_s")


def _tables(md: str) -> dict[str, list[list[str]]]:
    """Map a table's header cells (joined by '|') to its body rows."""
    out: dict[str, list[list[str]]] = {}
    header = None
    for line in md.splitlines():
        s = line.strip()
        if not s.startswith("|"):
            header = None
            continue
        cells = [c.strip() for c in s.strip("|").split("|")]
        if header is None:
            header = "|".join(cells)
            out.setdefault(header, [])
        elif set("".join(cells)) <= set("-: "):
            continue                      # the separator row
        else:
            out[header].append(cells)
    return out


def _matches(doc_cell: str, value: float) -> bool:
    """Compare at the precision the document prints, so 0.1 is not read as 0.100000."""
    decimals = len(doc_cell.split(".")[1]) if "." in doc_cell else 0
    return round(float(value), decimals) == float(doc_cell)


class BenchmarkDocTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.md = DOC.read_text(encoding="utf-8")
        cls.tables = _tables(cls.md)
        cls.bubble = json.loads(BUBBLE_JSON.read_text(encoding="utf-8"))
        cls.sats = json.loads(SATS_JSON.read_text(encoding="utf-8"))

    def test_the_cited_evidence_files_exist(self):
        for p in (BUBBLE_JSON, SATS_JSON):
            self.assertTrue(p.is_file(), f"{p} is cited by the document but missing")
        self.assertIn(BUBBLE_JSON.name, self.md)
        self.assertIn(SATS_JSON.name, self.md)

    def test_every_bubble_figure_equals_the_evidence_file(self):
        rows = self.tables.get("metric|value")
        self.assertIsNotNone(rows, "the bubble metric table is missing")
        assert rows is not None
        seen = set()
        for label, cell in rows:
            if label not in BUBBLE_ROWS:
                continue                  # prose rows such as `bounded`
            seen.add(label)
            section, key = BUBBLE_ROWS[label]
            want = self.bubble[section][key]
            self.assertTrue(
                _matches(cell, want),
                f"docs/BENCHMARKS.md quotes {label} = {cell}, "
                f"but {BUBBLE_JSON.name} says {want!r}")
        self.assertEqual(seen, set(BUBBLE_ROWS),
                         "a bubble metric is missing from the document table")

    def test_every_sats_figure_equals_the_evidence_file(self):
        rows = self.tables.get("operation|n|median ms|mean ms|p95 ms|ops/s")
        self.assertIsNotNone(rows, "the SATS timing table is missing")
        assert rows is not None
        for cells in rows:
            op = cells[0].strip("`")
            self.assertIn(op, self.sats, f"{op} is not in {SATS_JSON.name}")
            for col, cell in zip(SATS_COLS, cells[1:]):
                want = self.sats[op][col]
                self.assertTrue(
                    _matches(cell, want),
                    f"docs/BENCHMARKS.md quotes {op}.{col} = {cell}, "
                    f"but {SATS_JSON.name} says {want!r}")

    def test_every_aead_figure_equals_the_evidence_file(self):
        rows = self.tables.get("operation|MB/s|median ms")
        self.assertIsNotNone(rows, "the AEAD throughput table is missing")
        assert rows is not None
        for op, mb, med in rows:
            op = op.strip("`")
            for col, cell in (("mb_per_s", mb), ("median_ms", med)):
                self.assertTrue(
                    _matches(cell, self.sats[op][col]),
                    f"{op}.{col}: doc {cell} vs evidence {self.sats[op][col]!r}")

    def test_prose_figures_equal_the_evidence_file(self):
        """D8: prose quotes figures the table gate never sees.

        BENCHMARKS.md compared the two AEAD measurements in a sentence, quoting a MB/s
        figure and a seal sample count. The table gate checked only table cells, so
        refreshing the evidence left that sentence stale while every test stayed green.
        Every `N MB/s` and every `over N seals` in the prose must equal a committed
        artefact. The superseded section quotes bare numbers without those units, so
        legitimate history is not flagged.
        """
        sources = [v["mb_per_s"] for v in self.sats.values()
                   if isinstance(v, dict) and "mb_per_s" in v]
        sources.append(self.bubble["ops"]["aead_mb_per_s"])
        found = 0
        for m in re.finditer(r"([0-9]+(?:\.[0-9]+)?)\s*MB/s", self.md):
            token = m.group(1)
            dec = len(token.split(".")[1]) if "." in token else 0
            found += 1
            self.assertTrue(
                any(round(float(s), dec) == float(token) for s in sources),
                f"BENCHMARKS.md prose quotes {token} MB/s, which no committed artefact "
                f"reports; candidates are {sources!r}")
        self.assertGreaterEqual(found, 2,
                                "the prose comparison of the two AEAD figures is gone")
        for m in re.finditer(r"([0-9]+(?:\.[0-9]+)?)\s*handshakes/s", self.md):
            token = m.group(1)
            dec = len(token.split(".")[1]) if "." in token else 0
            want = self.sats["full_handshake"]["ops_per_s"]
            self.assertEqual(round(float(want), dec), float(token),
                             f"prose quotes {token} handshakes/s, evidence says {want!r}")
        seals = re.findall(r"over\s+([0-9]+)\s+seals", self.md)
        self.assertTrue(seals, "the prose no longer states the seal sample count")
        for n in seals:
            self.assertEqual(
                int(n), self.bubble["samples"]["aead"],
                f"prose says {n} seals, {BUBBLE_JSON.name} says "
                f"{self.bubble['samples']['aead']}")

    def test_every_doc_quoting_the_ratchet_figures_quotes_the_real_ones(self):
        """D8 widened: the figure guard must not stop at one document.

        BUBBLE-INVARIANTS.md I6 attributed "3.9865 µs per step and a scaling ratio of
        4.13" to evidence/bench-bubble-20261204.json, which records 2.9906 and 4.1.
        Every table gate and the BENCHMARKS-only prose gate stayed green, because the
        false attribution lived in a different file. An independent prose review found
        it; this assertion is what makes the finding mechanical.

        Scoped to the two phrasings that attribute a figure to the committed run, so
        the superseded section's bare historical numbers are not flagged. Lines that
        describe a mutation control ("re-reddened ...") are skipped for the same reason
        D9 scopes its gate row: a control row quotes a planted falsehood on purpose, and
        flagging it would make the matrix unwritable. The band is checked in every doc
        for the same reason: a stale band is a stale claim about the harness.
        """
        docs = sorted((ROOT / "docs").glob("*.md")) + [ROOT / "README.md"]
        per_step = self.bubble["ratchet"]["per_step_us"]
        ratio = self.bubble["ratchet"]["scaling_ratio"]
        found = 0
        for p in docs:
            text = p.read_text(encoding="utf-8")
            for line in text.splitlines():
                if "re-reddened" in line:
                    continue          # a mutation-control description, not a claim
                for m in re.finditer(r"([0-9]+(?:\.[0-9]+)?)\s*µs per step", line):
                    token = m.group(1)
                    dec = len(token.split(".")[1]) if "." in token else 0
                    found += 1
                    self.assertEqual(
                        round(float(per_step), dec), float(token),
                        f"{p.name} quotes {token} µs per step, but {BUBBLE_JSON.name} "
                        f"records {per_step!r}")
                for m in re.finditer(r"scaling ratio of\s*([0-9]+(?:\.[0-9]+)?)", line):
                    token = m.group(1)
                    dec = len(token.split(".")[1]) if "." in token else 0
                    found += 1
                    self.assertEqual(
                        round(float(ratio), dec), float(token),
                        f"{p.name} quotes a scaling ratio of {token}, but "
                        f"{BUBBLE_JSON.name} records {ratio!r}")
            for m in re.finditer(r"band \(([0-9.]+),\s*([0-9.]+)\)", text):
                self.assertEqual((float(m.group(1)), float(m.group(2))), B.LINEAR_BAND,
                                 f"{p.name} quotes a band the harness does not export")
        self.assertGreaterEqual(found, 2,
                                "no doc attributes the ratchet figures to the committed "
                                "run any more; the guard would be vacuous")

    def test_the_quoted_scaling_band_is_the_band_the_harness_exports(self):
        lo, hi = B.LINEAR_BAND
        m = re.search(r"LINEAR_BAND`?\s*=\s*\(([\d.]+),\s*([\d.]+)\)", self.md)
        self.assertIsNotNone(m, "the document must quote the asserted scaling band")
        assert m is not None
        self.assertEqual((float(m.group(1)), float(m.group(2))), (lo, hi),
                         "the document and the harness disagree about the band")

    def test_the_quoted_test_count_is_the_real_one(self):
        m = re.search(r"`test_bench_bubble\.py` \((\d+) tests\)", self.md)
        self.assertIsNotNone(m, "the document must state the suite's test count")
        assert m is not None
        n = unittest.TestLoader().loadTestsFromName("test_bench_bubble").countTestCases()
        self.assertEqual(int(m.group(1)), n,
                         f"document says {m.group(1)} tests, the suite has {n}")

    def test_the_document_does_not_claim_a_linear_gate_it_does_not_have(self):
        """The sentence that started this: prose must not outrun the assertions.

        Scoped to the Method section on purpose. An earlier version of this test looked
        for the work count anywhere in the file and stayed green when the Method bullet
        was weakened, because the phrase also occurs in the explanatory prose. A control
        that does not fail is not a control.
        """
        self.assertIn("must scale linearly", self.md)
        method = self.md.split("## Method and caveats", 1)
        self.assertEqual(len(method), 2, "the Method and caveats section is missing")
        body = method[1].split("\n## ", 1)[0]
        self.assertIn("steps - 1", body,
                      "the Method section must state the work count the suite asserts")
        self.assertIn("LINEAR_BAND", body,
                      "the Method section must name the band the suite asserts")
        src = (ROOT / "sats" / "test_bench_bubble.py").read_text(encoding="utf-8")
        self.assertIn("LINEAR_BAND", src)
        self.assertIn("spy.call_count", src)


class ArtefactPairingTests(unittest.TestCase):
    """D7: the committed benchmark JSON and the committed gate log must be paired.

    The gate writes bench-bubble.json from one bench_bubble.run() call, then prints the
    log's benchmark block by reading that same JSON back. When both committed artefacts
    come from one gate run their deltas are therefore 0.00% by construction. What this
    class catches is a MISPAIRING: refreshing one artefact without the other. Mutating
    the committed JSON's per_step_us by +25% reddens it with 19.999... not less than 10.0.

    It was previously named and documented as a run-to-run variance gate. That was wrong.
    The non-zero deltas it once reported came from a JSON and a log committed from
    different gates, not from host load. Genuine cross-run variance on this host is
    unmeasured: one container, one benchmark execution per gate.
    """

    VARIANCE_BOUND = 10.0
    FIGURES = ("per_step_us", "ratchet_per_s", "aead_mb_per_s", "scaling_ratio")

    def _deltas(self):
        data = json.loads((ROOT / "evidence" / "bench-bubble-20261204.json").read_text(encoding="utf-8"))
        original = {**data["ops"], **data["ratchet"]}
        log = (ROOT / "evidence" / "cleanroom-public-20261204.txt").read_text(encoding="utf-8")
        out = {}
        for key in self.FIGURES:
            m = re.search(rf"^\s*{key}\s+([0-9.]+)", log, re.M)
            if m is None:
                self.fail(f"the gate log does not report {key}")
            rerun = float(m.group(1))
            out[key] = abs(original[key] - rerun) / original[key] * 100
        return out

    def test_the_two_artefacts_agree_within_the_bound_the_document_states(self):
        doc = DOC.read_text(encoding="utf-8")
        m = re.search(r"agree to within ([0-9.]+)%", doc)
        if m is None:
            self.fail("BENCHMARKS.md does not state an artefact-agreement bound")
        self.assertAlmostEqual(float(m.group(1)), self.VARIANCE_BOUND, places=6,
                               msg="the document's bound and the asserted bound differ")
        deltas = self._deltas()
        for key, pct in sorted(deltas.items()):
            print(f"D7 artefact-pairing delta {key}: {pct:.2f}%")
        worst = max(deltas.values())
        self.assertLess(worst, self.VARIANCE_BOUND,
                        f"the two committed artefacts disagree by {worst:.2f}%, over the "
                        f"{self.VARIANCE_BOUND}% bound the document states; they are not "
                        f"from the same gate run")

    def test_the_document_does_not_transcribe_a_drifting_percentage(self):
        """Exact per-figure deltas belong in the log, not in prose that goes stale."""
        doc = DOC.read_text(encoding="utf-8")
        for key in self.FIGURES:
            self.assertIsNone(re.search(rf"`{key}`\s+[0-9.]+%", doc),
                              f"BENCHMARKS.md transcribes an exact delta for {key}; "
                              f"it moves on every gate re-run and will go stale")


if __name__ == "__main__":
    unittest.main()
