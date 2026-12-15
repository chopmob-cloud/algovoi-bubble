# SPDX-License-Identifier: Apache-2.0
"""test_bench_era_vs_key.py — the era-vs-keys benchmark gate.

The benchmark tool (tools/bench_era_vs_key.py) must be able to fail, and
its committed evidence must be the only thing the docs may quote. These
tests are the gate:

1. the committed evidence JSON validates;
2. a tampered copy is refused (the can-fail control — a validator that
   accepts anything proves nothing);
3. a quick in-process bench run returns verdict PASS with every control
   fired;
4. the CLI --check mode agrees with the in-process validator.
"""

from __future__ import annotations

import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

_HERE = pathlib.Path(__file__).resolve().parent
_ROOT = _HERE.parent
sys.path.insert(0, str(_ROOT / "src"))
sys.path.insert(0, str(_ROOT / "tools"))

import bench_era_vs_key as B  # noqa: E402

EVIDENCE = _ROOT / "evidence" / "bench-era-vs-key-20261208.json"


def _committed():
    if not EVIDENCE.exists():
        raise unittest.SkipTest(f"evidence JSON not present: {EVIDENCE}")
    return json.loads(EVIDENCE.read_text())


class CommittedEvidenceTests(unittest.TestCase):
    def test_committed_evidence_validates(self):
        data = _committed()
        ok, reasons = B.validate(data)
        self.assertTrue(ok, f"committed evidence rejected: {reasons}")
        self.assertEqual(data["verdict"], "PASS")

    def test_tampered_evidence_is_rejected(self):
        """Can-fail control: every tamper class must be refused."""
        data = _committed()
        tampers = {
            "verdict": lambda d: d.update(verdict="FAIL"),
            "matrix count": lambda d: d["measurements"]["cross_chain_matrix"]
            .update(refused=d["measurements"]["cross_chain_matrix"]["refused"] - 1),
            "guards": lambda d: d["measurements"]["guards"].update(fired=2),
            "shred": lambda d: d["measurements"]["shredding"]
            .update(store_has_after=True),
            "rotation": lambda d: d["measurements"]["rotation"].update(ratio=0.5),
            "at_rest": lambda d: d["measurements"]["keys_at_rest"]
            .update(era_model_bytes=64),
            "control": lambda d: d["controls"].update(determinism=False),
        }
        for name, mutate in tampers.items():
            with self.subTest(tamper=name):
                broken = json.loads(json.dumps(data))
                mutate(broken)
                ok, reasons = B.validate(broken)
                self.assertFalse(ok, f"validator accepted tampered evidence ({name})")
                self.assertTrue(reasons)

    def test_rotation_direction(self):
        data = _committed()
        rot = data["measurements"]["rotation"]
        self.assertGreater(rot["ratio"], 1.0,
                           "era rotation should cost far less than static re-encryption")

    def test_keys_at_rest_ratio(self):
        data = _committed()
        kar = data["measurements"]["keys_at_rest"]
        self.assertEqual(kar["era_model_bytes"], 32)
        self.assertGreater(kar["static_model_bytes"], 100 * kar["era_model_bytes"],
                           "static model must hold far more secret material")


class QuickBenchTests(unittest.TestCase):
    def test_quick_bench_passes(self):
        results = B.build_results(n_scale=0.05)
        self.assertEqual(results["verdict"], "PASS",
                         f"controls not fired: {results['controls']}")
        self.assertTrue(all(results["controls"].values()))
        self.assertTrue(results["bounded"])
        mat = results["measurements"]["cross_chain_matrix"]
        self.assertEqual(mat["refused"], mat["attempts"])
        self.assertGreaterEqual(mat["chains"], 50)


class CliCheckTests(unittest.TestCase):
    def test_cli_check_accepts_committed_and_rejects_tampered(self):
        if not EVIDENCE.exists():
            self.skipTest(f"evidence JSON not present: {EVIDENCE}")
        tool = _ROOT / "tools" / "bench_era_vs_key.py"
        r = subprocess.run([sys.executable, str(tool), "--check", str(EVIDENCE)],
                           capture_output=True, text=True, timeout=120)
        self.assertEqual(r.returncode, 0, f"--check refused committed evidence:\n{r.stdout}")
        self.assertIn("CHECK-OK", r.stdout)

        data = _committed()
        data["verdict"] = "FAIL"
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            json.dump(data, f)
            tampered = f.name
        try:
            r = subprocess.run([sys.executable, str(tool), "--check", tampered],
                               capture_output=True, text=True, timeout=120)
            self.assertEqual(r.returncode, 2, "--check accepted tampered evidence")
            self.assertIn("CHECK-FAIL", r.stdout)
        finally:
            pathlib.Path(tampered).unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()