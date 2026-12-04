"""The forbidden-language gate must be able to fail.

Two independent model lanes were asked to catch a planted "under any compute"
overclaim and neither did, so the publication check is mechanical. These tests
prove the mechanism has teeth: a clean claim passes, a planted assertion fails,
and a negation sitting in a *different* cell of the same markdown table row does
not excuse the claim cell. That last case is a regression -- the first version of
the gate judged whole lines and let exactly that overclaim through.
"""
import importlib.util
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
GATE = os.path.join(ROOT, "validation", "forbidden_language.py")


def _load():
    spec = importlib.util.spec_from_file_location("forbidden_language", GATE)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load the gate module from {GATE}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


FL = _load()


def hits(text):
    """Scan one document's bytes without touching the filesystem."""
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "doc.md")
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        return FL.scan(__import__("pathlib").Path(p))


class GateTeeth(unittest.TestCase):
    def test_the_gate_module_exists(self):
        self.assertTrue(os.path.isfile(GATE), GATE)

    def test_a_clean_claim_passes(self):
        self.assertEqual(hits("# Doc\n\nAn era whose only key copy was destroyed stays secret.\n"), [])

    def test_a_planted_absolute_compute_overclaim_is_caught(self):
        h = hits("# Doc\n\nDestroyed eras stay secret under any compute.\n")
        self.assertTrue(h, "the gate cleared the overclaim both model lanes missed")
        self.assertEqual(h[0][1], "under any compute")

    def test_a_planted_unbreakable_tagline_is_caught(self):
        h = hits("# Doc\n\n**Quantum-proof, unbreakable seals.**\n")
        self.assertGreaterEqual(len(h), 2)

    def test_a_quoted_renunciation_is_not_an_assertion(self):
        self.assertEqual(hits('# Doc\n\nThe claim is not "unbreakable"; it is bounded time.\n'), [])

    def test_a_negation_in_another_cell_does_not_excuse_the_claim(self):
        row = ("| C24 | destroyed eras stay secret under any compute "
               "| test_exposure.py | not against the bulk cipher falling |\n")
        h = hits("# Doc\n\n" + row)
        self.assertTrue(h, "a whole-line negation rule excused the claim cell")

    def test_the_renunciation_section_is_exempt(self):
        text = ('# Doc\n\n## Language that must not be used\n\n'
                '- "unbreakable", "quantum-proof" -- nothing here supports it.\n')
        self.assertEqual(hits(text), [])

    def test_the_cli_exits_nonzero_on_a_banned_assertion(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "README.md"), "w", encoding="utf-8") as fh:
                fh.write("# Doc\n\nThe bubble cannot be squashed.\n")
            r = subprocess.run([sys.executable, GATE, d], capture_output=True, text=True)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn("FAIL", r.stdout)

    def test_the_cli_exits_zero_on_a_clean_tree(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "README.md"), "w", encoding="utf-8") as fh:
                fh.write("# Doc\n\nA composition of standard primitives.\n")
            r = subprocess.run([sys.executable, GATE, d], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("PASS", r.stdout)


if __name__ == "__main__":
    unittest.main()
