"""Every module in this directory must at least parse.

`sats/seal_process.py` sat in the tree for weeks with an unterminated string on its security gate: it
was never imported by a test, so nothing noticed, and the release shipped a file that could not be
opened. A module that cannot be parsed cannot be verified, so this is checked for all of them, cheaply,
rather than for the ones that happen to have tests.
"""

from __future__ import annotations

import ast
import os
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))


def modules():
    return sorted(n for n in os.listdir(HERE) if n.endswith(".py"))


class EveryModuleParsesTests(unittest.TestCase):
    def test_every_python_file_in_sats_parses(self) -> None:
        broken = []
        for name in modules():
            path = os.path.join(HERE, name)
            try:
                ast.parse(open(path, encoding="utf-8").read(), filename=path)
            except SyntaxError as exc:
                broken.append("%s:%s %s" % (name, exc.lineno, exc.msg))
        self.assertEqual(broken, [], "modules that cannot be parsed:\n" + "\n".join(broken))

    def test_the_seal_process_stages_are_readable(self) -> None:
        """The sealing runner is the one module no test imported, and its gate list must stay real."""
        import seal_process as SP
        names = [s[0] for s in SP.STAGES]
        self.assertEqual(names, ["plan", "build", "test", "validate", "security", "hack", "bench"])
        for stage, artifact, gate, cwd, risk in SP.STAGES:
            self.assertTrue(artifact.startswith("sats/"), stage)
            self.assertTrue(gate.strip(), stage)
            self.assertIn(cwd, ("sats", "."), stage)
            self.assertGreater(risk, 0.0, stage)


if __name__ == "__main__":
    unittest.main()
