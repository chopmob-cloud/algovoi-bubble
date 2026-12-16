# SPDX-License-Identifier: Apache-2.0
"""Unit tests for the private-core mutation harness itself.

The harness decides whether the mutation gate passes, so its killed/survived/unproven
classification is tested against small throwaway fixture packages.
"""
from __future__ import annotations

import contextlib
import importlib.util
import io
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

_TOOL_PATH = Path(__file__).resolve().parent.parent / "tools" / "private_core_mutation_check.py"
_SPEC = importlib.util.spec_from_file_location("private_core_mutation_check", _TOOL_PATH)
assert _SPEC is not None and _SPEC.loader is not None
TOOL = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(TOOL)


class MutationHarnessTests(unittest.TestCase):
    def _fixture(self) -> str:
        root = tempfile.mkdtemp(prefix="mutant-harness-test-")
        self.addCleanup(shutil.rmtree, root, True)
        Path(root, "src").mkdir()
        Path(root, "tests").mkdir()
        Path(root, "src", "sample_mod.py").write_text(
            "def value():\n    return 1\n\nUNUSED = 1\n", encoding="utf-8"
        )
        Path(root, "tests", "test_sample_mod.py").write_text(
            "import sample_mod\n\ndef test_value():\n    assert sample_mod.value() == 1\n",
            encoding="utf-8",
        )
        return root

    def _run(self, root: str, mutants: list) -> tuple[int, str]:
        out = io.StringIO()
        with mock.patch.object(TOOL, "ROOT", Path(root)), \
                mock.patch.object(TOOL, "MUTANTS", mutants), \
                contextlib.redirect_stdout(out):
            rc = TOOL.main()
        return rc, out.getvalue()

    def test_a_killed_mutant_passes_the_gate(self) -> None:
        root = self._fixture()
        mutants = [("M01", "sample_mod.py", "    return 1", "    return 2",
                    ["tests/test_sample_mod.py"])]
        rc, out = self._run(root, mutants)
        self.assertEqual(rc, 0, out)
        self.assertIn("killed=1 survived=0 unproven=0", out)

    def test_a_survived_mutant_fails_the_gate(self) -> None:
        root = self._fixture()
        mutants = [("M02", "sample_mod.py", "UNUSED = 1", "UNUSED = 2",
                    ["tests/test_sample_mod.py"])]
        rc, out = self._run(root, mutants)
        self.assertEqual(rc, 1, out)
        self.assertIn("SURVIVED", out)
        self.assertIn("killed=0 survived=1 unproven=0", out)

    def test_a_missing_anchor_is_unproven_and_fails_the_gate(self) -> None:
        root = self._fixture()
        mutants = [("M03", "sample_mod.py", "NOT PRESENT", "x",
                    ["tests/test_sample_mod.py"])]
        rc, out = self._run(root, mutants)
        self.assertEqual(rc, 1, out)
        self.assertIn("UNPROVEN anchor count 0", out)
        self.assertIn("killed=0 survived=0 unproven=1", out)

    def test_a_write_error_is_unproven_not_an_uncaught_exception(self) -> None:
        root = self._fixture()
        mutants = [("M04", "sample_mod.py", "    return 1", "    return 2",
                    ["tests/test_sample_mod.py"])]
        real_write = Path.write_text
        calls = []

        def flaky_write(path: Path, data: str, *args, **kwargs):
            if path.name == "sample_mod.py" and not calls:
                calls.append(1)
                raise OSError("simulated lock")
            return real_write(path, data, *args, **kwargs)

        out = io.StringIO()
        with mock.patch.object(TOOL, "ROOT", Path(root)), \
                mock.patch.object(TOOL, "MUTANTS", mutants), \
                mock.patch.object(Path, "write_text", flaky_write), \
                contextlib.redirect_stdout(out):
            rc = TOOL.main()
        self.assertEqual(rc, 1, out.getvalue())
        self.assertIn("UNPROVEN write failed OSError", out.getvalue())
        self.assertIn("killed=0 survived=0 unproven=1", out.getvalue())


if __name__ == "__main__":
    unittest.main()
