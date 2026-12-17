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
import subprocess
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

    def test_an_os_error_during_write_is_unproven_not_an_uncaught_exception(self) -> None:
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

    def test_a_baseline_failure_fails_the_gate(self) -> None:
        root = self._fixture()
        Path(root, "tests", "test_sample_mod.py").write_text(
            "def test_always_fails():\n    assert False\n", encoding="utf-8"
        )
        mutants = [("M05", "sample_mod.py", "    return 1", "    return 2",
                    ["tests/test_sample_mod.py"])]
        rc, out = self._run(root, mutants)
        self.assertEqual(rc, 1, out)
        self.assertIn("BASELINE FAILED", out)
        self.assertIn("unproven=1", out)

    def test_a_syntax_error_in_a_mutant_is_unproven(self) -> None:
        root = self._fixture()
        mutants = [("M06", "sample_mod.py", "    return 1", "    return :",
                    ["tests/test_sample_mod.py"])]
        rc, out = self._run(root, mutants)
        self.assertEqual(rc, 1, out)
        self.assertIn("UNPROVEN mutant does not compile", out)
        self.assertIn("killed=0 survived=0 unproven=1", out)

    def test_a_restore_failure_aborts_with_a_failed_exit(self) -> None:
        root = self._fixture()
        mutants = [("M07", "sample_mod.py", "    return 1", "    return 2",
                    ["tests/test_sample_mod.py"])]
        real_write = Path.write_text
        writes = []

        def flaky_restore(path: Path, data: str, *args, **kwargs):
            if path.name == "sample_mod.py":
                writes.append(data)
                if len(writes) == 2:
                    raise OSError("simulated restore lock")
            return real_write(path, data, *args, **kwargs)

        out = io.StringIO()
        with mock.patch.object(TOOL, "ROOT", Path(root)), \
                mock.patch.object(TOOL, "MUTANTS", mutants), \
                mock.patch.object(Path, "write_text", flaky_restore), \
                contextlib.redirect_stdout(out):
            with self.assertRaises(SystemExit) as caught:
                TOOL.main()
        self.assertEqual(caught.exception.code, 1)
        self.assertIn("RESTORE FAILED M07", out.getvalue())

    def test_runner_timeout_and_error_are_unproven(self) -> None:
        root = self._fixture()
        mutants = [
            ("M08", "sample_mod.py", "    return 1", "    return 2",
             ["tests/test_sample_mod.py"]),
            ("M09", "sample_mod.py", "UNUSED = 1", "UNUSED = 2",
             ["tests/test_sample_mod.py"]),
        ]
        calls = []

        def flaky_runner(work, env, tests, timeout=180):
            calls.append(1)
            if len(calls) == 1:
                return subprocess.CompletedProcess(["pytest"], 0, "1 passed\n", "")
            if len(calls) == 2:
                raise subprocess.TimeoutExpired("pytest", timeout)
            raise RuntimeError("runner failed")

        out = io.StringIO()
        with mock.patch.object(TOOL, "ROOT", Path(root)), \
                mock.patch.object(TOOL, "MUTANTS", mutants), \
                mock.patch.object(TOOL, "_run_pytest", flaky_runner), \
                contextlib.redirect_stdout(out):
            rc = TOOL.main()
        text = out.getvalue()
        self.assertEqual(rc, 1, text)
        self.assertIn("UNPROVEN timeout", text)
        self.assertIn("UNPROVEN runner error RuntimeError", text)
        self.assertIn("killed=0 survived=0 unproven=2", text)

    def test_a_collection_error_is_unproven_not_killed(self) -> None:
        root = self._fixture()
        mutants = [
            ("M10", "sample_mod.py", "    return 1", "    return 2",
             ["tests/test_sample_mod.py"]),
        ]
        calls = []

        def collection_error_runner(work, env, tests, timeout=180):
            calls.append(1)
            if len(calls) == 1:
                return subprocess.CompletedProcess(["pytest"], 0, "1 passed\n", "")
            return subprocess.CompletedProcess(
                ["pytest"], 1, "ERROR collecting tests/test_sample_mod.py\n", ""
            )

        out = io.StringIO()
        with mock.patch.object(TOOL, "ROOT", Path(root)), \
                mock.patch.object(TOOL, "MUTANTS", mutants), \
                mock.patch.object(TOOL, "_run_pytest", collection_error_runner), \
                contextlib.redirect_stdout(out):
            rc = TOOL.main()
        text = out.getvalue()
        self.assertEqual(rc, 1, text)
        self.assertIn("UNPROVEN pytest exit 1", text)
        self.assertIn("killed=0 survived=0 unproven=1", text)

    def test_a_baseline_timeout_fails_the_gate(self) -> None:
        root = self._fixture()
        mutants = [
            ("M11", "sample_mod.py", "    return 1", "    return 2",
             ["tests/test_sample_mod.py"]),
        ]

        def timeout_runner(work, env, tests, timeout=180):
            raise subprocess.TimeoutExpired("pytest", timeout)

        out = io.StringIO()
        with mock.patch.object(TOOL, "ROOT", Path(root)), \
                mock.patch.object(TOOL, "MUTANTS", mutants), \
                mock.patch.object(TOOL, "_run_pytest", timeout_runner), \
                contextlib.redirect_stdout(out):
            rc = TOOL.main()
        text = out.getvalue()
        self.assertEqual(rc, 1, text)
        self.assertIn("BASELINE UNPROVEN timeout", text)
        self.assertIn("killed=0 survived=0 unproven=1", text)


if __name__ == "__main__":
    unittest.main()
