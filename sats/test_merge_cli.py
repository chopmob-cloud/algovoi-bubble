"""Gate for merge_cli.py — the operator CLI over bubble_merge.

Run from sats/:  python -W ignore -m unittest test_merge_cli
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SATSDIR = os.getcwd()


def bubble(root, lineage, eras, destroyed=(), window=30, parent=None):
    d = os.path.join(parent or tempfile.mkdtemp(), "b")
    os.makedirs(d, exist_ok=True)
    json.dump({"root": root, "path": list(lineage), "window": window},
              open(os.path.join(d, "lineage.json"), "w", encoding="utf-8"))
    json.dump({"destroyed": list(destroyed)}, open(os.path.join(d, "index.json"), "w", encoding="utf-8"))
    for e in eras:
        open(os.path.join(d, "%012d" % e), "w", encoding="utf-8").write("era-key-%d" % e)
    return d


def cli(*args):
    return subprocess.run([sys.executable, "merge_cli.py", *args], cwd=SATSDIR,
                          capture_output=True, text=True)


class ProbeTests(unittest.TestCase):
    def test_a_related_pair_probes_as_mergeable_and_changes_nothing(self) -> None:
        a = bubble("root-1", ("k0", "left"), [1, 2])
        b = bubble("root-1", ("k0", "right"), [2, 3])
        before = sorted(os.listdir(a)), sorted(os.listdir(b))
        r = cli(a, b)
        self.assertEqual(r.returncode, 0)
        payload = json.loads(r.stdout)
        self.assertTrue(payload["related"])
        self.assertEqual(payload["action"], "merge")
        self.assertEqual((sorted(os.listdir(a)), sorted(os.listdir(b))), before,
                         "a probe must not mutate either bubble")

    def test_different_roots_are_refused_with_that_reason(self) -> None:
        r = cli(bubble("root-1", ("k0",), [1]), bubble("root-2", ("k0",), [1]))
        self.assertEqual(r.returncode, 3)
        self.assertIn("different roots", r.stdout)

    def test_divergent_paths_under_one_root_are_refused_with_their_own_reason(self) -> None:
        r = cli(bubble("root-1", ("kA",), [1]), bubble("root-1", ("kB",), [1]))
        self.assertEqual(r.returncode, 3)
        self.assertIn("no shared key on the path", r.stdout)


class MergeTests(unittest.TestCase):
    def test_a_merge_reports_the_fused_envelope(self) -> None:
        a = bubble("root-1", ("k0", "left"), [1, 2, 3], destroyed=[2], window=30)
        b = bubble("root-1", ("k0", "right"), [3, 4], window=7)
        out = os.path.join(tempfile.mkdtemp(), "fused")
        r = cli(a, b, out)
        self.assertEqual(r.returncode, 0)
        self.assertIn("merged into", r.stdout)
        payload = json.loads(r.stdout[r.stdout.index("{"):])
        self.assertEqual(payload["window"], 7, "fusion must not extend retention")
        self.assertIn(2, payload["tombstoned"])
        self.assertTrue(os.path.isdir(out))
        index = json.load(open(os.path.join(out, "index.json"), encoding="utf-8"))
        self.assertIn("3", index["requires"], "a shared era must require both lineages' keys")

    def test_an_unrelated_pair_with_an_out_arg_writes_nothing(self) -> None:
        out = os.path.join(tempfile.mkdtemp(), "nope")
        r = cli(bubble("root-1", ("k0",), [1]), bubble("root-9", ("k0",), [1]), out)
        self.assertEqual(r.returncode, 3)
        self.assertIn("refused", r.stdout)
        self.assertFalse(os.path.exists(out), "a refused merge must not create its output")


class InterfaceTests(unittest.TestCase):
    def test_a_missing_directory_is_named(self) -> None:
        missing = os.path.join(tempfile.mkdtemp(), "ghost")
        r = cli(missing, bubble("root-1", ("k0",), [1]))
        self.assertEqual(r.returncode, 2)
        self.assertIn(missing, r.stdout)

    def test_too_few_arguments_prints_usage(self) -> None:
        r = cli(bubble("root-1", ("k0",), [1]))
        self.assertEqual(r.returncode, 2)
        self.assertIn("usage", r.stdout.lower())


if __name__ == "__main__":
    unittest.main()
