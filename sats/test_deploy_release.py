"""Gate for deploy_release.py — deterministic archive, integrity-checked install, real rollback.

Run from sats/:  python -W ignore -m unittest test_deploy_release
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile

import deploy_release as D

PY = sys.executable


def tree(files=None):
    root = tempfile.mkdtemp()
    for rel, text in (files or {"a.txt": "alpha\n", "sub/b.txt": "beta\n"}).items():
        full = os.path.join(root, rel)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        open(full, "w", encoding="utf-8").write(text)
    return root


class DeterminismTests(unittest.TestCase):
    def test_two_builds_of_one_tree_are_byte_identical(self) -> None:
        root, out = tree(), tempfile.mkdtemp()
        a = D.build(root, out, "x", include=(".",))
        b = D.build(root, out, "x", include=(".",))
        self.assertEqual(a["sha256"], b["sha256"], "a release hash is only useful if it is stable")

    def test_the_manifest_counts_and_hashes_every_file(self) -> None:
        m = D.manifest(tree(), (".",))
        self.assertEqual([f["path"] for f in m["files"]], ["a.txt", "sub/b.txt"])
        self.assertEqual(m["count"], 2)

    def test_a_changed_byte_changes_the_root_hash(self) -> None:
        root = tree()
        before = D.manifest(root, (".",))["root_hash"]
        open(os.path.join(root, "a.txt"), "w", encoding="utf-8").write("changed\n")
        self.assertNotEqual(before, D.manifest(root, (".",))["root_hash"])

    def test_caches_and_logs_are_not_shipped(self) -> None:
        root = tree({"a.txt": "a", "__pycache__/x.pyc": "junk", "logs/run.log": "noise"})
        paths = [f["path"] for f in D.manifest(root, (".",))["files"]]
        self.assertEqual(paths, ["a.txt"])


class IntegrityTests(unittest.TestCase):
    def test_a_clean_archive_verifies(self) -> None:
        a = D.build(tree(), tempfile.mkdtemp(), "x", include=(".",))
        self.assertTrue(D.verify_archive(a["archive"])["ok"])

    def test_an_altered_archive_is_refused_without_a_traceback(self) -> None:
        a = D.build(tree(), tempfile.mkdtemp(), "x", include=(".",))
        bad = os.path.join(tempfile.mkdtemp(), "bad.zip")
        data = bytearray(open(a["archive"], "rb").read())
        data[len(data) // 2] ^= 0xFF
        open(bad, "wb").write(bytes(data))
        v = D.verify_archive(bad)
        self.assertFalse(v["ok"])
        self.assertTrue(v["reason"])

    def test_a_missing_archive_is_named(self) -> None:
        v = D.verify_archive(os.path.join(tempfile.mkdtemp(), "ghost.zip"))
        self.assertFalse(v["ok"])
        self.assertIn("no such archive", v["reason"])

    def test_a_tampered_archive_installs_nothing(self) -> None:
        a = D.build(tree(), tempfile.mkdtemp(), "x", include=(".",))
        bad = os.path.join(tempfile.mkdtemp(), "bad.zip")
        with zipfile.ZipFile(a["archive"]) as zin, zipfile.ZipFile(bad, "w") as zout:
            for item in zin.infolist():
                data = zin.read(item.filename)
                if item.filename == "a.txt":
                    data = b"tampered"
                zout.writestr(item, data)
        target = os.path.join(tempfile.mkdtemp(), "deploy")
        r = D.install(bad, target)
        self.assertFalse(r["ok"])
        self.assertIn("refused", r["reason"])
        self.assertFalse(os.path.exists(target), "a refused install must not create its target")


class InstallTests(unittest.TestCase):
    def test_install_points_current_at_the_release_and_ships_no_manifest(self) -> None:
        a = D.build(tree(), tempfile.mkdtemp(), "x", include=(".",))
        target = os.path.join(tempfile.mkdtemp(), "deploy")
        r = D.install(a["archive"], target)
        self.assertTrue(r["ok"])
        self.assertEqual(open(os.path.join(target, "CURRENT"), encoding="utf-8").read().strip(),
                         r["installed_at"])
        self.assertTrue(os.path.isfile(os.path.join(r["installed_at"], "a.txt")))
        self.assertFalse(os.path.exists(os.path.join(r["installed_at"], "MANIFEST.json")))

    def test_a_second_install_remembers_the_first_and_rollback_returns_to_it(self) -> None:
        out, target = tempfile.mkdtemp(), os.path.join(tempfile.mkdtemp(), "deploy")
        one = D.install(D.build(tree({"a.txt": "one"}), out, "x", include=(".",))["archive"], target)
        two = D.install(D.build(tree({"a.txt": "two"}), out, "x", include=(".",))["archive"], target)
        self.assertTrue(two["ok"])
        self.assertEqual(two["previous"], one["installed_at"])
        rb = D.rollback(target)
        self.assertTrue(rb["ok"])
        self.assertEqual(rb["now_at"], one["installed_at"])
        self.assertEqual(open(os.path.join(target, "CURRENT"), encoding="utf-8").read().strip(),
                         one["installed_at"])

    def test_rollback_without_a_previous_release_refuses(self) -> None:
        out, target = tempfile.mkdtemp(), os.path.join(tempfile.mkdtemp(), "deploy")
        D.install(D.build(tree(), out, "x", include=(".",))["archive"], target)
        r = D.rollback(target)
        self.assertFalse(r["ok"])
        self.assertIn("no previous", r["reason"])

    def test_dry_run_writes_nothing(self) -> None:
        root, out = tree(), tempfile.mkdtemp()
        b = D.build(root, os.path.join(out, "rel"), "x", include=(".",), dry_run=True)
        self.assertFalse(os.path.exists(os.path.join(out, "rel")))
        target = os.path.join(tempfile.mkdtemp(), "deploy")
        real = D.build(root, out, "x", include=(".",))
        i = D.install(real["archive"], target, dry_run=True)
        self.assertTrue(i["ok"])
        self.assertFalse(os.path.exists(target))


class SmokeTests(unittest.TestCase):
    """An install must prove the tree runs, not only that its bytes match a manifest."""

    def _satstree(self, files):
        root = tempfile.mkdtemp()
        os.makedirs(os.path.join(root, "sats"), exist_ok=True)
        for name, text in files.items():
            open(os.path.join(root, "sats", name), "w", encoding="utf-8").write(text)
        return root

    def test_install_reports_the_smoke_it_ran(self) -> None:
        root = self._satstree({"ok.py": "VALUE = 1\n"})
        a = D.build(root, tempfile.mkdtemp(), "x", include=("sats",))
        r = D.install(a["archive"], os.path.join(tempfile.mkdtemp(), "t"))
        self.assertTrue(r["ok"])
        self.assertIn("smoke", r)
        self.assertTrue(r["smoke"]["ok"])
        self.assertEqual([c["name"] for c in r["smoke"]["checks"]], ["compiles"])

    def test_a_release_that_does_not_compile_is_refused_and_leaves_nothing(self) -> None:
        """The exact defect this smoke exists for: seal_process.py shipped with an unterminated string."""
        root = self._satstree({"broken.py": "def (\n"})
        a = D.build(root, tempfile.mkdtemp(), "x", include=("sats",))
        target = os.path.join(tempfile.mkdtemp(), "deploy")
        r = D.install(a["archive"], target)
        self.assertFalse(r["ok"])
        self.assertIn("smoke", r["reason"])
        self.assertFalse(os.path.exists(target), "a refused install must leave nothing behind")


class InterfaceTests(unittest.TestCase):
    def test_an_unknown_command_is_refused(self) -> None:
        r = subprocess.run([PY, "deploy_release.py", "frobnicate"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 2)
        self.assertIn("unknown command", r.stdout)

    def test_build_against_a_missing_root_is_named(self) -> None:
        missing = os.path.join(tempfile.mkdtemp(), "ghost")
        r = subprocess.run([PY, "deploy_release.py", "build", "--root", missing],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 2)
        self.assertIn(missing, r.stdout + r.stderr, "the missing path must be named")


if __name__ == "__main__":
    unittest.main()


class EscapingArchiveTests(unittest.TestCase):
    """An archive whose member leaves the target must be refused by the installer, not the extractor
    alone: this is the boundary a host actually crosses."""

    def _build_then_add(self, extra_name, data):
        tmp = tempfile.mkdtemp()
        src = D.build(tree({"sats/ok.py": "x = 1\n"}), os.path.join(tmp, "rel"))
        arc = src["archive"]
        injected = arc + ".bad.zip"
        shutil.copy2(arc, injected)
        with zipfile.ZipFile(injected, "a") as z:
            z.writestr(extra_name, data)
        return tmp, injected

    def test_a_member_that_escapes_the_target_installs_nothing(self):
        tmp, arc = self._build_then_add("../../escape.txt", b"pwn")
        target = os.path.join(tmp, "host")
        r = D.install(arc, target)
        self.assertFalse(r["ok"], r)
        self.assertIn("refused", r["reason"])
        self.assertFalse(os.path.exists(os.path.join(tmp, "escape.txt")),
                         "a member escaped the target")
        self.assertFalse(os.path.isdir(target), "the installer created the target anyway")

    def test_the_refusal_names_the_member(self):
        tmp, arc = self._build_then_add("/abs/evil.txt", b"pwn")
        r = D.install(arc, os.path.join(tmp, "host"))
        self.assertIn("evil.txt", r["reason"])
