# SPDX-License-Identifier: Apache-2.0
"""Gate for F1: custody is the only binding, so it is the only thing worth engineering.

If the bubble is a free mass bound only to key holders, then everything hangs on one question: where
is the key, who can read it, and is that still true tomorrow. This gate pins the checks that make the
answer provable rather than assumed.

Contract (`sats_custody.py`):

    CUSTODY_MODE = 0o600
    class CustodyError(ValueError)
    def check_mode(mode: int) -> None
    def check_key_location(key_path: str, work_tree: str) -> str
    def check_key_custody(key_path, work_tree, platform=os.name) -> dict
    def scan_for_key_material(root: str) -> dict
    def load_signing_key(key_path, work_tree, platform=os.name)

Rules:

- `check_mode`: refuse any group/other bit (`mode & 0o077`), refuse a file that is not owner-readable
  (`not mode & 0o400`), refuse any execute bit (`mode & 0o111`). `0o600` and `0o400` pass.
- `check_key_location`: compare **real paths** and refuse when the key resolves inside the tree, so a
  symlink from outside into the tree is refused too. Returns the resolved path.
- `check_key_custody`: location always enforced. Mode enforced on POSIX. On Windows `st_mode` cannot see
  NTFS ACLs, so the result must say `mode_enforced: False` and carry a warning — no caller may claim a
  Windows mode was verified.
- `scan_for_key_material`: walk the tree, report every file containing a `PRIVATE KEY` block, clean or not.
- `load_signing_key`: run the custody checks **before** reading the file.

The gate proves both directions throughout: refusal on the hostile case, acceptance on the legitimate
one. A checker that refuses everything is as useless as one that refuses nothing.
"""

from __future__ import annotations

import os
import shutil
import tempfile
import unittest
from unittest import mock

import sats_custody as CU
import sats_seal as L


class ModeTests(unittest.TestCase):
    def test_owner_only_modes_pass(self):
        for mode in (0o600, 0o400):
            CU.check_mode(mode)

    def test_group_or_other_access_is_refused(self):
        for mode in (0o644, 0o640, 0o604, 0o606, 0o660, 0o666, 0o700, 0o004, 0o040):
            with self.assertRaises(CU.CustodyError, msg=oct(mode)):
                CU.check_mode(mode)

    def test_unreadable_or_executable_is_refused(self):
        for mode in (0o000, 0o200, 0o100, 0o500):
            with self.assertRaises(CU.CustodyError, msg=oct(mode)):
                CU.check_mode(mode)

    def test_non_integer_mode_is_refused(self):
        for bad in ("600", None, True, 384.0):
            with self.assertRaises(CU.CustodyError, msg=repr(bad)):
                CU.check_mode(bad)


class LocationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="custody-")
        self.tree = os.path.join(self.tmp, "tree")
        self.vault = os.path.join(self.tmp, "vault")
        os.makedirs(os.path.join(self.tree, "sats", "keys"), exist_ok=True)
        os.makedirs(self.vault, exist_ok=True)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _touch(self, path):
        with open(path, "wb") as fh:
            fh.write(b"x")
        return path

    def test_key_outside_the_tree_is_accepted(self):
        key = self._touch(os.path.join(self.vault, "key.priv.pem"))
        self.assertEqual(CU.check_key_location(key, self.tree), os.path.realpath(key))

    def test_key_inside_the_tree_is_refused(self):
        for rel in ("key.priv.pem", "sats/key.priv.pem", "sats/keys/key.priv.pem"):
            key = self._touch(os.path.join(self.tree, rel))
            with self.assertRaises(CU.CustodyError, msg=rel):
                CU.check_key_location(key, self.tree)

    def test_relative_paths_are_resolved_before_comparison(self):
        key = self._touch(os.path.join(self.tree, "sats", "keys", "key.priv.pem"))
        rel = os.path.relpath(key)
        with self.assertRaises(CU.CustodyError):
            CU.check_key_location(rel, self.tree)

    def test_tree_may_be_given_with_a_trailing_separator(self):
        key = self._touch(os.path.join(self.vault, "key.priv.pem"))
        CU.check_key_location(key, self.tree + os.sep)

    def test_windows_case_variants_of_the_tree_are_not_a_bypass(self):
        """A case-differing tree path must still refuse: guards against abspath replacing realpath."""
        if os.name != "nt":
            self.skipTest("case-insensitive paths are a Windows property")
        key = self._touch(os.path.join(self.tree, "sats", "keys", "key.priv.pem"))
        variant = self.tree.replace("tree", "TREE")
        self.assertNotEqual(variant, self.tree)
        with self.assertRaises(CU.CustodyError):
            CU.check_key_location(key, variant)

    def test_filesystem_root_node_contains_every_absolute_key(self):
        root = os.path.abspath(os.sep)
        key = self._touch(os.path.join(self.vault, "key.priv.pem"))
        with self.assertRaises(CU.CustodyError):
            CU.check_key_location(key, root)

    def test_symlink_from_outside_into_the_tree_is_refused(self):
        target = self._touch(os.path.join(self.tree, "sats", "keys", "key.priv.pem"))
        link = os.path.join(self.vault, "key.priv.pem")
        try:
            os.symlink(target, link)
        except (OSError, NotImplementedError, AttributeError):
            self.skipTest("symlinks unavailable on this host")
        with self.assertRaises(CU.CustodyError):
            CU.check_key_location(link, self.tree)

    def test_non_string_arguments_are_refused(self):
        for bad in (None, 42, b"/x"):
            with self.assertRaises(CU.CustodyError, msg=repr(bad)):
                CU.check_key_location(bad, self.tree)


class CustodyReportTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="custody2-")
        self.tree = os.path.join(self.tmp, "tree")
        self.vault = os.path.join(self.tmp, "vault")
        os.makedirs(self.tree, exist_ok=True)
        os.makedirs(self.vault, exist_ok=True)
        self.priv_path, self.pub_path = L.write_keypair(self.vault)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_posix_report_enforces_and_names_the_mode(self):
        # NTFS does not carry POSIX mode bits, so this branch is proven on the Linux workers
        # (8020/8021); on Windows chmod is a no-op and the test would assert nothing.
        if os.name != "posix":
            self.skipTest("POSIX mode bits unavailable on this host; proven on 8020/8021")
        os.chmod(self.priv_path, 0o600)
        res = CU.check_key_custody(self.priv_path, self.tree, platform="posix")
        self.assertTrue(res["ok"])
        self.assertTrue(res["mode_enforced"])
        self.assertEqual(res["mode"], "0o600")

    def test_posix_report_refuses_a_world_readable_key(self):
        if os.name != "posix":
            self.skipTest("POSIX mode bits unavailable on this host; proven on 8020/8021")
        os.chmod(self.priv_path, 0o644)
        with self.assertRaises(CU.CustodyError):
            CU.check_key_custody(self.priv_path, self.tree, platform="posix")

    def test_windows_report_never_claims_the_mode_was_verified(self):
        res = CU.check_key_custody(self.priv_path, self.tree, platform="nt")
        self.assertTrue(res["ok"])
        self.assertFalse(res["mode_enforced"], "a Windows mode check was claimed")
        self.assertTrue(res["warnings"], "no warning about unverifiable ACLs")

    def test_missing_key_is_refused(self):
        with self.assertRaises(CU.CustodyError):
            CU.check_key_custody(os.path.join(self.vault, "nope.pem"), self.tree, platform="nt")

    def test_load_signing_key_refuses_an_in_tree_key_before_reading_it(self):
        inside = os.path.join(self.tree, "key.priv.pem")
        shutil.copy2(self.priv_path, inside)
        loader = mock.Mock(side_effect=AssertionError(
            "the in-tree private key was read before the custody check"))
        with mock.patch("sats_seal.load_priv_bytes", loader):
            with self.assertRaises(CU.CustodyError):
                CU.load_signing_key(inside, self.tree, platform="nt")
        loader.assert_not_called()
        key = CU.load_signing_key(self.priv_path, self.tree, platform="nt")
        self.assertIsNotNone(key)

    def test_load_signing_key_goes_through_assert_operator_key(self):
        marker = RuntimeError("guard reached")
        with mock.patch.object(CU, "assert_operator_key", side_effect=marker) as guard:
            with self.assertRaises(RuntimeError) as caught:
                CU.load_signing_key(self.priv_path, self.tree, platform="nt")
        self.assertIs(caught.exception, marker)
        guard.assert_called_once_with(self.priv_path, self.tree, platform="nt")


class ScanTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="scan-")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_clean_tree_reports_clean(self):
        os.makedirs(os.path.join(self.tmp, "a", "b"), exist_ok=True)
        with open(os.path.join(self.tmp, "a", "b", "note.txt"), "w", encoding="utf-8") as fh:
            fh.write("nothing secret here\n")
        res = CU.scan_for_key_material(self.tmp)
        self.assertTrue(res["ok"])
        self.assertEqual(res["hits"], [])

    def test_lowercase_pem_header_is_detected(self) -> None:
        path = os.path.join(self.tmp, "lower.pem")
        with open(path, "wb") as fh:
            fh.write(b"-----begin private key-----\nMIIB\n")
        res = CU.scan_for_key_material(self.tmp)
        self.assertFalse(res["ok"])
        self.assertIn("lower.pem", res["hits"])
        os.remove(path)

    def test_pem_header_straddling_a_scan_chunk_is_detected(self) -> None:
        path = os.path.join(self.tmp, "straddle.bin")
        with open(path, "wb") as fh:
            fh.write(b"x" * ((1 << 20) - 5) + b"-----BEGIN PRIVATE KEY-----\n")
        res = CU.scan_for_key_material(self.tmp)
        self.assertFalse(res["ok"])
        self.assertIn("straddle.bin", res["hits"])
        os.remove(path)

    def test_planted_key_is_found_whatever_the_extension(self):
        for name in ("key.priv.pem", "innocent.txt", "shard.bin", "notes.md"):
            with open(os.path.join(self.tmp, name), "w", encoding="utf-8") as fh:
                fh.write("-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----\n")
            res = CU.scan_for_key_material(self.tmp)
            self.assertFalse(res["ok"], f"{name} was not flagged")
            self.assertIn(name, res["hits"])
            os.remove(os.path.join(self.tmp, name))

    def test_prose_and_own_source_are_not_false_positives(self):
        """A scanner that flags its own source or the words in prose cannot be used as a precondition."""
        phrase = "PRIVATE" + " KEY"
        with open(os.path.join(self.tmp, "readme.md"), "w", encoding="utf-8") as fh:
            fh.write("never commit a " + phrase + " here; see the custody rules" + chr(10))
        with open(os.path.join(self.tmp, "scanner.py"), "w", encoding="utf-8") as fh:
            fh.write('MARKER = b"' + phrase + '"' + chr(10))
        res = CU.scan_for_key_material(self.tmp)
        self.assertTrue(res["ok"], f"prose falsely flagged: {res['hits']}")

    def test_only_a_real_pem_block_counts(self):
        head, tail, nl = "-----BEGIN ", " KEY-----", chr(10)
        cases = (
            ("real.pem", head + "PRIVATE" + tail + nl + "MIIB" + nl + "-----END PRIVATE KEY-----" + nl, False),
            ("enc.pem", head + "ENCRYPTED PRIVATE" + tail + nl + "MIIB" + nl, False),
            ("rsa.pem", head + "RSA PRIVATE" + tail + nl + "MIIB" + nl, False),
            ("truncated.txt", head + "PRIVATE" + tail + "." + nl + "MIIB" + nl, False),
            ("wordlist.txt", "PRIVATE" + " KEY" + nl + "private key" + nl, True),
        )
        for name, body, expect in cases:
            path = os.path.join(self.tmp, name)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(body)
            res = CU.scan_for_key_material(self.tmp)
            self.assertEqual(res["ok"], expect, f"{name}: {res['hits']}")
            os.remove(path)

    def test_max_prefix_pem_header_straddling_chunk_is_detected(self) -> None:
        header = b"-----BEGIN " + b"A" * 31 + b" PRIVATE KEY-----\nMIIB\n"
        pad = (1 << 20) - 20
        path = os.path.join(self.tmp, "max-prefix-straddle.bin")
        with open(path, "wb") as fh:
            fh.write(b"x" * pad + header)
        res = CU.scan_for_key_material(self.tmp)
        self.assertFalse(res["ok"])
        self.assertIn("max-prefix-straddle.bin", res["hits"])
        os.remove(path)

    def test_unreadable_file_is_refused_not_ignored(self) -> None:
        path = os.path.join(self.tmp, "unreadable.bin")
        with open(path, "wb") as fh:
            fh.write(b"x\n")
        with mock.patch("builtins.open", side_effect=PermissionError("denied")):
            with self.assertRaises(CU.CustodyError):
                CU.scan_for_key_material(self.tmp)

    def test_missing_scan_root_is_refused(self) -> None:
        with self.assertRaises(CU.CustodyError):
            CU.scan_for_key_material(os.path.join(self.tmp, "does-not-exist"))

    def test_scan_root_file_is_refused(self) -> None:
        path = os.path.join(self.tmp, "not-a-dir.txt")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("x\n")
        with self.assertRaises(CU.CustodyError):
            CU.scan_for_key_material(path)

    def test_real_bubble_carries_no_private_key(self):
        """The shipped archive is evidence; it must never contain key material."""
        archive = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                               "archive")
        if not os.path.isdir(archive):
            self.skipTest("no archive on this host")
        res = CU.scan_for_key_material(archive)
        self.assertTrue(res["ok"], f"private key material in the archive: {res['hits']}")


if __name__ == "__main__":
    unittest.main()
