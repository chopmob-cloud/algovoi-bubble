# SPDX-License-Identifier: Apache-2.0
"""Domain-separation tests for manifest signing."""
from __future__ import annotations

import os
import shutil
import tempfile
import unittest

import bubble_sign as B
import sats_domain as D
import sats_seal as L


class ManifestSignatureTests(unittest.TestCase):
    def setUp(self) -> None:
        self.root = tempfile.mkdtemp(prefix="bubble-sign-")
        self.addCleanup(shutil.rmtree, self.root, True)
        self.dir = os.path.join(self.root, "bubble")
        os.makedirs(self.dir)
        with open(os.path.join(self.dir, "manifest.json"), "wb") as fh:
            fh.write(b'{"artifacts": [], "file_count": 0, "total_bytes": 0}\n')
        keydir = os.path.join(self.root, "keys")
        priv_path, pub_path = L.write_keypair(keydir)
        self.priv = L.load_priv(priv_path)
        self.pub_path = pub_path
        self.priv_path = priv_path

    def test_domain_tagged_signature_verifies(self) -> None:
        self.assertTrue(B.sign_manifest(self.dir, self.priv_path)["ok"])
        self.assertTrue(B.verify_manifest(self.dir, self.pub_path)["ok"])

    def test_sign_reports_the_framed_byte_count(self) -> None:
        r = B.sign_manifest(self.dir, self.priv_path)
        manifest = open(os.path.join(self.dir, "manifest.json"), "rb").read()
        self.assertEqual(r["bytes_signed"], len(D._framed_data("manifest", manifest)))
        self.assertGreater(r["bytes_signed"], len(manifest))

    def test_legacy_untagged_signature_is_refused_by_default(self) -> None:
        manifest = open(os.path.join(self.dir, "manifest.json"), "rb").read()
        with open(os.path.join(self.dir, "manifest.sig"), "w", encoding="utf-8") as fh:
            fh.write(self.priv.sign(manifest).hex())
        r = B.verify_manifest(self.dir, self.pub_path)
        self.assertFalse(r["ok"])
        r_legacy = B.verify_manifest(self.dir, self.pub_path, allow_legacy=True)
        self.assertTrue(r_legacy["ok"])

    def test_other_domain_signature_is_refused_even_as_legacy(self) -> None:
        manifest = open(os.path.join(self.dir, "manifest.json"), "rb").read()
        with open(os.path.join(self.dir, "manifest.sig"), "w", encoding="utf-8") as fh:
            fh.write(D.sign(self.priv, "root", manifest).hex())
        self.assertFalse(B.verify_manifest(self.dir, self.pub_path)["ok"])
        self.assertFalse(B.verify_manifest(self.dir, self.pub_path, allow_legacy=True)["ok"])

    def test_wrong_public_key_is_refused(self) -> None:
        B.sign_manifest(self.dir, self.priv_path)
        other_priv, other_pub = L.write_keypair(os.path.join(self.root, "other-keys"))
        self.assertFalse(B.verify_manifest(self.dir, other_pub)["ok"])

    def test_missing_signature_is_refused(self) -> None:
        r = B.verify_manifest(self.dir, self.pub_path)
        self.assertFalse(r["ok"])
        self.assertFalse(r["signed"])

    def test_missing_public_key_has_a_distinct_reason(self) -> None:
        B.sign_manifest(self.dir, self.priv_path)
        r = B.verify_manifest(self.dir, os.path.join(self.root, "missing-pub.pem"))
        self.assertFalse(r["ok"])
        self.assertTrue(any("public key load failed" in x for x in r["reasons"]), r["reasons"])

    def test_explicit_empty_key_path_does_not_fall_back(self) -> None:
        from unittest import mock
        import sats_custody as CU
        with mock.patch.object(CU, "load_signing_key", return_value="sentinel") as load, \
                mock.patch.object(B, "operator_key_path", side_effect=AssertionError("default path used")):
            self.assertEqual(B.load_operator_key(""), "sentinel")
            self.assertEqual(load.call_args.args[0], "")

    def test_empty_env_override_is_not_ignored(self) -> None:
        from unittest import mock
        with mock.patch.dict(os.environ, {"SATS_KEY_PATH": ""}, clear=False):
            self.assertEqual(B.operator_key_path(), "")

    def test_custody_uses_the_resolved_path_when_a_symlink_is_swapped(self) -> None:
        from unittest import mock
        import sats_custody as CU
        tree = os.path.join(self.root, "worktree")
        os.makedirs(tree, exist_ok=True)
        outside_priv, outside_pub = L.write_keypair(os.path.join(self.root, "outside-keys"))
        inside_priv, inside_pub = L.write_keypair(os.path.join(self.root, "inside-keys"))
        in_tree = os.path.join(tree, "inside.pem")
        with open(inside_priv, "rb") as src, open(in_tree, "wb") as dst:
            dst.write(src.read())
        link = os.path.join(self.root, "operator.pem")
        try:
            os.symlink(outside_priv, link)
        except (OSError, NotImplementedError) as exc:
            self.skipTest("symlinks unavailable: %s" % exc)
        original = CU.check_key_custody
        calls = []

        def swap_after_check(key_path, work_tree, platform=None):
            calls.append(key_path)
            report = original(key_path, work_tree, platform)
            os.remove(link)
            os.symlink(in_tree, link)
            return report

        with mock.patch.object(CU, "default_work_tree", return_value=tree), \
                mock.patch.object(CU, "check_key_custody", side_effect=swap_after_check):
            res = B.sign_manifest(self.dir, link)
        self.assertEqual(len(calls), 1, "the custody check was not invoked during manifest signing")
        self.assertTrue(os.path.islink(link))
        self.assertEqual(os.path.realpath(link), os.path.realpath(in_tree),
                         "the swap after the custody check did not happen")
        self.assertTrue(res["ok"])
        sig = bytes.fromhex(open(os.path.join(self.dir, "manifest.sig"), encoding="utf-8").read())
        manifest = open(os.path.join(self.dir, "manifest.json"), "rb").read()
        self.assertTrue(D.verify(L.load_pub(outside_pub), "manifest", manifest, sig),
                        "the key loaded was not the one the custody check validated")
        self.assertFalse(D.verify(L.load_pub(inside_pub), "manifest", manifest, sig))


if __name__ == "__main__":
    unittest.main()
