"""Tests for the nightly packing strand — the guard, not the packer (pack_bubble has its own gate).

The guard exists because two copies of the operator private key were sitting in `cache/` and the
first real pack shipped them into a Google-Drive-synced folder. A pack must refuse, loudly, before
it copies a byte.
"""

from __future__ import annotations

import os
import shutil
import tempfile
import unittest

import nightly_pack
import sats_seal as L


def write(path: str, text: str) -> str:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)
    return path


class GuardTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp(prefix="nightly-")
        self.priv, self.pub = L.write_keypair(os.path.join(self.tmp, "k"))
        self.tree = os.path.join(self.tmp, "tree")
        write(os.path.join(self.tree, "a.py"), "print(1)\n")

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_a_planted_operator_key_stops_the_run(self) -> None:
        shutil.copyfile(self.priv, os.path.join(self.tree, "stray.priv.pem"))
        with self.assertRaises(SystemExit) as ctx:
            nightly_pack.run(self.tree, os.path.join(self.tmp, "out"), self.priv, self.pub, keep=3)
        self.assertIn("operator private key is present in the tree", str(ctx.exception))
        self.assertIn("stray.priv.pem", str(ctx.exception))
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "out", "2026-12-01", "tree")),
                         "a refused run still copied the tree")

    def test_prose_containing_a_pem_header_is_not_a_key(self) -> None:
        write(os.path.join(self.tree, "test_fixture.py"),
              'HEADER = "-----BEGIN " + "PRIVATE KEY-----"\n')
        found = nightly_pack.scan_for_private_keys(
            self.tree, key_matcher=lambda p: nightly_pack._is_the_operator_key(p, b"nope"))
        self.assertEqual(found, [])

    def test_a_clean_tree_packs_and_reports(self) -> None:
        out = os.path.join(self.tmp, "out")
        report = nightly_pack.run(self.tree, out, self.priv, self.pub, keep=3)
        self.assertTrue(report["verified"], report["reasons"])
        self.assertEqual(report["file_count"], 1)
        self.assertTrue(os.path.isfile(os.path.join(out, "nightly.log")))
        pack_dir = report["pack_dir"]
        self.assertTrue(os.path.isfile(os.path.join(pack_dir, "signer.pub.pem")))
        self.assertTrue(os.path.isfile(os.path.join(pack_dir, "pack-report.json")))

    def test_the_pack_records_the_newest_epoch_the_chain_vouches_for(self) -> None:
        """A pack that records nothing about its key can only be trusted as far as its date."""
        import key_rotation
        original = key_rotation.verify_chain_of_custody
        key_rotation.verify_chain_of_custody = lambda _dir: {"ok": True, "epochs": [1, 2, 3]}
        try:
            report = nightly_pack.run(self.tree, os.path.join(self.tmp, "out"), self.priv, self.pub, 5,
                                      chain_dir=self.tmp)
        finally:
            key_rotation.verify_chain_of_custody = original
        self.assertTrue(report["verified"], report.get("reasons"))
        self.assertEqual(report["epoch"], 3)

    def test_a_pack_without_a_chain_claims_no_freshness(self) -> None:
        report = nightly_pack.run(self.tree, os.path.join(self.tmp, "out2"), self.priv, self.pub, 5,
                                  chain_dir=os.path.join(self.tmp, "no-such-chain"))
        self.assertIsNone(report["epoch"])

    def test_a_key_inside_the_root_is_refused_even_before_the_scan(self) -> None:
        shutil.copyfile(self.priv, os.path.join(self.tree, "key.priv.pem"))
        with self.assertRaises(SystemExit) as ctx:
            nightly_pack.run(self.tree, os.path.join(self.tmp, "out"),
                             os.path.join(self.tree, "key.priv.pem"), self.pub, keep=3)
        self.assertIn("lives inside the tree", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
