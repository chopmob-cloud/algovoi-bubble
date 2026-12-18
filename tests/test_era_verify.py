# SPDX-License-Identifier: Apache-2.0
"""test_era_verify.py — tests for the ERA front door CLI and verifier."""

from __future__ import annotations

import contextlib
import io
import json
import pathlib
import sys
import tempfile
import unittest

_HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(_HERE.parent / "src"))

import era_verify as V  # noqa: E402


class EraVerifyTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.store = self._tmp.name

    def tearDown(self):
        self._tmp.cleanup()

    def test_demo_seal_opens_while_the_era_is_present(self):
        record = V.make_demo_seal(self.store)
        self.assertEqual(record["format"], V.FORMAT)
        self.assertEqual(record["era"], V.DEMO_ERA)
        result = V.verify_seal(record, self.store)
        self.assertEqual(result["status"], "OPENED")
        self.assertEqual(result["era"], V.DEMO_ERA)

    def test_shredding_the_era_destroys_the_seal(self):
        record = V.make_demo_seal(self.store)
        self.assertEqual(V.verify_seal(record, self.store)["status"], "OPENED")
        destroyed = V.shred_era(self.store, record["era"])
        self.assertIn(record["era"], destroyed)
        after = V.verify_seal(record, self.store)
        self.assertEqual(after["status"], "REFUSED")
        self.assertIn("destroyed", after["reason"].lower())
        self.assertFalse(pathlib.Path(self.store, f"{record['era']:012d}").exists())

    def test_tampered_blob_is_refused(self):
        record = V.make_demo_seal(self.store)
        record["blob"] = "!" + record["blob"][1:]
        with self.assertRaises(V.EraVerifyError):
            V.verify_seal(record, self.store)

    def test_plaintext_digest_mismatch_is_refused(self):
        record = V.make_demo_seal(self.store)
        record["plaintext_sha256"] = "0" * 64
        result = V.verify_seal(record, self.store)
        self.assertEqual(result["status"], "REFUSED")
        self.assertIn("digest", result["reason"].lower())

    def test_invalid_format_is_refused_with_named_error(self):
        record = V.make_demo_seal(self.store)
        record["format"] = "not-a-bubble-seal"
        with self.assertRaisesRegex(V.EraVerifyError, "format"):
            V.verify_seal(record, self.store)

    def test_bool_era_is_refused(self):
        record = V.make_demo_seal(self.store)
        record["era"] = True
        with self.assertRaisesRegex(V.EraVerifyError, "era"):
            V.verify_seal(record, self.store)

    def test_bad_habitat_and_blob_are_refused(self):
        record = V.make_demo_seal(self.store)
        record["habitat"] = "zz"
        with self.assertRaisesRegex(V.EraVerifyError, "habitat"):
            V.verify_seal(record, self.store)
        store2 = pathlib.Path(self.store, "second")
        record = V.make_demo_seal(str(store2))
        record["blob"] = "not base64"
        with self.assertRaisesRegex(V.EraVerifyError, "base64"):
            V.verify_seal(record, str(store2))

    def test_wrong_vault_key_is_refused_cleanly(self):
        record = V.make_demo_seal(self.store)
        result = V.verify_seal(record, self.store, vault_key=b"\x00" * 32)
        self.assertEqual(result["status"], "REFUSED")
        with self.assertRaisesRegex(V.EraVerifyError, "32 bytes"):
            V.verify_seal(record, self.store, vault_key=b"\x00")

    def test_demo_reports_all_checks_green(self):
        _, _, destroyed, after, checks = V.run_demo(self.store)
        self.assertTrue(all(ok for _, ok in checks))
        self.assertEqual(destroyed, [V.DEMO_ERA])
        self.assertEqual(after["status"], "REFUSED")

    def test_demo_check_can_fail_when_shred_does_not_destroy(self):
        original = V.shred_era
        V.shred_era = lambda *a, **k: []
        try:
            _, _, _, _, checks = V.run_demo(self.store)
        finally:
            V.shred_era = original
        by_label = dict(checks)
        self.assertFalse(by_label["era listed as destroyed"])
        self.assertFalse(by_label["message refused after shred"])

    def test_cli_default_demo_exits_zero(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = V.main([])
        out = buf.getvalue()
        self.assertEqual(rc, 0)
        self.assertIn("before shred : OPENED", out)
        self.assertIn("after shred  : REFUSED (era has been destroyed)", out)
        self.assertIn("RESULT: 4/4 checks passed", out)

    def test_cli_can_fail_when_shred_does_not_destroy(self):
        original = V.shred_era
        V.shred_era = lambda *a, **k: []
        buf = io.StringIO()
        try:
            with contextlib.redirect_stdout(buf):
                rc = V.main([])
        finally:
            V.shred_era = original
        self.assertEqual(rc, 1)
        self.assertIn("FAIL", buf.getvalue())

    def test_cli_takes_a_seal_file_and_can_shred_it(self):
        record = V.make_demo_seal(self.store)
        seal_path = pathlib.Path(self.store, "seal.json")
        seal_path.write_text(json.dumps(record), encoding="utf-8")
        key_path = pathlib.Path(self.store, "vault-key.txt")
        key_path.write_text(V.DEMO_VAULT_KEY.hex(), encoding="utf-8")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = V.main([str(seal_path), "--store", self.store,
                         "--vault-key-file", str(key_path), "--shred", "--json"])
        report = json.loads(buf.getvalue())
        self.assertEqual(rc, 0)
        self.assertTrue(report["ok"])
        self.assertEqual(report["before"]["status"], "OPENED")
        self.assertEqual(report["after"]["status"], "REFUSED")

    def test_cli_refuses_missing_store_and_bad_key_file(self):
        record = V.make_demo_seal(self.store)
        seal_path = pathlib.Path(self.store, "seal.json")
        seal_path.write_text(json.dumps(record), encoding="utf-8")
        with self.assertRaises(SystemExit):
            V.main([str(seal_path)])
        bad_key = pathlib.Path(self.store, "bad-key.txt")
        bad_key.write_text("not a key", encoding="utf-8")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = V.main([str(seal_path), "--store", self.store,
                         "--vault-key-file", str(bad_key)])
        self.assertEqual(rc, 1)
        self.assertIn("REFUSED", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
