"""T14 gate: operational exposure audit.

Every test runs against fixtures, so the gate proves the *scanner* works (it must flag a planted
listener, a planted key leak and an unpinned dependency), then audits the real tree.
"""
from __future__ import annotations

import os
import pathlib
import tempfile
import unittest

import cryptography
import ops_audit as O


def _write(root: pathlib.Path, name: str, text: str) -> None:
    p = root / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")


class OpsAuditTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="ops-"))
        self.addCleanup(lambda: __import__("shutil").rmtree(self.tmp, True))

    def test_shape(self) -> None:
        r = O.audit(str(self.tmp))
        for key in ("listeners", "dangerous_calls", "key_leaks", "dependency", "ok"):
            self.assertIn(key, r)

    def test_clean_tree_is_clean(self) -> None:
        _write(self.tmp, "core.py", "def f(x):\n    return x + 1\n")
        _write(self.tmp, "requirements.lock",
               f"cryptography=={__import__('cryptography').__version__} --hash=sha256:deadbeef\n")
        r = O.audit(str(self.tmp))
        self.assertEqual(r["listeners"], [])
        self.assertEqual(r["key_leaks"], [])
        self.assertTrue(r["ok"], r)

    def test_planted_listener_is_found(self) -> None:
        _write(self.tmp, "svc.py", "import socket\ns = socket.socket()\ns.bind(('0.0.0.0', 9))\ns.listen(5)\n")
        r = O.audit(str(self.tmp))
        self.assertTrue(r["listeners"], "scanner failed to see bind/listen")
        self.assertFalse(r["ok"])

    def test_planted_dynamic_exec_is_found(self) -> None:
        _write(self.tmp, "bad.py", "import pickle\ndef f(b):\n    return pickle.loads(b)\n")
        r = O.audit(str(self.tmp))
        self.assertTrue(r["dangerous_calls"], "scanner failed to see pickle.loads")
        self.assertFalse(r["ok"])

    def test_planted_key_leak_is_found(self) -> None:
        pem = ("-----BEGIN PRIVATE KEY-----\n"
               "MC4CAQAwBQYDK2VwBCIEIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n"
               "-----END PRIVATE KEY-----\n")
        _write(self.tmp, "logs/run.log", f"debug: loaded key\n{pem}\n")
        _write(self.tmp, "ledger.jsonl", '{"privkey": "%s"}\n' % ("ab" * 64))
        r = O.audit(str(self.tmp))
        self.assertEqual(len(r["key_leaks"]), 2, r["key_leaks"])
        self.assertFalse(r["ok"])

    def test_unpinned_dependency_is_found(self) -> None:
        _write(self.tmp, "requirements.lock", "cryptography\n")
        r = O.audit(str(self.tmp))
        self.assertFalse(r["dependency"]["pinned"], r["dependency"])
        self.assertFalse(r["ok"])

    def test_hashed_pin_is_accepted(self) -> None:
        _write(self.tmp, "requirements.lock",
               f"cryptography=={__import__('cryptography').__version__} --hash=sha256:deadbeef\n")
        r = O.audit(str(self.tmp))
        self.assertTrue(r["dependency"]["pinned"])
        self.assertTrue(r["dependency"]["hashed"])

    def test_scanner_excludes_itself_and_test_files(self) -> None:
        _write(self.tmp, "ops_audit.py", "import socket\ns = socket.socket()\n")
        _write(self.tmp, "test_fixture.py", "import pickle\ndef f(b):\n    return pickle.loads(b)\n")
        _write(self.tmp, "svc.py", "import socket\ns = socket.socket()\n")
        r = O.audit(str(self.tmp))
        files = {x["file"] for x in r["listeners"]}
        self.assertEqual(files, {"svc.py"}, f"scanner scanned itself or its tests: {files}")
        self.assertEqual([x["file"] for x in r["dangerous_calls"]], [],
                         "scanner scanned test fixtures as production code")

    def test_hashes_and_signatures_are_not_leaks(self) -> None:
        line = ('{"block_hash": "%s", "prev_hash": "%s", "signature": "%s", "pubkey": "%s"}\n'
                % ("ab" * 32, "cd" * 32, "ef" * 32, "01" * 32))
        _write(self.tmp, "ledger.jsonl", line)
        r = O.audit(str(self.tmp))
        self.assertEqual(r["key_leaks"], [], f"digests reported as key material: {r['key_leaks']}")

    def test_real_tree_if_present(self) -> None:
        root = pathlib.Path(".")
        if not (root / "sats_core.py").exists():
            self.skipTest("not run inside the sats tree")
        r = O.audit(str(root))
        self.assertEqual(r["listeners"], [], f"listener found: {r['listeners']}")
        self.assertEqual(r["key_leaks"], [], f"key material leaked: {r['key_leaks']}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
