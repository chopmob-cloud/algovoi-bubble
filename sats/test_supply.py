"""T10: supply — the lock file that exists is now the one that is enforced.

`sats/requirements.lock` has pinned `cryptography==50.0.1` with nine wheel hashes since the tree was
built, and nothing has ever read it. A pin that nothing checks is a comment: an upgrade on the host,
a second install path, or a dependency pulled in by a module nobody re-read all pass silently, and
the next release test still says PASS because it runs on whatever happens to be installed.

The gate is therefore about the lock being load-bearing, not about it existing:

- every third-party module the tree imports is declared in the lock (stdlib and this repo's own
  modules excluded by name and by the presence of a file);
- every declared entry has a version and at least one hash, so `pip install --require-hashes` is
  possible and a lock entry cannot be "the version I have";
- the running interpreter satisfies the lock. This is the assertion that goes red when the host is
  upgraded underneath a green suite, which is the failure the whole tranche is for;
- three tamper cases prove the audit reports what it claims: a wrong version, a hashless entry, and
  an import that is not declared.
"""

import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import sats_supply as S  # noqa: E402

LOCK = os.path.join(HERE, "requirements.lock")

import checkout  # noqa: E402


def write_lock(tmpdir, body, name="requirements.lock"):
    path = os.path.join(tmpdir, name)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(body)
    return path


@unittest.skipUnless(checkout.IS_REPO_ROOT, checkout.NEEDS_ROOT)
class LockTests(unittest.TestCase):
    def test_the_real_lock_parses_and_every_entry_is_pinned_with_a_hash(self):
        pins = S.parse_lock(LOCK)
        self.assertIn("cryptography", pins, "the lock must pin the one dependency the tree leans on")
        for name, pin in pins.items():
            self.assertRegex(pin["version"], r"^\d", f"{name}: version is not a version")
            self.assertGreaterEqual(len(pin["hashes"]), 1, f"{name}: pinned without a hash")
            for digest in pin["hashes"]:
                self.assertRegex(digest, r"^[0-9a-f]{64}$", f"{name}: hash is not sha256 hex")

    def test_a_hashless_entry_is_reported_not_tolerated(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = write_lock(tmp, "cryptography==50.0.1\n")
            report = S.audit(lock_path=path, root=ROOT)
            self.assertIn("cryptography", report["hashless"])
            self.assertFalse(report["ok"])

    def test_a_version_the_host_does_not_have_is_a_finding(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = write_lock(tmp, "cryptography==0.0.1 \\\n    --hash=sha256:" + "0" * 64 + "\n")
            report = S.audit(lock_path=path, root=ROOT)
            mismatched = {m["name"] for m in report["version_mismatch"]}
            self.assertIn("cryptography", mismatched)
            self.assertFalse(report["ok"])

    def test_the_live_environment_satisfies_the_lock(self):
        report = S.audit(lock_path=LOCK, root=ROOT)
        self.assertEqual(report["missing"], [], "a declared dependency is not installed")
        self.assertEqual(report["version_mismatch"], [], "the host has drifted from the lock")
        self.assertEqual(report["unpinned"], [], "the tree imports something the lock does not pin")
        self.assertTrue(report["ok"], report)

    def test_a_host_only_dependency_is_named_rather_than_left_unpinned(self):
        """`proxmox_connectivity` lives in hermes-christine-mcp and has no version to pin.

        Naming it in HOST_PROVIDED is honest; the allowance is data, and `host_provided` in the report
        must be exactly what it names.
        """
        report = S.audit(lock_path=LOCK, root=ROOT)
        self.assertIn("host_provided", report)
        self.assertEqual(report["host_provided"], sorted(S.HOST_PROVIDED),
                         "the report's allowance must be the declared allowance, nothing wider")
        self.assertNotIn("proxmox_connectivity", report["unpinned"])

    def test_the_transport_is_no_longer_host_provided(self):
        """pve_deploy.py was restored into this tree, so exempting it would hide a real import."""
        self.assertNotIn("pve_deploy", S.HOST_PROVIDED)
        self.assertTrue(os.path.exists(os.path.join(ROOT, "pve_deploy.py")),
                        "if it leaves the tree again, the allowance has to come back deliberately")


class ImportCoverageTests(unittest.TestCase):
    def test_declared_imports_exclude_the_standard_library_and_this_tree(self):
        """Checked on a fixture, not on this tree: the tree is what the audit reports, not the gate."""
        with tempfile.TemporaryDirectory() as tmp:
            pkg = os.path.join(tmp, "sats")
            os.makedirs(pkg)
            with open(os.path.join(pkg, "consumer.py"), "w", encoding="utf-8") as fh:
                fh.write("import cryptography\nimport os\nimport localhelper\n")
            with open(os.path.join(pkg, "localhelper.py"), "w", encoding="utf-8") as fh:
                fh.write("VALUE = 1\n")
            found = S.declared_imports(tmp)
            self.assertIn("cryptography", found, "the one real dependency must be visible")
            self.assertNotIn("os", found)
            self.assertNotIn("localhelper", found, "a module in this tree is not a dependency")

    def test_an_undeclared_import_is_caught(self):
        with tempfile.TemporaryDirectory() as tmp:
            pkg = os.path.join(tmp, "sats")
            os.makedirs(pkg)
            with open(os.path.join(pkg, "stray.py"), "w", encoding="utf-8") as fh:
                fh.write("import requests\nimport os\n")
            with open(os.path.join(pkg, "requirements.lock"), "w", encoding="utf-8") as fh:
                fh.write("cryptography==50.0.1 \\\n    --hash=sha256:" + "0" * 64 + "\n")
            report = S.audit(lock_path=os.path.join(pkg, "requirements.lock"), root=tmp)
            self.assertIn("requests", report["unpinned"])
            self.assertNotIn("os", report["unpinned"])
            self.assertFalse(report["ok"])

    def test_a_file_that_does_not_parse_is_not_silently_skipped(self):
        """A syntax error must surface, not vanish: the audit cannot see imports it cannot parse."""
        with tempfile.TemporaryDirectory() as tmp:
            pkg = os.path.join(tmp, "sats")
            os.makedirs(pkg)
            with open(os.path.join(pkg, "broken.py"), "w", encoding="utf-8") as fh:
                fh.write("import (\n")
            report = S.audit(lock_path=LOCK, root=tmp)
            self.assertTrue(report["unparsable"], "an unparsable file must be reported")
            self.assertFalse(report["ok"])


@unittest.skipUnless(checkout.IS_REPO_ROOT, checkout.NEEDS_ROOT)
class CommandTests(unittest.TestCase):
    def test_the_audit_exits_zero_on_this_tree(self):
        proc = subprocess.run([sys.executable, os.path.join(HERE, "sats_supply.py"),
                               "--lock", LOCK, "--root", ROOT],
                              capture_output=True, text=True, timeout=300)
        self.assertEqual(proc.returncode, 0, proc.stdout[-800:] + proc.stderr[-800:])
        report = json.loads(proc.stdout)
        self.assertTrue(report["ok"])
        self.assertIn("cryptography", report["pinned"])

    def test_the_audit_exits_non_zero_when_the_lock_is_wrong(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = write_lock(tmp, "cryptography==0.0.1 \\\n    --hash=sha256:" + "0" * 64 + "\n")
            proc = subprocess.run([sys.executable, os.path.join(HERE, "sats_supply.py"),
                                   "--lock", path, "--root", ROOT],
                                  capture_output=True, text=True, timeout=300)
            self.assertNotEqual(proc.returncode, 0, "a wrong lock must not report success")
            json.loads(proc.stdout)   # still machine-readable


if __name__ == "__main__":
    unittest.main()
