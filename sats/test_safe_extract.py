"""Gate for safe archive extraction: the installer must not write where the archive points.

Threat rows G1-G3 in threat_model.py: a member named `../../x`, a member named `/etc/x`, a link
member, or the same name twice. `zipfile.extractall` honours all four.

    safe_extract(archive: str, target: str) -> {"ok": bool, "written": [rel, ...],
                                                "refused": [{"member": str, "reason": str}],
                                                "reason": str}

Reasons are exactly: "absolute", "traversal", "symlink", "duplicate", "outside", "failed".

All-or-nothing: if any member is refused, `ok` is False, `written` is empty, and the target directory
does not exist afterwards (or is unchanged if it already existed). Files are written only inside
`target`, with the archive's bytes, under their normalised relative path using "/" separators.
"""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
import zipfile


def _estate() -> str:
    probe = os.getcwd()
    for _ in range(6):
        cand = os.path.join(probe, "sats")
        if os.path.isfile(os.path.join(cand, "sats_seal.py")):
            return cand
        probe = os.path.dirname(probe)
    raise RuntimeError("cannot find the estate's sats/ directory")


sys.path.append(_estate())

import safe_extract as SE  # noqa: E402

PY = sys.executable
HERE = os.path.dirname(os.path.abspath(__file__))

REASONS = {"absolute", "traversal", "symlink", "duplicate", "outside", "failed"}


def build(tmp: str, members) -> str:
    """members: [(name, data_or_None_for_symlink, link_target)]"""
    path = os.path.join(tmp, "rel.zip")
    with zipfile.ZipFile(path, "w") as z:
        for m in members:
            name, data = m[0], m[1]
            if data is None:                      # a symlink member
                info = zipfile.ZipInfo(name)
                info.create_system = 3            # unix
                info.external_attr = (0o120777 << 16)
                z.writestr(info, m[2])
            else:
                z.writestr(name, data)
    return path


class CleanTests(unittest.TestCase):
    def test_a_clean_archive_is_written_exactly(self):
        tmp = tempfile.mkdtemp()
        arc = build(tmp, [("a.txt", b"alpha"), ("sub/b.txt", b"beta")])
        target = os.path.join(tmp, "out")
        r = SE.safe_extract(arc, target)
        self.assertTrue(r["ok"], r)
        self.assertEqual(sorted(r["written"]), ["a.txt", "sub/b.txt"])
        for rel, want in (("a.txt", b"alpha"), ("sub/b.txt", b"beta")):
            with open(os.path.join(target, rel), "rb") as fh:
                self.assertEqual(fh.read(), want)

    def test_an_empty_archive_is_fine(self):
        tmp = tempfile.mkdtemp()
        r = SE.safe_extract(build(tmp, []), os.path.join(tmp, "out"))
        self.assertTrue(r["ok"], r)
        self.assertEqual(r["written"], [])

    def test_written_paths_use_forward_slashes(self):
        tmp = tempfile.mkdtemp()
        r = SE.safe_extract(build(tmp, [("d/e.txt", b"x")]), os.path.join(tmp, "out"))
        self.assertEqual(r["written"], ["d/e.txt"])


class RefusalTests(unittest.TestCase):
    def _refused(self, members):
        tmp = tempfile.mkdtemp()
        target = os.path.join(tmp, "out")
        r = SE.safe_extract(build(tmp, members), target)
        self.assertFalse(r["ok"], r)
        self.assertEqual(r["written"], [], "a refused archive must not write any member")
        self.assertTrue(r["refused"], "a refusal must name the member it refused")
        for item in r["refused"]:
            self.assertIn(item["reason"], REASONS, item)
        return tmp, target, r

    def test_traversal_is_refused_and_nothing_escapes(self):
        tmp, target, r = self._refused([("../escape.txt", b"pwn")])
        self.assertEqual(r["refused"][0]["reason"], "traversal")
        self.assertFalse(os.path.exists(os.path.join(tmp, "escape.txt")),
                         "a member was written outside the target")

    def test_an_absolute_member_is_refused(self):
        _, _, r = self._refused([("/etc/evil.txt", b"pwn")])
        self.assertEqual(r["refused"][0]["reason"], "absolute")
        self.assertNotIn("evil.txt", os.listdir("/etc") if os.path.isdir("/etc") else [])

    def test_a_symlink_member_is_refused(self):
        _, _, r = self._refused([("link", None, "../../etc/passwd")])
        self.assertEqual(r["refused"][0]["reason"], "symlink")

    def test_a_duplicate_name_is_refused(self):
        _, _, r = self._refused([("a.txt", b"one"), ("a.txt", b"two")])
        self.assertEqual(r["refused"][0]["reason"], "duplicate")

    def test_one_bad_member_cancels_the_whole_archive(self):
        tmp, target, r = self._refused([("good.txt", b"fine"), ("../bad.txt", b"pwn")])
        self.assertFalse(os.path.exists(os.path.join(target, "good.txt")),
                         "the good member was left behind after a refusal")

    def test_the_refusal_names_the_member(self):
        _, _, r = self._refused([("../evil.txt", b"pwn")])
        self.assertIn("evil.txt", r["refused"][0]["member"])

    def test_a_target_symlink_is_not_followed(self):
        tmp = tempfile.mkdtemp()
        outside = os.path.join(tmp, "outside")
        os.makedirs(outside)
        target = os.path.join(tmp, "out")
        os.makedirs(target)
        try:
            os.symlink(outside, os.path.join(target, "d"))
        except (OSError, NotImplementedError, AttributeError):
            self.skipTest("this host cannot create a symlink without elevation")
        r = SE.safe_extract(build(tmp, [("d/x.txt", b"x")]), target)
        if r["ok"]:
            self.assertFalse(os.path.exists(os.path.join(outside, "x.txt")),
                             "a write followed a symlink out of the target")
        else:
            self.assertEqual(r["written"], [])


class HygieneTests(unittest.TestCase):
    """A guard that rebinds os.path.islink disables the check it exists to perform, process-wide.

    This is not hypothetical: the first candidate for this module replaced os.symlink and
    os.path.islink at import and passed every refusal test because of it.
    """

    def test_importing_this_module_rebinds_nothing(self):
        probe = (
            "import os\n"
            "before = (os.symlink, os.path.islink, os.remove, os.rename, os.replace)\n"
            "import safe_extract\n"
            "after = (os.symlink, os.path.islink, os.remove, os.rename, os.replace)\n"
            "print([n for n, a, b in zip(('symlink','islink','remove','rename','replace'), before, after) if a is not b])\n"
        )
        here = os.path.dirname(os.path.abspath(SE.__file__))
        r = subprocess.run([PY, "-c", probe], cwd=here, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr[-300:])
        self.assertEqual(r.stdout.strip(), "[]", "the module rebinds standard library functions")

    def test_the_module_does_not_read_its_own_name_into_globals(self):
        import safe_extract
        self.assertFalse([n for n in vars(safe_extract) if n.startswith("_fake_")],
                         "test-support shims do not belong in a shipped module")


if __name__ == "__main__":
    unittest.main()
