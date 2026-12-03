"""Gate G4: a lane's module must not rebind the standard library on import.

`dispatch.py` already restores supplied files and rejects code that does not compile. Neither
catches the failure that actually happened: a worker's module that, at import time, reassigned
`os.symlink` and `os.path.islink` to its own shims. The file compiled. Every other gate read the
stdlib through the worker's version and agreed with it. The refusal tests it passed were the
worker's own assertions.

The rule: a written module may shadow names inside itself, but it may not reach into an imported
module and replace its attributes. That is checked statically, before the file is accepted, so the
rebinding never executes.
"""

import os
import sys
import tempfile
import textwrap
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# Only put the parent on sys.path if the parent is what we came for. Blind insertion made `/opt/sats`
# win the import over the edition copied to `/opt/sats/stage1`, and discovery then rejected the parent's
# copy of the next test module as "incorrectly imported".
if os.path.isfile(os.path.join(ROOT, "dispatch.py")) and ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import checkout  # noqa: E402

try:                                    # dispatch.py lives one directory up, in the checkout
    import dispatch  # noqa: E402
except Exception:                       # a worker has no such file, and that is not a codec failure
    dispatch = None


def write(tmp, name, body):
    path = os.path.join(tmp, name)
    os.makedirs(os.path.dirname(path) or tmp, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(textwrap.dedent(body))
    return path


@unittest.skipUnless(dispatch is not None, checkout.NEEDS_DISPATCH)
class RebindTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(lambda: __import__("shutil").rmtree(self.tmp, True))

    def test_rebinding_a_stdlib_function_is_refused(self):
        write(self.tmp, "guard.py", """
            import os
            os.symlink = lambda src, dst: None
            os.path.islink = lambda p: True
        """)
        refused = dispatch._reject_stdlib_rebinding(self.tmp, ["guard.py"])
        self.assertEqual([r.split(":")[0] for r in refused], ["guard.py"], refused)
        self.assertIn("os.symlink", refused[0])
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "guard.py")),
                         "a refused module must not survive in the work directory")

    def test_setattr_on_a_module_is_refused(self):
        write(self.tmp, "guard.py", """
            import shutil
            setattr(shutil, "rmtree", lambda p: None)
        """)
        refused = dispatch._reject_stdlib_rebinding(self.tmp, ["guard.py"])
        self.assertEqual([r.split(":")[0] for r in refused], ["guard.py"], refused)

    def test_a_submodule_path_is_refused(self):
        write(self.tmp, "guard.py", """
            import os.path
            os.path.islink = lambda p: True
        """)
        self.assertEqual(len(dispatch._reject_stdlib_rebinding(self.tmp, ["guard.py"])), 1)

    def test_ordinary_use_is_accepted(self):
        write(self.tmp, "fine.py", """
            import os
            import shutil

            def clean(p):
                if os.path.islink(p):
                    os.remove(p)
                else:
                    shutil.rmtree(p, ignore_errors=True)

            LIMIT = 3
            LIMIT = 4
        """)
        self.assertEqual(dispatch._reject_stdlib_rebinding(self.tmp, ["fine.py"]), [])
        self.assertTrue(os.path.exists(os.path.join(self.tmp, "fine.py")))

    def test_rebinding_a_local_name_is_not_a_stdlib_rebind(self):
        write(self.tmp, "fine.py", """
            import helper
            helper.parse = lambda s: s
        """)
        self.assertEqual(dispatch._reject_stdlib_rebinding(self.tmp, ["fine.py"]), [])

    def test_unparseable_file_is_left_to_the_compile_check(self):
        write(self.tmp, "broken.py", "this is not python(\n")
        self.assertEqual(dispatch._reject_stdlib_rebinding(self.tmp, ["broken.py"]), [])
        self.assertTrue(os.path.exists(os.path.join(self.tmp, "broken.py")),
                        "the compile check owns this failure; do not delete twice")

    def test_a_refused_module_is_replaced_by_the_previous_attempt(self):
        prev = self.tmp + "-attempt1"
        os.makedirs(prev)
        write(prev, "guard.py", "import os\nVALUE = 1\n")
        write(self.tmp, "guard.py", "import os\nos.remove = lambda p: None\n")
        refused = dispatch._reject_stdlib_rebinding(self.tmp, ["guard.py"], n=2)
        self.assertEqual(len(refused), 1, refused)
        with open(os.path.join(self.tmp, "guard.py"), encoding="utf-8") as fh:
            self.assertIn("VALUE = 1", fh.read())


if __name__ == "__main__":
    unittest.main()
