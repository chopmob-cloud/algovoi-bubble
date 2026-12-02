"""The fast/full switch must be opt-in, and it must actually skip.

If the default ever became "fast", the shipping gate would silently lose the fuzz and end-to-end
coverage while still reporting OK — the exact failure this marker must not introduce.
"""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import textwrap
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
PY = sys.executable

PROBE = textwrap.dedent("""
    import unittest

    class Marked(unittest.TestCase):
        def test_work(self):
            self.fail("this test must never run under SATS_FAST=1")

    from slow import mark_slow_module as _mark
    _mark(globals())

    unittest.main()
""")


def run_probe(env_value):
    path = os.path.join(tempfile.mkdtemp(), "probe_marked.py")
    open(path, "w", encoding="utf-8").write(PROBE)
    env = dict(os.environ)
    # the probe lives in a temp dir; `slow` lives beside this test, and a script's own directory — not
    # the working directory — is what Python puts on the path.
    env["PYTHONPATH"] = HERE + os.pathsep + env.get("PYTHONPATH", "")
    env.pop("SATS_FAST", None)
    if env_value is not None:
        env["SATS_FAST"] = env_value
    return subprocess.run([PY, "-W", "ignore", path], cwd=HERE, capture_output=True, text=True, env=env)


class SlowMarkerTests(unittest.TestCase):
    def test_by_default_the_marked_case_still_runs(self) -> None:
        """The probe fails on purpose: a failure here means it ran, which is the default we want."""
        r = run_probe(None)
        self.assertEqual(r.returncode, 1)
        self.assertIn("must never run under SATS_FAST=1", r.stderr)

    def test_sats_fast_one_skips_the_marked_case(self) -> None:
        r = run_probe("1")
        self.assertEqual(r.returncode, 0)
        self.assertIn("skipped", r.stderr, "SATS_FAST=1 must skip, and say so")
        self.assertNotIn("must never run under SATS_FAST=1", r.stderr)

    def test_fast_follows_the_environment_exactly(self) -> None:
        """One switch, read once: `SATS_FAST=1` and nothing else means fast."""
        import slow
        self.assertEqual(slow.FAST, os.environ.get("SATS_FAST") == "1")

    def test_the_documented_switch_is_sats_fast(self) -> None:
        src = open(os.path.join(HERE, "slow.py"), encoding="utf-8").read()
        self.assertIn('os.environ.get("SATS_FAST")', src)


if __name__ == "__main__":
    unittest.main()
