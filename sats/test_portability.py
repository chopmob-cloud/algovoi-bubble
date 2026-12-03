"""W1 gate: every test that needs the checkout must skip without it, not fail.

Eight modules currently turn a worker red for reasons that are about the repository rather than the
codec: `docs/`, `keys/`, `dispatch.py` one directory up, a plan document, and the supply audit that
scans whichever directory it is sitting in. `worker_gate.py` excludes them by name, which works and is
honest, but it means a worker's green run is "the suite minus eight modules" - and an exclusion list
rots: someone adds a ninth checkout-dependent test and every worker stays green while nobody notices.

This gate states the property directly, in a directory that has none of those resources:

    a checkout-dependent test skips with a reason, and the module still exits 0

It runs the eight modules in a temporary copy of the tree and requires rc 0 with at least five skips.
Red today (four failures and an error on the first run), green once the modules guard themselves.
"""

import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent

#: The modules `worker_gate.py` used to exclude. They must survive a directory with no docs, no keys,
#: no parent-directory dispatch.py and no plan document.
CHECKOUT_MODULES = (
    "test_docs_references",
    "test_dispatch",
    "test_ledger_key",
    "test_pack_verify",
    "test_threat_model",
    "test_release_test",
    "test_plan",
    "test_supply",
)


def _bare_copy(dest: pathlib.Path) -> None:
    for src in HERE.glob("*.py"):
        shutil.copy2(src, dest / src.name)
    lock = HERE / "requirements.lock"
    if lock.exists():
        shutil.copy2(lock, dest / lock.name)


class PortabilityTests(unittest.TestCase):
    def test_checkout_dependent_modules_skip_rather_than_fail_without_the_checkout(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest = pathlib.Path(tmp)
            _bare_copy(dest)
            env = dict(os.environ, PYTHONPATH=str(dest), PYTHONDONTWRITEBYTECODE="1")
            proc = subprocess.run(
                [sys.executable, "-W", "ignore", "-m", "unittest", "-v", *CHECKOUT_MODULES],
                cwd=str(dest), capture_output=True, text=True, env=env, timeout=600,
            )
            out = (proc.stdout or "") + (proc.stderr or "")
            out = out.replace("\r\n", "\n").replace("\r", "\n")
            lines = out.splitlines()
            skips = out.count("skipped '") + out.count("... skipped")
            red = [l for l in lines if l.startswith("FAIL: ") or l.startswith("ERROR: ")
                   or l.startswith("RuntimeError") or l.startswith("ModuleNotFoundError")]
            self.assertEqual(
                proc.returncode, 0,
                f"these modules must exit 0 without the checkout; rc={proc.returncode}, "
                f"{len(red)} problem line(s):\n" + "\n".join(red[:12]) +
                "\n--- last lines ---\n" + "\n".join(lines[-10:]),
            )
            self.assertGreaterEqual(
                skips, 5,
                f"only {skips} skips: the modules are presumably not testing anything at all\n{out[-1500:]}",
            )

    def test_the_exclusion_list_is_empty_once_the_modules_guard_themselves(self):
        sys.path.insert(0, str(HERE))
        import worker_gate
        self.assertEqual(
            dict(worker_gate.EXCLUDED), {},
            "an exclusion is a module that still fails away from the checkout: " +
            ", ".join(sorted(worker_gate.EXCLUDED)),
        )


if __name__ == "__main__":
    unittest.main()
