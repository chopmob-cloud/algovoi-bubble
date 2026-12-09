"""mutation_harness.py — mutation-testing pass over era-security modules.

Applies seeded single-point mutations to COPIES of shred_intent.py,
era_kdf.py and migration_window.py in a fresh temp directory, runs
test_shred_intent, test_adversarial, test_grace_bounds, test_era_kdf and
test_migration_window against each mutant, and reports KILLED (rc != 0)
vs SURVIVED (rc == 0).

Rules honoured:
- Control: an unmutated copy must pass (rc == 0); if it does not, the harness
  is broken and exits rc=1 without judging mutants.
- Every mutation is a unique string replacement asserted to apply exactly
  once; a replacement that does not apply is a harness ERROR (rc=1), never a
  silent survivor.
- Survivors are reported honestly as findings; nothing is worked around.
- Runtimes are measured per mutant, never assumed.
- Sandbox only: no live wiring, no destructive capability.

Usage: python mutation_harness.py
Exit codes: 0 = control green, mutants judged; 1 = harness broken.
"""

import os
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, "src")
TESTS = os.path.join(HERE, "tests")
MODULE_FILES = [
    os.path.join(SRC, "shred_intent.py"),
    os.path.join(SRC, "era_kdf.py"),
    os.path.join(SRC, "sign_binding.py"),
    os.path.join(SRC, "migration_window.py"),
    os.path.join(TESTS, "test_shred_intent.py"),
    os.path.join(TESTS, "test_adversarial.py"),
    os.path.join(TESTS, "test_grace_bounds.py"),
    os.path.join(TESTS, "test_era_kdf.py"),
    os.path.join(TESTS, "test_migration_window.py"),
]
SUITES = ["test_shred_intent", "test_adversarial", "test_grace_bounds",
          "test_era_kdf", "test_migration_window"]

MUTANTS = [
    # (name, target_file, old, new)
    ("M01-quorum-bypass", "shred_intent.py",
     "QUORUM_MIN_SIGNALS = 2", "QUORUM_MIN_SIGNALS = 1"),
    ("M02-grace-default-zero", "shred_intent.py",
     "GRACE_DAYS_DEFAULT = 7", "GRACE_DAYS_DEFAULT = 0"),
    ("M03-grace-cap-removed", "shred_intent.py",
     "MAX_GRACE_DAYS = 365", "MAX_GRACE_DAYS = 100000"),
    ("M04-verdict-string-flip", "shred_intent.py",
     'FAIL_VERDICT = "LEDGER_FAIL"', 'FAIL_VERDICT = "LEDGER_OK"'),
    ("M05-intent-sig-bypass", "shred_intent.py",
     'if "signature" not in intent or not verify_intent(intent, pub):',
     'if "signature" not in intent:'),
    ("M06-registry-required-bypass", "shred_intent.py",
     "if signals and verifier_registry is None:",
     "if False and signals and verifier_registry is None:"),
    ("M07-key-binding-bypass", "shred_intent.py",
     "return vpub is not None and verify_signal(sig, vpub)",
     "return vpub is not None"),
    ("M08-ledger-mismatch-bypass", "shred_intent.py",
     "        if disagreeing:",
     "        if False and disagreeing:"),
    ("M09-clock-backwards-bypass", "shred_intent.py",
     "        if now_dt < created:",
     "        if False and now_dt < created:"),
    ("M10-cap-unenforced", "shred_intent.py",
     "winners = candidates[:max_eras_per_activation]",
     "winners = list(candidates)"),
    ("M11-double-destroy-bypass", "shred_intent.py",
     "        if era in destroyed_eras:",
     "        if False and era in destroyed_eras:"),
    ("M12-cancellation-bypass", "shred_intent.py",
     "        if iid in cancelled_ids:",
     "        if False and iid in cancelled_ids:"),
    ("M13-order-nondeterminism", "shred_intent.py",
     'candidates.sort(key=lambda ci: (ci[0], ci[1].get("intent_id", "")))',
     "candidates.reverse()"),
    # era_kdf guards (EK02: type coercion bypass, EK04: field-size bypass)
    ("EK02-type-guard-bypass", "era_kdf.py",
     'raise TypeError(\n            f"KDF info field must be str or bytes-like, got {type(x).__name__}")',
     'b = str(x).encode("utf-8")  # EK02: type guard removed'),
    ("EK04-size-guard-bypass", "era_kdf.py",
     "    if len(b) > MAX_FIELD_LEN:",
     "    if False and len(b) > MAX_FIELD_LEN:"),
    # migration_window guard (MW01: conformance gate bypass)
    ("MW01-conformance-gate-bypass", "migration_window.py",
     "        if not self.conformance_ok:",
     "        if False and not self.conformance_ok:"),
]


def _tail(text, n=400):
    lines = [l for l in text.splitlines() if l.strip()]
    return " | ".join(lines[-3:])[:n]


def _run_suite(cwd):
    env = dict(os.environ)
    env["PYTHONPATH"] = cwd + os.pathsep + env.get("PYTHONPATH", "")
    env["PYTHONHASHSEED"] = "0"
    t0 = time.time()
    r = subprocess.run([sys.executable, "-m", "unittest"] + SUITES,
                       cwd=cwd, env=env, capture_output=True, text=True,
                       timeout=180)
    return r.returncode, time.time() - t0, (r.stdout + r.stderr)


def main():
    print("mutation_harness: era-security module mutation pass")
    print("host python: %s" % sys.version.split()[0])
    import cryptography
    print("cryptography: %s" % cryptography.__version__)

    # control: unmutated copy must pass or the harness is broken
    ctrl = tempfile.mkdtemp(prefix="mut-ctrl-")
    try:
        for f in MODULE_FILES:
            shutil.copy2(os.path.join(HERE, f), ctrl)
        rc, wall, out = _run_suite(ctrl)
        print("CONTROL rc=%d wall=%.3fs %s" % (rc, wall, _tail(out)))
        if rc != 0:
            print("HARNESS ERROR: control run failed — mutants not judged")
            return 1
    finally:
        shutil.rmtree(ctrl, ignore_errors=True)

    killed, survived, errors = [], [], []
    for name, target_file, old, new in MUTANTS:
        d = tempfile.mkdtemp(prefix="mut-" + name + "-")
        try:
            for f in MODULE_FILES:
                shutil.copy2(os.path.join(HERE, f), d)
            p = os.path.join(d, target_file)
            src = open(p, encoding="utf-8").read()
            n = src.count(old)
            if n != 1:
                errors.append("%s: replacement matched %d times" % (name, n))
                print("%s ERROR (matched %d times)" % (name, n))
                continue
            open(p, "w", encoding="utf-8", newline="\n").write(src.replace(old, new))
            rc, wall, out = _run_suite(d)
            verdict = "KILLED" if rc != 0 else "SURVIVED"
            (killed if rc != 0 else survived).append(name)
            print("%s %s rc=%d wall=%.3fs %s" % (name, verdict, rc, wall, _tail(out)))
        except subprocess.TimeoutExpired:
            killed.append(name)
            print("%s KILLED (timeout >180s)" % name)
        finally:
            shutil.rmtree(d, ignore_errors=True)

    total = len(MUTANTS)
    score = 100.0 * len(killed) / total if total else 0.0
    print("---- summary ----")
    print("mutants=%d killed=%d survived=%d errors=%d score=%.1f%%"
          % (total, len(killed), len(survived), len(errors), score))
    if survived:
        print("SURVIVORS (documented findings, not worked around): %s" % ", ".join(survived))
    if errors:
        print("ERRORS: %s" % "; ".join(errors))
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
