#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""custody_mutation_check.py — prove the custody ladder guards are load-bearing.

For each guard in bubble_custody.py and bubble_hsm_kms.py, disable it with a
single-anchor mutation and require the named test to fail; restore the exact
bytes and require both covering suites green again.  A guard whose mutation
leaves the suite green is MISSED and the run exits non-zero.
"""

import json
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
PY = sys.executable
ENV = dict(os.environ, PYTHONPATH=str(ROOT / "src"), PYTHONDONTWRITEBYTECODE="1")
TESTFILES = ["tests/test_bubble_custody.py", "tests/test_bubble_hsm_kms.py",
             "tests/test_bubble_custody_plugins.py"]

MUTATIONS = [
    {
        "id": "CUST1-sandbox-requires-explicit-true",
        "src": "src/bubble_custody.py",
        "testfile": "tests/test_bubble_custody.py",
        "old": b"        if allow_sandbox is not True:",
        "new": b"        if False:  # MUT-CUST1",
        "test": "SandboxSoftwareHsmTests::test_requires_explicit_sandbox_flag",
    },
    {
        "id": "CUST2-routed-capabilities-omit-ambiguous",
        "src": "src/bubble_custody.py",
        "testfile": "tests/test_bubble_custody.py",
        "old": b"        return frozenset(\n            algorithm for algorithm, count in counts.items()\n            if count == 1 and (self._allowed is None or algorithm in self._allowed)\n        )",
        "new": b"        return frozenset(  # MUT-CUST2: advertise ambiguous routes\n            algorithm for algorithm, count in counts.items()\n            if (self._allowed is None or algorithm in self._allowed)\n        )",
        "test": "RoutedHsmTests::test_ambiguous_provider_or_key_refused",
    },
    {
        "id": "CUST3-kms-readback-clears-metadata",
        "src": "src/bubble_hsm_kms.py",
        "testfile": "tests/test_bubble_hsm_kms.py",
        "old": b"            self._keys.pop(spec.label, None)\n            self._metadata.pop(resolved, None)\n            try:",
        "new": b"            self._keys.pop(spec.label, None)  # MUT-CUST3: keep stale metadata\n            try:",
        "test": "AwsKmsHsmTests::test_generate_key_readback_failure_schedules_deletion_and_warns",
    },
    {
        "id": "CUST4-kms-raw-message-limit",
        "src": "src/bubble_hsm_kms.py",
        "testfile": "tests/test_bubble_hsm_kms.py",
        "old": b"        if len(message) > KMS_MAX_RAW_MESSAGE:",
        "new": b"        if False:  # MUT-CUST4",
        "test": "AwsKmsHsmTests::test_raw_message_limit_refused",
    },
    {
        "id": "CUST5-routed-ambiguous-algorithm-refused",
        "src": "src/bubble_custody.py",
        "testfile": "tests/test_bubble_custody.py",
        "old": b"        if len(candidates) > 1:\n            raise HsmError(\n                f\"ambiguous routed providers for algorithm {algorithm!r}\"\n            )",
        "new": b"        if False:  # MUT-CUST5: guess the first provider\n            raise HsmError(\n                f\"ambiguous routed providers for algorithm {algorithm!r}\"\n            )",
        "test": "RoutedHsmTests::test_ambiguous_provider_or_key_refused",
    },
    {
        "id": "CUST6-routed-ambiguous-key-refused",
        "src": "src/bubble_custody.py",
        "testfile": "tests/test_bubble_custody.py",
        "old": b"        if len(matches) > 1:\n            raise HsmError(\n                f\"ambiguous routed key id {key_id!r}: present in multiple providers\"\n            )",
        "new": b"        if False:  # MUT-CUST6: guess the first matching key\n            raise HsmError(\n                f\"ambiguous routed key id {key_id!r}: present in multiple providers\"\n            )",
        "test": "RoutedHsmTests::test_ambiguous_provider_or_key_refused",
    },
    {
        "id": "CUST7-kms-orphan-deletion-scheduled",
        "src": "src/bubble_hsm_kms.py",
        "testfile": "tests/test_bubble_hsm_kms.py",
        "old": b"                self._client.schedule_key_deletion(\n                    KeyId=resolved,\n                    PendingWindowInDays=_KMS_PENDING_WINDOW_DAYS,\n                )",
        "new": b"                pass  # MUT-CUST7: skip orphan cleanup",
        "test": "AwsKmsHsmTests::test_generate_key_readback_failure_schedules_deletion_and_warns",
    },
    {
        "id": "CUST8-plugin-algorithm-off-ladder-refused",
        "src": "src/bubble_custody_plugins.py",
        "testfile": "tests/test_bubble_custody_plugins.py",
        "old": b"        off_contract = sorted(set(self.algorithms) - set(_LADDER_ALGORITHMS))\n        if off_contract:\n",
        "new": b"        off_contract = sorted(set(self.algorithms) - set(_LADDER_ALGORITHMS))\n        if False:  # MUT-CUST8: allow off-contract plugin algorithms\n",
        "test": "CustodyPluginTests::test_descriptor_validation_and_serialization",
    },
]


def purge_pycache():
    for cache in (ROOT / "src").rglob("__pycache__"):
        for f in cache.glob("*.pyc"):
            try:
                f.unlink()
            except FileNotFoundError:
                pass


def run_pytest(target, testfile=None):
    purge_pycache()
    argv = [PY, "-m", "pytest"]
    if testfile:
        argv.append(testfile + ("::" + target if target else ""))
    else:
        argv.extend(TESTFILES)
    r = subprocess.run(argv, cwd=str(ROOT), env=ENV, capture_output=True,
                       text=True, encoding="utf-8", errors="replace")
    return r.returncode, (r.stdout + r.stderr)


def main():
    originals = {}
    for m in MUTATIONS:
        path = ROOT / m["src"]
        if m["src"] not in originals:
            originals[m["src"]] = path.read_bytes()

    rc, out = run_pytest("")
    control_green = rc == 0 and "failed" not in out.lower()
    print(f"[control] unmutated custody suites rc={rc} green={control_green}")
    if not control_green:
        print(out[-2000:])
        print("CONTROL FAILED — abort")
        return 2

    results = []
    for m in MUTATIONS:
        path = ROOT / m["src"]
        orig = originals[m["src"]]
        count = orig.count(m["old"])
        if count != 1:
            results.append({"id": m["id"], "state": "UNAPPLIED", "count": count,
                            "test": m["test"]})
            print(f"[{m['id']}] UNAPPLIED (anchor count={count})")
            continue
        path.write_bytes(orig.replace(m["old"], m["new"]))
        try:
            rc, out = run_pytest(m["test"], m["testfile"])
        finally:
            path.write_bytes(orig)
        caught = rc != 0 and "failed" in out.lower()
        tail = [ln for ln in out.strip().splitlines() if ln.strip()][-3:]
        state = "CAUGHT" if caught else "MISSED"
        results.append({"id": m["id"], "state": state, "rc": rc,
                        "test": m["test"], "tail": tail})
        print(f"[{m['id']}] {state} (rc={rc})")

    restored = all((ROOT / p).read_bytes() == b for p, b in originals.items())
    rc, out = run_pytest("")
    restored_green = rc == 0 and "failed" not in out.lower()
    print(f"[restore] byte-identical={restored} green={restored_green}")

    caught = sum(1 for r in results if r["state"] == "CAUGHT")
    total = len(MUTATIONS)
    missed = [r["id"] for r in results if r["state"] != "CAUGHT"]
    print(f"\nSUMMARY: {caught}/{total} caught; missed/unapplied={missed}")
    log = {
        "control_green": control_green, "restored_identical": restored,
        "restored_green": restored_green, "caught": caught, "total": total,
        "missed": missed, "results": results,
    }
    (ROOT / "custody-mutation-result.json").write_text(
        json.dumps(log, indent=2), encoding="utf-8")
    return 0 if (caught == total and restored and restored_green and control_green) else 1


if __name__ == "__main__":
    sys.exit(main())
