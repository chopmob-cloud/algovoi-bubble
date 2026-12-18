#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""era_custody_mutation_check.py — prove threshold root custody guards are load-bearing."""

import json
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
PY = sys.executable
ENV = dict(os.environ, PYTHONPATH=str(ROOT / "src"), PYTHONDONTWRITEBYTECODE="1")
TESTFILE = "tests/test_era_custody.py"

MUTATIONS = [
    {
        "id": "EC1-metadata-missing-keys",
        "old": b"    if missing:\n        raise CustodyValidationError(f\"metadata missing keys: {missing}\")",
        "new": b"    if False:  # MUT-EC1\n        raise CustodyValidationError(f\"metadata missing keys: {missing}\")",
        "test": "ThresholdSplitTests::test_malformed_metadata_refused",
    },
    {
        "id": "EC2-root-commitment-compare",
        "old": b"    if not hmac.compare_digest(commitment, meta[\"root_commitment\"].lower()):\n        raise CustodyValidationError(\"root commitment mismatch\")",
        "new": b"    if False:  # MUT-EC2\n        raise CustodyValidationError(\"root commitment mismatch\")",
        "test": "ThresholdSplitTests::test_lowered_metadata_k_refused",
    },
    {
        "id": "EC3-seed-bytes-check",
        "old": b"    if not isinstance(seed, bytes):\n        raise CustodyValidationError(\"seed must be bytes\")",
        "new": b"    if False:  # MUT-EC3\n        raise CustodyValidationError(\"seed must be bytes\")",
        "test": "ThresholdSplitTests::test_non_32_byte_and_non_bytes_seed_refused",
    },
    {
        "id": "EC4-seed-length-check",
        "old": b"    if len(seed) != SEED_LEN:\n        raise CustodyValidationError(\"seed must be exactly 32 bytes\")",
        "new": b"    if False:  # MUT-EC4\n        raise CustodyValidationError(\"seed must be exactly 32 bytes\")",
        "test": "ThresholdSplitTests::test_non_32_byte_and_non_bytes_seed_refused",
    },
    {
        "id": "EC5-context-reentry-guard",
        "old": b"        if self._closed or self._active:\n            raise CustodyClosedError(\"custody context is closed or already active\")",
        "new": b"        if False:  # MUT-EC5\n            raise CustodyClosedError(\"custody context is closed or already active\")",
        "test": "RootCustodyTests::test_use_after_exit_failed_enter_reentry_and_nested_refused",
    },
    {
        "id": "EC6-exit-wipe",
        "old": b"        if self._buffer is not None:\n            _wipe(self._buffer)",
        "new": b"        if False:  # MUT-EC6\n            _wipe(self._buffer)",
        "test": "RootCustodyTests::test_zeroisation_normal_and_exception_and_repr",
    },
    {
        "id": "EC7-wipe-body",
        "old": b"    for index in range(len(buf)):\n        buf[index] = 0",
        "new": b"    pass  # MUT-EC7",
        "test": "RootCustodyTests::test_zeroisation_normal_and_exception_and_repr",
    },
]


def purge_pycache():
    for cache in (ROOT / "src").rglob("__pycache__"):
        for f in cache.glob("*.pyc"):
            try:
                f.unlink()
            except FileNotFoundError:
                pass


def run_pytest(target="", testfile=None):
    purge_pycache()
    argv = [PY, "-m", "pytest"]
    if testfile:
        argv.append(testfile + ("::" + target if target else ""))
    else:
        argv.append(TESTFILE)
    r = subprocess.run(argv, cwd=str(ROOT), env=ENV, capture_output=True,
                       text=True, encoding="utf-8", errors="replace")
    return r.returncode, (r.stdout + r.stderr)


def main():
    src = "src/era_custody.py"
    path = ROOT / src
    original = path.read_bytes()
    rc, out = run_pytest()
    control_green = rc == 0 and "failed" not in out.lower()
    print(f"[control] unmutated era_custody suite rc={rc} green={control_green}")
    if not control_green:
        print(out[-2000:])
        print("CONTROL FAILED — abort")
        return 2
    results = []
    for m in MUTATIONS:
        count = original.count(m["old"])
        if count != 1:
            results.append({"id": m["id"], "state": "UNAPPLIED", "count": count,
                            "test": m["test"]})
            print(f"[{m['id']}] UNAPPLIED (anchor count={count})")
            continue
        path.write_bytes(original.replace(m["old"], m["new"]))
        try:
            rc, out = run_pytest(m["test"], TESTFILE)
        finally:
            path.write_bytes(original)
        caught = rc != 0 and "failed" in out.lower()
        tail = [ln for ln in out.strip().splitlines() if ln.strip()][-3:]
        state = "CAUGHT" if caught else "MISSED"
        results.append({"id": m["id"], "state": state, "rc": rc,
                        "test": m["test"], "tail": tail})
        print(f"[{m['id']}] {state} (rc={rc})")
    restored = path.read_bytes() == original
    rc, out = run_pytest()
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
    (ROOT / "era-custody-mutation-result.json").write_text(
        json.dumps(log, indent=2), encoding="utf-8")
    return 0 if (caught == total and restored and restored_green and control_green) else 1


if __name__ == "__main__":
    sys.exit(main())
