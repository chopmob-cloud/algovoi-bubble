#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""root_custody_mutation_check.py — prove each root-key rotation custody guard is load-bearing.

For every guard in root_custody.py, disable it with a single-anchor mutation
and require the covering test to fail; then restore the exact bytes and
require the file green again.  A guard whose mutation leaves the suite green
is reported MISSED (fail-open) and the run exits non-zero.

Anchors are byte-exact and asserted to occur exactly once, so a drifted
anchor is reported UNAPPLIED (unproven) rather than silently skipped.
__pycache__ is purged before every run and PYTHONDONTWRITEBYTECODE is set,
so a restored module is never shadowed by a stale .pyc holding the mutant.

Mirrors tools/authority_mutation_check.py.
"""

import json
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "root_custody.py"
TESTFILE = "tests/test_root_custody.py"
PY = sys.executable
ENV = dict(os.environ, PYTHONPATH=str(ROOT / "src"), PYTHONDONTWRITEBYTECODE="1")

# id, byte-exact old anchor, replacement, covering test node id
MUTATIONS = [
    {
        "id": "ROOTCUST-nonce-dropped",
        "old": b"        + _field(bytes(nonce))",
        "new": b'        + b""  # MUT-NONCE: nonce dropped from the challenge',
        "test": "ChallengeBindingTests::test_binds_nonce",
    },
    {
        "id": "ROOTCUST-approve-fail-open",
        "old": b"    return authority.authorize(challenge, proofs)",
        "new": (b"    try:\n"
                b"        return authority.authorize(challenge, proofs)\n"
                b"    except Exception:  # MUT-FAILOPEN\n"
                b'        return {"authorized": True}'),
        "test": "CallThroughDelegationTests::test_authority_error_propagates_unchanged",
    },
    {
        "id": "ROOTCUST-old-digest-dropped",
        "old": b"        + _field(bytes(old_digest))",
        "new": b'        + b""  # MUT-DIGEST: old root digest dropped from the challenge',
        "test": "EndToEndRotationTests::test_rotated_out_root_cannot_reauthorize_a_different_root",
    },
    {
        "id": "ROOTCUST-new-classical-pk-dropped",
        "old": b"        + _field(bytes(new_classical_pk))",
        "new": b'        + b""  # MUT-CLASSICAL-PK: new classical pk dropped',
        "test": "ChallengeBindingTests::test_binds_new_classical_pk",
    },
    {
        "id": "ROOTCUST-new-pqc-pk-dropped",
        "old": b"        + _field(bytes(new_pqc_pk))",
        "new": b'        + b""  # MUT-PQC-PK: new pqc pk dropped',
        "test": "ChallengeBindingTests::test_binds_new_pqc_pk",
    },
    {
        "id": "ROOTCUST-nonce-mandatory-removed",
        "old": (b'    if not isinstance(nonce, (bytes, bytearray)) or not nonce:\n'
                b'        raise ValueError("nonce is mandatory and must be non-empty bytes")'),
        "new": (b'    if False:  # MUT-NONCE-MANDATORY\n'
                b'        raise ValueError("nonce is mandatory and must be non-empty bytes")'),
        "test": "ChallengeBindingTests::test_empty_nonce_refused",
    },
]


def purge_pycache():
    for cache in (ROOT / "src").rglob("__pycache__"):
        for f in cache.glob("root_custody*.pyc"):
            try:
                f.unlink()
            except FileNotFoundError:
                pass


def run_pytest(node):
    purge_pycache()
    target = TESTFILE if not node else f"{TESTFILE}::{node}"
    r = subprocess.run(
        [PY, "-m", "pytest", target, "-q"],
        cwd=str(ROOT), env=ENV, capture_output=True, text=True,
        encoding="utf-8", errors="replace",
    )
    return r.returncode, (r.stdout + r.stderr)


def main():
    orig = SRC.read_bytes()
    results = []

    # Control: the unmutated file must be fully green, else nothing below means anything.
    rc, out = run_pytest("")
    control_green = rc == 0 and "failed" not in out.lower()
    print(f"[control] unmutated root_custody suite rc={rc} green={control_green}")
    if not control_green:
        print(out[-2000:])
        print("CONTROL FAILED — abort")
        return 2

    for m in MUTATIONS:
        cnt = orig.count(m["old"])
        if cnt != 1:
            results.append({"id": m["id"], "state": "UNAPPLIED",
                            "count": cnt, "test": m["test"]})
            print(f"[{m['id']}] UNAPPLIED (anchor count={cnt})")
            continue
        mutated = orig.replace(m["old"], m["new"])
        SRC.write_bytes(mutated)
        try:
            rc, out = run_pytest(m["test"])
        finally:
            SRC.write_bytes(orig)
        caught = rc != 0 and "failed" in out.lower()
        tail = [ln for ln in out.strip().splitlines() if ln.strip()][-3:]
        state = "CAUGHT" if caught else "MISSED"
        results.append({"id": m["id"], "state": state, "rc": rc,
                        "test": m["test"], "tail": tail})
        print(f"[{m['id']}] {state} (rc={rc})")

    # Prove the restore is byte-identical, and the restored tree is green.
    restored = SRC.read_bytes() == orig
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
    out_path = ROOT / "root-custody-mutation-result.json"
    out_path.write_text(json.dumps(log, indent=2))

    ok = caught == total and restored and restored_green and control_green
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
