#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""authority_mutation_check.py — prove each composite-authority guard is load-bearing.

For every guard in composite_authority.py, disable it with a single-anchor
mutation and require the covering test to fail; then restore the exact bytes
and require the file green again.  A guard whose mutation leaves the suite
green is reported MISSED (fail-open) and the run exits non-zero.

Anchors are byte-exact and asserted to occur exactly once, so a drifted
anchor is reported UNAPPLIED (unproven) rather than silently skipped.
__pycache__ is purged before every run and PYTHONDONTWRITEBYTECODE is set,
so a restored module is never shadowed by a stale .pyc holding the mutant.

Mirrors tools/pki_mutation_check.py.
"""

import json
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "composite_authority.py"
TESTFILE = "tests/test_composite_authority.py"
PY = sys.executable
ENV = dict(os.environ, PYTHONPATH=str(ROOT / "src"), PYTHONDONTWRITEBYTECODE="1")

# id, byte-exact old anchor, replacement, covering test node id
MUTATIONS = [
    {
        "id": "AUTH-epoch-authenticity",
        "old": b'        if authentic is not True:\n            raise AuthorityError("epoch source is not authentic (F1)")',
        "new": b'        if False:  # MUT-AUTH\n            raise AuthorityError("epoch source is not authentic (F1)")',
        "test": "AuthorizeTests::test_unauthenticated_epoch_source_refused",
    },
    {
        "id": "AUTH-epoch-truthy",
        "old": b'        if authentic is not True:\n            raise AuthorityError("epoch source is not authentic (F1)")',
        "new": b'        if not authentic:  # MUT-AUTH-TRUTHY\n            raise AuthorityError("epoch source is not authentic (F1)")',
        "test": "AuthorizeTests::test_truthy_nonbool_epoch_source_refused",
    },
    {
        "id": "AUTH-duplicate-lineage-id",
        "old": b'            if row.lineage_id in by_id:\n                raise AuthorityError(\n                    f"duplicate lineage_id: {row.lineage_id!r}")',
        "new": b'            if False:  # MUT-DUPID\n                raise AuthorityError(\n                    f"duplicate lineage_id: {row.lineage_id!r}")',
        "test": "ConstructionTests::test_duplicate_lineage_ids_refused",
    },
    {
        "id": "AUTH-pk-length",
        "old": b'    raw = bytes(value)\n    if len(raw) != length:\n        raise AuthorityError(\n            f"{what} must be exactly {length} bytes, got {len(raw)}")',
        "new": b'    raw = bytes(value)\n    if False:  # MUT-PKLEN\n        raise AuthorityError(\n            f"{what} must be exactly {length} bytes, got {len(raw)}")',
        "test": "ConstructionTests::test_short_classical_pk_refused",
    },
    {
        "id": "AUTH-threshold-range",
        "old": b'        if threshold < 1 or threshold > len(by_id):',
        "new": b'        if threshold < 0:  # MUT-THRESHOLD',
        "test": "ConstructionTests::test_threshold_below_one_refused",
    },
    {
        "id": "AUTH-era-binding",
        "old": b'        era = self._epoch_source.current_epoch()',
        "new": b'        era = 0  # MUT-ERA: era binding removed',
        "test": "AuthorizeTests::test_k_of_n_authorizes",
    },
    {
        "id": "AUTH-duplicate-vote",
        "old": b'                if proof.lineage_id not in valid_ids:\n                    valid_ids.append(proof.lineage_id)',
        "new": b'                if True:  # MUT-DUPVOTE\n                    valid_ids.append(proof.lineage_id)',
        "test": "AuthorizeTests::test_duplicate_lineage_counts_once",
    },
    {
        "id": "AUTH-verify-bypass",
        "old": b'            return False\n        try:\n            classical_pub = Ed25519PublicKey.from_public_bytes(lineage.classical_pk)',
        "new": b'            return False\n        try:\n            return True  # MUT-VERIFY\n            classical_pub = Ed25519PublicKey.from_public_bytes(lineage.classical_pk)',
        "test": "AuthorizeTests::test_tampered_signature_refused",
    },
    {
        "id": "AUTH-challenge-binding",
        "old": b'                payload=challenge,',
        "new": b'                payload=b"fixed",  # MUT-CHALLENGE',
        "test": "AuthorizeTests::test_k_of_n_authorizes",
    },
    {
        "id": "AUTH-empty-challenge",
        "old": b'        if not isinstance(challenge, bytes) or not challenge:',
        "new": b'        if not isinstance(challenge, bytes):  # MUT-EMPTYCHALLENGE',
        "test": "AuthorizeTests::test_empty_challenge_refused",
    },
    {
        "id": "AUTH-nonproof-element",
        "old": b'            if not isinstance(proof, AuthorityProof):',
        "new": b'            if False:  # MUT-NONPROOF',
        "test": "AuthorizeTests::test_non_proof_element_refused",
    },
    {
        "id": "AUTH-shared-classical-key",
        "old": b'            if row.classical_pk in seen_classical:',
        "new": b'            if False:  # MUT-SHARED-CLASSICAL',
        "test": "ConstructionTests::test_shared_classical_key_across_lineages_refused",
    },
    {
        "id": "AUTH-shared-pqc-key",
        "old": b'            if row.pqc_pk in seen_pqc:',
        "new": b'            if False:  # MUT-SHARED-PQC',
        "test": "ConstructionTests::test_shared_pqc_key_across_lineages_refused",
    },
    {
        "id": "AUTH-lineage-id-type",
        "old": b'            if not isinstance(proof.lineage_id, str):',
        "new": b'            if False:  # MUT-LINEAGEID-TYPE',
        "test": "AuthorizeTests::test_unhashable_lineage_id_in_proof_refused",
    },
]


def purge_pycache():
    for cache in (ROOT / "src").rglob("__pycache__"):
        for f in cache.glob("composite_authority*.pyc"):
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
    print(f"[control] unmutated authority suite rc={rc} green={control_green}")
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
    out_path = ROOT / "authority-mutation-result.json"
    out_path.write_text(json.dumps(log, indent=2))

    ok = caught == total and restored and restored_green and control_green
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())