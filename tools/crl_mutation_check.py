#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""crl_mutation_check.py — prove each CRL security guard is load-bearing.

Same pattern as pki_mutation_check.py: for every guard in bubble_crl.py,
disable it with a single-anchor mutation and require the covering test to
fail; then restore the exact bytes and require the file green again.  A
guard whose mutation leaves the suite green is reported MISSED (fail-open)
and the run exits non-zero.

Anchors are byte-exact and asserted to occur exactly once, so a drifted
anchor is reported UNAPPLIED (unproven) rather than silently skipped.
__pycache__ is purged before every run and PYTHONDONTWRITEBYTECODE is set,
so a restored module is never shadowed by a stale .pyc holding the mutant.
"""

import json
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "bubble_crl.py"
TESTFILE = "tests/test_bubble_crl.py"
PY = sys.executable
ENV = dict(os.environ, PYTHONPATH=str(ROOT / "src"), PYTHONDONTWRITEBYTECODE="1")

# id, byte-exact old anchor, replacement, covering test node id
MUTATIONS = [
    {
        "id": "C1-issue-requires-ca",
        "old": b'        if not getattr(issuer_cert, "is_ca", False):\n            raise BubCRLError("CRL issuer cert is not a CA (basicConstraints)")',
        "new": b'        if False:  # MUT-C1\n            raise BubCRLError("CRL issuer cert is not a CA (basicConstraints)")',
        "test": "C1IssuerIsCATests::test_issue_refused_for_non_ca_cert",
    },
    {
        "id": "C1-verify-requires-ca",
        "old": b'        if not getattr(issuer_cert, "is_ca", False):\n            raise BubCRLError("CRL issuer is not a CA (basicConstraints)")',
        "new": b'        if False:  # MUT-C1B\n            raise BubCRLError("CRL issuer is not a CA (basicConstraints)")',
        "test": "C1IssuerIsCATests::test_verify_refused_for_non_ca_cert",
    },
    {
        "id": "C2-signature-verify",
        "old": b'        if not ok:\n            raise BubCRLError("CRL signature verification failed")',
        "new": b'        if False:  # MUT-C2\n            raise BubCRLError("CRL signature verification failed")',
        "test": "C2SignatureTests::test_tampered_revoked_set_refused",
    },
    {
        "id": "C3-habitat-match",
        "old": b'        if issuer_cert.habitat != self._habitat:\n            raise BubCRLError("CRL habitat does not match issuer cert habitat")',
        "new": b'        if False:  # MUT-C3\n            raise BubCRLError("CRL habitat does not match issuer cert habitat")',
        "test": "C3HabitatTests::test_cross_habitat_crl_refused",
    },
    {
        "id": "C4-issuer-id-match",
        "old": b'        if issuer_cert.subject_id != self._issuer_id:\n            raise BubCRLError("CRL issuer_id does not match issuer cert subject_id")',
        "new": b'        if False:  # MUT-C4\n            raise BubCRLError("CRL issuer_id does not match issuer cert subject_id")',
        "test": "C4IssuerIdTests::test_issuer_id_mismatch_refused",
    },
    {
        "id": "C5-digest-length",
        "old": b'        if not isinstance(d, (bytes, bytearray)) or len(d) != 32:\n            raise BubCRLError("each revoked entry must be a 32-byte digest")',
        "new": b'        if False:  # MUT-C5\n            raise BubCRLError("each revoked entry must be a 32-byte digest")',
        "test": "C5DigestLengthTests::test_short_digest_refused_at_issue",
    },
    {
        "id": "C6-issuer-ml-key-identity",
        "old": b'        if bytes(ml_pub) != bytes(issuer_ml):\n            raise BubCRLError(\n                "CRL ML-DSA-65 signing half does not match issuer cert signing key")',
        "new": b'        if False:  # MUT-C6\n            raise BubCRLError(\n                "CRL ML-DSA-65 signing half does not match issuer cert signing key")',
        "test": "IssuerKeyIdentityTests::test_issue_refuses_keys_not_matching_issuer_cert",
    },
    {
        "id": "C6-issuer-ed-key-identity",
        "old": b'        if bytes(ed_pub) != bytes(issuer_ed):\n            raise BubCRLError(\n                "CRL Ed25519 signing half does not match issuer cert classical key")',
        "new": b'        if False:  # MUT-C6B\n            raise BubCRLError(\n                "CRL Ed25519 signing half does not match issuer cert classical key")',
        "test": "IssuerKeyIdentityTests::test_issue_refuses_keys_not_matching_issuer_cert",
    },
]


def purge_pycache():
    for cache in (ROOT / "src").rglob("__pycache__"):
        for f in cache.glob("bubble_crl*.pyc"):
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

    rc, out = run_pytest("")
    control_green = rc == 0 and "failed" not in out.lower()
    print(f"[control] unmutated CRL suite rc={rc} green={control_green}")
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
    out_path = ROOT / "crl-mutation-result.json"
    out_path.write_text(json.dumps(log, indent=2))

    ok = caught == total and restored and restored_green and control_green
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
