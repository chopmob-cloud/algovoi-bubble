#!/usr/bin/env python3
"""pki_mutation_check.py — prove each PKI security guard is load-bearing.

For every guard in bubble_pki.py, disable it with a single-anchor mutation and
require the covering test to fail; then restore the exact bytes and require the
file green again.  A guard whose mutation leaves the suite green is reported
MISSED (fail-open) and the run exits non-zero.

Anchors are byte-exact and asserted to occur exactly once, so a drifted anchor
is reported UNAPPLIED (unproven) rather than silently skipped.  __pycache__ is
purged before every run and PYTHONDONTWRITEBYTECODE is set, so a restored module
is never shadowed by a stale .pyc holding the mutant.
"""

import json
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "bubble_pki.py"
TESTFILE = "tests/test_bubble_pki.py"
PY = sys.executable
ENV = dict(os.environ, PYTHONPATH=str(ROOT / "src"), PYTHONDONTWRITEBYTECODE="1")

# id, byte-exact old anchor, replacement, covering test node id
MUTATIONS = [
    {
        "id": "F1-epoch-authenticity",
        "old": b'    if not epoch_source.is_authentic():\n        raise BubCertError("epoch source is not authentic (F1)")',
        "new": b'    if False:  # MUT-F1\n        raise BubCertError("epoch source is not authentic (F1)")',
        "test": "F1EpochTests::test_unauthenticated_source_refused",
    },
    {
        "id": "F1-leaf-era-check",
        "old": b'    if not (leaf._era_start <= epoch <= leaf._era_end):  # noqa: SLF001',
        "new": b'    if False:  # MUT-F1B',
        "test": "F1EpochTests::test_expired_cert_refused_caller_cannot_pick_epoch",
    },
    {
        "id": "F2-trust-anchor-match",
        "old": b'    if root.cert_digest() not in anchor_digests:',
        "new": b'    if False:  # MUT-F2',
        "test": "F2TrustAnchorTests::test_foreign_root_not_trusted",
    },
    {
        "id": "F2-anchor-era-check",
        "old": b'    if not (root._era_start <= epoch <= root._era_end):  # noqa: SLF001',
        "new": b'    if False:  # MUT-F2B',
        "test": "F2TrustAnchorTests::test_expired_trust_anchor_refused",
    },
    {
        "id": "F3-algorithm-binding",
        "old": b'    if alg not in _KNOWN_ALGS:\n        raise BubCertError(f"unknown algorithm: {alg!r}")',
        "new": b'    if False:  # MUT-F3\n        raise BubCertError(f"unknown algorithm: {alg!r}")',
        "test": "F3AlgorithmTests::test_unknown_algorithm_refused_at_decode",
    },
    {
        "id": "F5-habitat-uniformity",
        "old": b'        if c._hab != leaf_habitat:  # noqa: SLF001',
        "new": b'        if False:  # MUT-F5',
        "test": "F5HabitatTests::test_cross_habitat_chain_refused",
    },
    {
        "id": "F6-era-coherence-decode",
        "old": b'    if era_start > era_end:\n        raise BubCertError(\n            f"era start ({era_start}) must be <= era end ({era_end})"\n        )',
        "new": b'    if False:  # MUT-F6\n        raise BubCertError(\n            f"era start ({era_start}) must be <= era end ({era_end})"\n        )',
        "test": "F6EraCoherenceTests::test_incoherent_era_refused_at_decode",
    },
    {
        "id": "F7-dsa-pk-length",
        "old": b'    if len(dsa_pk) != _MLDSA65_PK_LEN:\n        raise BubCertError(\n            f"dsa_pk must be {_MLDSA65_PK_LEN} bytes for ML-DSA-65 (got {len(dsa_pk)})"\n        )',
        "new": b'    if False:  # MUT-F7\n        raise BubCertError(\n            f"dsa_pk must be {_MLDSA65_PK_LEN} bytes for ML-DSA-65 (got {len(dsa_pk)})"\n        )',
        "test": "F7KeySizeTests::test_short_dsa_pk_refused_at_decode",
    },
    {
        "id": "F8-key-object-type",
        "old": b'        if not isinstance(ml_dsa_private_key, MLDSA65PrivateKey):\n            raise BubCertError("ml_dsa_private_key must be an MLDSA65PrivateKey")',
        "new": b'        if False:  # MUT-F8\n            raise BubCertError("ml_dsa_private_key must be an MLDSA65PrivateKey")',
        "test": "F8KeyObjectTests::test_ca_refuses_raw_key_bytes",
    },
    {
        "id": "F9-duplicate-link",
        "old": b'    seen: set[bytes] = set()\n    for c in chain:\n        d = c.cert_digest()\n        if d in seen:\n            raise BubCertError("circular chain detected (duplicate cert in chain)")\n        seen.add(d)',
        "new": b'    seen: set[bytes] = set()  # MUT-F9 disabled\n    for c in chain:\n        pass',
        "test": "F9ChainTests::test_duplicate_cert_in_chain_refused",
    },
    {
        "id": "F9-contiguity",
        "old": b'        if chain[i]._isd != chain[i + 1].cert_digest():  # noqa: SLF001\n            raise BubCertError("chain link mismatch: issuer digest does not match")',
        "new": b'        if False:  # MUT-F9B\n            raise BubCertError("chain link mismatch: issuer digest does not match")',
        "test": "F9ChainTests::test_broken_link_refused",
    },
    {
        "id": "F11-transparency-required",
        "old": b'        if not sandbox and transparency is None:\n            raise BubCertError(\n                "a production CA requires a transparency backend; pass sandbox=True "\n                "only for sandbox use"\n            )',
        "new": b'        if False:  # MUT-F11\n            raise BubCertError(\n                "a production CA requires a transparency backend; pass sandbox=True "\n                "only for sandbox use"\n            )',
        "test": "F11TransparencyTests::test_production_ca_requires_transparency",
    },
    {
        "id": "F12-identity-normalisation",
        "old": b'    return value.strip() if isinstance(value, str) else value',
        "new": b'    return value  # MUT-F12: normalisation disabled',
        "test": "F12IdentityTests::test_subject_id_is_whitespace_stripped",
    },
    {
        "id": "F15-duplicate-issuance",
        "old": b'        prev = self._registry.get(subject_id)\n        if prev is not None and prev == era_start:\n            raise BubCertError(\n                f"duplicate issuance: {subject_id!r} already issued for era {era_start}"\n            )',
        "new": b'        prev = self._registry.get(subject_id)  # MUT-F15\n        if False:\n            raise BubCertError(\n                f"duplicate issuance: {subject_id!r} already issued for era {era_start}"\n            )',
        "test": "F15DuplicateIssuanceTests::test_second_issue_same_era_refused",
    },
]


def purge_pycache():
    for cache in (ROOT / "src").rglob("__pycache__"):
        for f in cache.glob("bubble_pki*.pyc"):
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
    print(f"[control] unmutated PKI suite rc={rc} green={control_green}")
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
    out_path = ROOT / "pki-mutation-result.json"
    out_path.write_text(json.dumps(log, indent=2))

    ok = caught == total and restored and restored_green and control_green
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
