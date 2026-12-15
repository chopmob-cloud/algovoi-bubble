#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""crl_fetch_mutation_check.py — prove each CRL-fetch security guard is load-bearing.

Same pattern as crl_mutation_check.py/pki_mutation_check.py: for every guard
in crl_fetch.py, disable it with a single-anchor mutation and require the
covering test to fail; then restore the exact bytes and require the file
green again. A guard whose mutation leaves the suite green is reported
MISSED (fail-open) and the run exits non-zero.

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
SRC = ROOT / "src" / "crl_fetch.py"
TESTFILE = "tests/test_crl_fetch.py"
PY = sys.executable
ENV = dict(os.environ, PYTHONPATH=str(ROOT / "src"), PYTHONDONTWRITEBYTECODE="1")

# id, byte-exact old anchor, replacement, covering test node id
MUTATIONS = [
    {
        "id": "M1-staleness-check-removed",
        "old": b'        if not self._freshness_policy(crl.era):\n            raise CRLFetchError(f"fetched CRL is stale: era={crl.era}")  # T3',
        "new": b'        if False:  # MUT-M1 (staleness check disabled)\n            raise CRLFetchError(f"fetched CRL is stale: era={crl.era}")  # T3',
        "test": "T3StalenessTests::test_stale_era_crl_is_refused_per_freshness_policy",
    },
    {
        "id": "M2-issuer-binding-removed",
        "old": b'        crl.verify_issuer(issuer_cert)  # T2: propagates BubCRLError unchanged',
        "new": b'        pass  # MUT-M2 (issuer binding disabled): crl.verify_issuer(issuer_cert)',
        "test": "T2IssuerBindingTests::test_wrong_issuer_crl_is_refused_as_unchanged_bubcrlerror",
    },
    {
        "id": "M3-stale-cache-served-after-era-change",
        "old": b'        if latest_era is not None and self._freshness_policy(latest_era):',
        "new": b'        if latest_era is not None:  # MUT-M3 (dropped freshness recheck on cache hit)',
        "test": "T1CacheTests::test_stale_cache_is_refetched_and_picks_up_a_new_revocation",
    },
    {
        "id": "M4-transport-exception-fail-open",
        "old": b'        except Exception as exc:  # noqa: BLE001 - any transport fault is a refusal\n            raise CRLFetchError(f"CRL transport failed: {exc}") from exc',
        "new": b'        except Exception as exc:  # noqa: BLE001 - any transport fault is a refusal\n            return None  # MUT-M4 (transport exception fails open instead of refusing)',
        "test": "T4TransportFailureTests::test_transport_exception_does_not_fail_open",
    },
    {
        "id": "M5-transport-non-200-fail-open",
        "old": b'        if status != 200:\n            raise CRLFetchError(\n                f"CRL transport returned non-200 status: {status!r}"\n            )',
        "new": b'        if False:  # MUT-M5 (non-200 status no longer refused)\n            raise CRLFetchError(\n                f"CRL transport returned non-200 status: {status!r}"\n            )',
        "test": "T4TransportFailureTests::test_transport_non_200_does_not_fail_open",
    },
    {
        # 2026-12-15 audit finding M3: cache keyed by issuer subject_id let
        # two same-named CAs cross-serve CRLs.
        "id": "M7-cache-key-subject-id",
        "old": b'        issuer_key = issuer_cert.cert_digest()',
        "new": b'        issuer_key = issuer_cert.subject_id  # MUT-M7 (cache keyed by subject_id)',
        "test": "T6CacheKeyTests::test_two_cas_sharing_subject_id_do_not_cross_serve_crls",
    },
    {
        # Claude full review 2026-12-14 finding 6: a refetch that returned a
        # lower era rolled the cache back and un-revoked a certificate.
        "id": "M6-era-rollback-accepted",
        "old": b'        previous = self._latest_era.get(issuer_key)\n        if previous is not None and crl.era < previous:\n',
        "new": b'        previous = self._latest_era.get(issuer_key)\n        if False:  # MUT-M6 (era rollback accepted)\n',
        "test": "T5RollbackTests::test_a_lower_era_refetch_cannot_roll_the_cache_back",
    },
]


def purge_pycache():
    for cache in (ROOT / "src").rglob("__pycache__"):
        for f in cache.glob("crl_fetch*.pyc"):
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
    print(f"[control] unmutated crl_fetch suite rc={rc} green={control_green}")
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
    out_path = ROOT / "crl-fetch-mutation-result.json"
    out_path.write_text(json.dumps(log, indent=2))

    ok = caught == total and restored and restored_green and control_green
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
