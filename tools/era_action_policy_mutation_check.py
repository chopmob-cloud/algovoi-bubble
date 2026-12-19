#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""era_action_policy_mutation_check.py — prove action policy and pending journal guards."""

import json
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
PY = sys.executable
ENV = dict(os.environ, PYTHONPATH=str(ROOT / "src"), PYTHONDONTWRITEBYTECODE="1")
ACTION = "src/era_action_policy.py"
PENDING = "src/era_pending_intent.py"
ACTION_TEST = "tests/test_era_action_policy.py"
PENDING_TEST = "tests/test_era_pending_intent.py"

MUTATIONS = [
    {
        "id": "AP1-skip-veto-blocks-finalize",
        "src": ACTION,
        "old": b'    if state["vetoes"].get(cert_id):\n        raise PendingError("certificate is vetoed")\n',
        "new": b'    if False:  # MUT-AP1\n        raise PendingError("certificate is vetoed")\n',
        "test": f"{ACTION_TEST}::ActionPolicyTests::test_veto_is_idempotent_and_blocks_finalize",
    },
    {
        "id": "AP2-allow-early-finalize",
        "src": ACTION,
        "old": b"    if epoch < cert.created_epoch + window:\n",
        "new": b"    if False:  # MUT-AP2\n",
        "test": f"{ACTION_TEST}::ActionPolicyTests::test_expiry_and_early_finalize_refused",
    },
    {
        "id": "AP3-allow-expired-finalize",
        "src": ACTION,
        "old": b"    if epoch >= cert.expiry_epoch:\n",
        "new": b"    if False:  # MUT-AP3\n",
        "test": f"{ACTION_TEST}::ActionPolicyTests::test_expiry_and_early_finalize_refused",
    },
    {
        "id": "AP4-destruction-becomes-configurable",
        "src": ACTION,
        "old": b'    "drift": ActionPolicy("drift", 2, 2, 1, True),\n',
        "new": b'    "destruction": ActionPolicy("destruction", 2, 2, 1, True),  # MUT-AP4\n    "drift": ActionPolicy("drift", 2, 2, 1, True),\n',
        "test": f"{ACTION_TEST}::ActionPolicyTests::test_policy_classes_exclude_destruction_and_issuance_and_legacy_purposes_unchanged",
    },
    {
        "id": "AP5-allow-veto-on-non-vetoable",
        "src": ACTION,
        "old": b"    if not policy.vetoable or not cert.vetoable:\n",
        "new": b"    if False:  # MUT-AP5\n",
        "test": f"{ACTION_TEST}::ActionPolicyTests::test_issue_validation_and_vetoable_flags",
    },
    {
        "id": "AP6-allow-late-veto",
        "src": ACTION,
        "old": b"    if epoch >= cert.created_epoch + cert.veto_window:\n",
        "new": b"    if False:  # MUT-AP6\n",
        "test": f"{ACTION_TEST}::ActionPolicyTests::test_veto_is_idempotent_and_blocks_finalize",
    },
    {
        "id": "AP7-skip-duplicate-veto-idempotence",
        "src": ACTION,
        "old": b'        if "duplicate veto by voter" in str(exc):\n            return False\n',
        "new": b'        if False:  # MUT-AP7\n            return False\n',
        "test": f"{ACTION_TEST}::ActionPolicyTests::test_record_veto_treats_journal_duplicate_as_idempotent",
    },
    {
        "id": "AP8-purpose-parser-skips-cert-length-check",
        "src": ACTION,
        "old": b"    if int(cert_len) != len(cert_id):\n",
        "new": b"    if False:  # MUT-AP8\n",
        "test": f"{ACTION_TEST}::ActionPolicyTests::test_action_purpose_strict_parse",
    },
    {
        "id": "AP9-fixed-certificate-nonce",
        "src": PENDING,
        "old": b"        nonce=secrets.token_hex(16),\n",
        "new": b'        nonce="00" * 16,  # MUT-AP9\n',
        "test": f"{ACTION_TEST}::ActionPolicyTests::test_issue_validation_and_vetoable_flags",
    },
    {
        "id": "PJ1-skip-missing-anchor-check",
        "src": PENDING,
        "old": b"                if anchor is None:\n                    raise PendingJournalError(\"non-empty journal has no anchor\")\n",
        "new": b"                if False:  # MUT-PJ1\n                    raise PendingJournalError(\"non-empty journal has no anchor\")\n",
        "test": f"{PENDING_TEST}::PendingJournalTests::test_missing_anchor_or_missing_journal_refused",
    },
    {
        "id": "PJ2-skip-anchor-head-match",
        "src": PENDING,
        "old": b'            if anchor["seq"] != head["seq"] or not hmac.compare_digest(anchor["mac"], head["mac"]):\n',
        "new": b"            if False:  # MUT-PJ2\n",
        "test": f"{PENDING_TEST}::PendingJournalTests::test_tail_truncation_refused_by_anchor",
    },
    {
        "id": "PJ3-skip-record-mac-check",
        "src": PENDING,
        "old": b'            if not hmac.compare_digest(rec["mac"], expected_mac):\n',
        "new": b"            if False:  # MUT-PJ3\n",
        "test": f"{PENDING_TEST}::PendingJournalTests::test_edit_in_journal_refused",
    },
    {
        "id": "PJ4-skip-seq-and-prev-chain",
        "src": PENDING,
        "old": b'            if type(rec["seq"]) is not int or rec["seq"] != expected_seq or rec["prev"] != prev:\n',
        "new": b"            if False:  # MUT-PJ4\n",
        "test": f"{PENDING_TEST}::PendingJournalTests::test_deleted_head_record_refused",
    },
    {
        "id": "PJ5-skip-duplicate-cert-check",
        "src": PENDING,
        "old": b"                if cert.cert_id in certs:\n",
        "new": b"                if False:  # MUT-PJ5\n",
        "test": f"{PENDING_TEST}::PendingJournalTests::test_duplicate_or_reused_certificate_state_refused",
    },
    {
        "id": "PJ6-skip-reused-nonce-check",
        "src": PENDING,
        "old": b"                if cert.nonce in issued_nonces or cert.nonce in consumed_nonces:\n",
        "new": b"                if False:  # MUT-PJ6\n",
        "test": f"{PENDING_TEST}::PendingJournalTests::test_duplicate_or_reused_certificate_state_refused",
    },
    {
        "id": "PJ7-skip-expected-head-check",
        "src": PENDING,
        "old": b'            if (type(self._expected_head.get("seq")) is not int\n                    or self._expected_head["seq"] != current["seq"]\n                    or not hmac.compare_digest(str(self._expected_head.get("mac", "")), current["mac"])):\n',
        "new": b"            if False:  # MUT-PJ7\n",
        "test": f"{PENDING_TEST}::PendingJournalTests::test_expected_head_regression_refused",
    },
]


def run_pytest(*targets):
    r = subprocess.run([PY, "-m", "pytest", *targets, "-q"], cwd=str(ROOT), env=ENV,
                       capture_output=True, text=True, encoding="utf-8", errors="replace")
    return r.returncode, (r.stdout + r.stderr)


def main():
    files = sorted({m["src"] for m in MUTATIONS})
    originals = {f: (ROOT / f).read_bytes() for f in files}
    rc, out = run_pytest(ACTION_TEST, PENDING_TEST)
    control_green = rc == 0 and "failed" not in out.lower()
    print(f"[control] action+pending suites rc={rc} green={control_green}")
    if not control_green:
        print(out[-2000:])
        print("CONTROL FAILED — abort")
        return 2
    results = []
    for m in MUTATIONS:
        path = ROOT / m["src"]
        original = originals[m["src"]]
        count = original.count(m["old"])
        if count != 1:
            results.append({"id": m["id"], "state": "UNAPPLIED", "count": count,
                            "test": m["test"]})
            print(f"[{m['id']}] UNAPPLIED (anchor count={count})")
            continue
        path.write_bytes(original.replace(m["old"], m["new"]))
        try:
            rc, out = run_pytest(m["test"])
        finally:
            path.write_bytes(original)
        caught = rc != 0 and "failed" in out.lower()
        tail = [ln for ln in out.strip().splitlines() if ln.strip()][-3:]
        state = "CAUGHT" if caught else "MISSED"
        results.append({"id": m["id"], "state": state, "rc": rc,
                        "test": m["test"], "tail": tail})
        print(f"[{m['id']}] {state} (rc={rc})")
    restored = all((ROOT / f).read_bytes() == originals[f] for f in files)
    rc, out = run_pytest(ACTION_TEST, PENDING_TEST)
    restored_green = rc == 0 and "failed" not in out.lower()
    print(f"[restore] byte-identical={restored} green={restored_green}")
    caught = sum(1 for r in results if r["state"] == "CAUGHT")
    total = len(MUTATIONS)
    missed = [r["id"] for r in results if r["state"] != "CAUGHT"]
    print(f"\nSUMMARY: {caught}/{total} caught; missed/unapplied={missed}")
    (ROOT / "era-action-policy-mutation-result.json").write_text(
        json.dumps({"control_green": control_green, "restored_identical": restored,
                    "restored_green": restored_green, "caught": caught,
                    "total": total, "missed": missed, "results": results}, indent=2),
        encoding="utf-8",
    )
    return 0 if caught == total and restored and restored_green and control_green else 1


if __name__ == "__main__":
    sys.exit(main())
