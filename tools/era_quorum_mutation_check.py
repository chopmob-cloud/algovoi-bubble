#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""era_quorum_mutation_check.py — prove Perishable Habitat Quorum guards are load-bearing."""

import json
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
PY = sys.executable
ENV = dict(os.environ, PYTHONPATH=str(ROOT / "src"), PYTHONDONTWRITEBYTECODE="1")
TESTFILE = "tests/test_era_quorum.py"

MUTATIONS = [
    {
        "id": "EQ1-breath-expiry",
        "old": b"    if now_epoch > breath[\"expiry\"]:\n        raise QuorumValidationError(\"breath expired\")",
        "new": b"    if False:  # MUT-EQ1\n        raise QuorumValidationError(\"breath expired\")",
        "test": "QuorumTests::test_expired_and_unregistered_refused",
    },
    {
        "id": "EQ2-breath-chain-epoch-binding",
        "old": b"    if breath[\"chain_epoch\"] != chain_epoch:\n        raise QuorumValidationError(\"breath is bound to a different chain epoch\")",
        "new": b"    if False:  # MUT-EQ2\n        raise QuorumValidationError(\"breath is bound to a different chain epoch\")",
        "test": "QuorumTests::test_resigned_chain_epoch_mismatch_refused",
    },
    {
        "id": "EQ3-hybrid-signature-verdict",
        "old": b"    if not ok:\n        raise QuorumValidationError(\"breath hybrid signature invalid\")",
        "new": b"    if False:  # MUT-EQ3\n        raise QuorumValidationError(\"breath hybrid signature invalid\")",
        "test": "QuorumTests::test_breath_fields_bound_and_tamper_refused",
    },
    {
        "id": "EQ4-registry-domain-unique",
        "old": b"        if validated.domain in seen_domains:\n            raise QuorumValidationError(\"duplicate custody domain in registry\")",
        "new": b"        if False:  # MUT-EQ4\n            raise QuorumValidationError(\"duplicate custody domain in registry\")",
        "test": "QuorumTests::test_registry_rejects_duplicate_domain_lineage_and_key",
    },
    {
        "id": "EQ5-registry-lineage-unique",
        "old": b"        if validated.lineage in seen_lineages:\n            raise QuorumValidationError(\"duplicate key lineage in registry\")",
        "new": b"        if False:  # MUT-EQ5\n            raise QuorumValidationError(\"duplicate key lineage in registry\")",
        "test": "QuorumTests::test_registry_rejects_duplicate_domain_lineage_and_key",
    },
    {
        "id": "EQ6-counter-replay",
        "old": b"            if counter <= self.last_counter.get(vid, 0):\n                raise QuorumValidationError(\"breath counter replay\")",
        "new": b"            if False:  # MUT-EQ6\n                raise QuorumValidationError(\"breath counter replay\")",
        "test": "QuorumTests::test_two_distinct_domain_breaths_and_counter_replay",
    },
    {
        "id": "EQ7-journal-stale-on-write-failure",
        "old": b"        except Exception as exc:\n            self.stale = True\n            raise QuorumStaleError(\"breath journal write/fsync failed; refusing\") from exc",
        "new": b"        except Exception as exc:\n            self.stale = False  # MUT-EQ7\n            raise QuorumStaleError(\"breath journal write/fsync failed; refusing\") from exc",
        "test": "QuorumTests::test_journal_fail_closed_and_torn_read",
    },
    {
        "id": "EQ8-drift-effective-next-era",
        "old": b"    if effective_era != current_era + 1:\n        raise QuorumValidationError(\"membership drift is effective only at the next era\")",
        "new": b"    if False:  # MUT-EQ8\n        raise QuorumValidationError(\"membership drift is effective only at the next era\")",
        "test": "QuorumTests::test_drift_requires_quorum_next_era_and_unique_domain_lineage",
    },
    {
        "id": "EQ9-drift-existing-verifier-id",
        "old": b"        if verifier_id in out:\n            raise QuorumValidationError(\"verifier_id already registered\")",
        "new": b"        if False:  # MUT-EQ9\n            raise QuorumValidationError(\"verifier_id already registered\")",
        "test": "QuorumTests::test_drift_requires_quorum_next_era_and_unique_domain_lineage",
    },
    {
        "id": "EQ10-threshold-met",
        "old": b"    if len(breaths) < threshold:\n        raise QuorumValidationError(\"quorum threshold not met\")",
        "new": b"    if False:  # MUT-EQ10\n        raise QuorumValidationError(\"quorum threshold not met\")",
        "test": "QuorumTests::test_threshold_not_met_and_signal_coverage_required",
    },
    {
        "id": "EQ11-signal-coverage",
        "old": b"    if not set(signal_ids).issubset(accepted_ids):\n        return _refusal(\"every destruction signal must also carry a live breath\")",
        "new": b"    if False:  # MUT-EQ11\n        return _refusal(\"every destruction signal must also carry a live breath\")",
        "test": "QuorumTests::test_threshold_not_met_and_signal_coverage_required",
    },
    {
        "id": "EQ12-mldsa-required-on-verify",
        "old": b"    if not SB.HYBRID_PQC_AVAILABLE:\n        raise QuorumError(\"ML-DSA-65 unavailable; hybrid verification required\")",
        "new": b"    if False:  # MUT-EQ12\n        raise QuorumError(\"ML-DSA-65 unavailable; hybrid verification required\")",
        "test": "QuorumTests::test_ml_dsa_missing_fails_closed",
    },
    {
        "id": "EQ13-drift-removal-floor",
        "old": b"        if len(out) < threshold:\n            raise QuorumValidationError(\"drift would leave fewer members than threshold\")",
        "new": b"        if False:  # MUT-EQ13\n            raise QuorumValidationError(\"drift would leave fewer members than threshold\")",
        "test": "QuorumTests::test_drift_requires_quorum_next_era_and_unique_domain_lineage",
    },
    {
        "id": "EQ14-breath-purpose-binding",
        "old": b"    if breath[\"purpose\"] != purpose:\n        raise QuorumValidationError(\"breath is bound to a different purpose\")",
        "new": b"    if False:  # MUT-EQ14\n        raise QuorumValidationError(\"breath is bound to a different purpose\")",
        "test": "QuorumTests::test_breath_purpose_binding_and_max_ttl",
    },
    {
        "id": "EQ15-breath-max-ttl",
        "old": b"    if expiry - chain_epoch > MAX_BREATH_TTL:\n        raise QuorumValidationError(\"breath lifetime exceeds the maximum\")\n    if counter < 1:",
        "new": b"    if False:  # MUT-EQ15\n        raise QuorumValidationError(\"breath lifetime exceeds the maximum\")\n    if counter < 1:",
        "test": "QuorumTests::test_breath_purpose_binding_and_max_ttl",
    },
    {
        "id": "EQ16-journal-reload-before-consume",
        "old": b"        self._reload_counters()\n        if chain_epoch is None or now_epoch is None:",
        "new": b"        pass  # MUT-EQ16: skip reload\n        if chain_epoch is None or now_epoch is None:",
        "test": "QuorumTests::test_journal_second_instance_reloads_counters",
    },
    {
        "id": "EQ17-verify-breath-max-ttl",
        "old": b"    if breath[\"expiry\"] - chain_epoch > MAX_BREATH_TTL:\n        raise QuorumValidationError(\"breath lifetime exceeds the maximum\")",
        "new": b"    if False:  # MUT-EQ17\n        raise QuorumValidationError(\"breath lifetime exceeds the maximum\")",
        "test": "QuorumTests::test_verify_rejects_overlong_ttl_breath",
    },
    {
        "id": "EQ18-journal-lock-fail-closed",
        "old": b"        if fcntl is None and msvcrt is None:\n            self.stale = True\n            raise QuorumStaleError(\"no OS file lock available; refusing journal access\")",
        "new": b"        if False:  # MUT-EQ18\n            self.stale = True\n            raise QuorumStaleError(\"no OS file lock available; refusing journal access\")",
        "test": "QuorumTests::test_journal_refuses_when_no_os_lock_available",
    },
    {
        "id": "EQ19-drift-entry-binding",
        "old": b"        return _bound_purpose(\n            \"phq-drift-v1\", \"add\", verifier_id, str(effective_era),\n            _entry_digest(new_entry),\n        )",
        "new": b"        return _bound_purpose(\n            \"phq-drift-v1\", \"add\", verifier_id, str(effective_era),\n            \"entry\",  # MUT-EQ19\n        )",
        "test": "QuorumTests::test_drift_requires_quorum_next_era_and_unique_domain_lineage",
    },
    {
        "id": "EQ20-drift-current-era-binding",
        "old": b"    if era != current_era:\n        raise QuorumValidationError(\"drift breaths must be bound to the current era\")",
        "new": b"    if False:  # MUT-EQ20\n        raise QuorumValidationError(\"drift breaths must be bound to the current era\")",
        "test": "QuorumTests::test_drift_requires_quorum_next_era_and_unique_domain_lineage",
    },
    {
        "id": "EQ21-destruction-full-intent-binding",
        "old": b"    return _bound_purpose(\n        \"phq-destroy-v1\", intent_id, ledger_id, _intent_digest(intent)\n    )",
        "new": b"    return _bound_purpose(\n        \"phq-destroy-v1\", intent_id, ledger_id, \"intent\",  # MUT-EQ21\n    )",
        "test": "QuorumTests::test_breath_purpose_binding_and_max_ttl",
    },
    {
        "id": "EQ22-breath-strict-fields",
        "old": b"    if len(breath) != len(required):\n        raise QuorumValidationError(\"breath has unexpected fields\")",
        "new": b"    if False:  # MUT-EQ22\n        raise QuorumValidationError(\"breath has unexpected fields\")",
        "test": "QuorumTests::test_breath_fields_bound_and_tamper_refused",
    },
    {
        "id": "EQ23-journal-chain-epoch-rollback",
        "old": b"        if (self.last_chain_epoch is not None\n                and chain_epoch < self.last_chain_epoch):\n            raise QuorumValidationError(\"journal chain epoch rollback\")",
        "new": b"        if False:  # MUT-EQ23\n            raise QuorumValidationError(\"journal chain epoch rollback\")",
        "test": "QuorumTests::test_journal_epoch_metadata_blocks_stale_clock_replay",
    },
    {
        "id": "EQ24-journal-now-epoch-rollback",
        "old": b"        if (self.last_now_epoch is not None\n                and now_epoch < self.last_now_epoch):\n            raise QuorumValidationError(\"journal now epoch rollback\")",
        "new": b"        if False:  # MUT-EQ24\n            raise QuorumValidationError(\"journal now epoch rollback\")",
        "test": "QuorumTests::test_journal_epoch_metadata_blocks_stale_clock_replay",
    },
    {
        "id": "EQ25-i9-winner-cross-check",
        "old": b"    if (not expected_excluded.issubset(reason_set)\n            or f\"{winning_id}{cap_suffix}\" in reason_set):",
        "new": b"    if False:  # MUT-EQ25",
        "test": "QuorumTests::test_evaluate_with_quorum_refuses_winner_mirror_mismatch",
    },
    {
        "id": "EQ26-preflight-duplicate-verifier",
        "old": b"        if vid in seen_ids:\n            raise QuorumValidationError(\"duplicate verifier in quorum\")",
        "new": b"        if False:  # MUT-EQ26\n            raise QuorumValidationError(\"duplicate verifier in quorum\")",
        "test": "QuorumTests::test_preflight_rejects_before_signature_verification",
    },
    {
        "id": "EQ27-pqc-key-type-required",
        "old": b"    if _mldsa is None or not isinstance(entry.pqc, _mldsa.MLDSA65PublicKey):\n        raise QuorumValidationError(\"PQC half must be an ML-DSA-65 public key\")",
        "new": b"    if False:  # MUT-EQ27\n        raise QuorumValidationError(\"PQC half must be an ML-DSA-65 public key\")",
        "test": "QuorumTests::test_key_schemes_enforced_exact_roles",
    },
    {
        "id": "EQ28-breath-count-cap",
        "old": b"    if len(breaths) > MAX_QUORUM_BREATHS:\n        raise QuorumValidationError(\"too many breaths presented\")",
        "new": b"    if False:  # MUT-EQ28\n        raise QuorumValidationError(\"too many breaths presented\")",
        "test": "QuorumTests::test_preflight_rejects_before_signature_verification",
    },
    {
        "id": "EQ29-preflight-breath-size-cap",
        "old": b"        if len(encoded_breath) > MAX_BREATH_BYTES:\n            raise QuorumValidationError(\"breath exceeds maximum encoded size\")\n        entry = registry[vid]",
        "new": b"        if False:  # MUT-EQ29\n            raise QuorumValidationError(\"breath exceeds maximum encoded size\")\n        entry = registry[vid]",
        "test": "QuorumTests::test_preflight_rejects_before_signature_verification",
    },
    {
        "id": "EQ30-intent-batch-cap",
        "old": b"    if not isinstance(intents, (list, tuple)) or len(intents) > MAX_INTENTS:\n        return _refusal(\"too many intents presented\")",
        "new": b"    if False:  # MUT-EQ30\n        return _refusal(\"too many intents presented\")",
        "test": "QuorumTests::test_evaluate_with_quorum_bounds_intent_batch",
    },
    {
        "id": "EQ31-journal-mac-verified",
        "old": b"        if not hmac.compare_digest(mac, expected):\n            raise ValueError(\"journal MAC verification failed\")",
        "new": b"        if False:  # MUT-EQ31\n            raise ValueError(\"journal MAC verification failed\")",
        "test": "QuorumTests::test_journal_mac_chain_detects_tampering_and_wrong_key",
    },
    {
        "id": "EQ32-journal-mac-chain-continuous",
        "old": b"        if prev_mac != expected_prev:\n            raise ValueError(\"journal MAC chain is broken\")",
        "new": b"        if False:  # MUT-EQ32\n            raise ValueError(\"journal MAC chain is broken\")",
        "test": "QuorumTests::test_journal_mac_chain_rejects_spliced_authenticated_record",
    },
    {
        "id": "EQ33-journal-write-mac-computed",
        "old": b"        record[\"mac\"] = hmac.new(\n            self._mac_key, JOURNAL_RECORD_DOMAIN + encoded_body, hashlib.sha256\n        ).hexdigest()",
        "new": b"        record[\"mac\"] = \"0\" * 64  # MUT-EQ33",
        "test": "QuorumTests::test_journal_mac_chain_detects_tampering_and_wrong_key",
    },
    {
        "id": "EQ35-journal-record-domain-separated",
        "old": b"        expected = hmac.new(\n            self._mac_key, JOURNAL_RECORD_DOMAIN + encoded, hashlib.sha256\n        ).hexdigest()",
        "new": b"        expected = hmac.new(\n            self._mac_key, encoded, hashlib.sha256\n        ).hexdigest()  # MUT-EQ35",
        "test": "QuorumTests::test_journal_mac_chain_detects_tampering_and_wrong_key",
    },
    {
        "id": "EQ36-journal-legacy-prefix-anchor",
        "old": b"        expected_prev = last_mac if last_mac is not None else base",
        "new": b"        expected_prev = last_mac if last_mac is not None else GENESIS_MAC  # MUT-EQ36",
        "test": "QuorumTests::test_journal_legacy_v1_record_loads_but_new_write_is_v2",
    },
    {
        "id": "EQ37-legacy-checkpoint-mac-verified",
        "old": b"            if not hmac.compare_digest(supplied_mac, expected_mac):\n                raise QuorumValidationError(\n                    \"legacy_checkpoint mac does not verify with the journal mac_key\"\n                )",
        "new": b"            if False:  # MUT-EQ37\n                raise QuorumValidationError(\n                    \"legacy_checkpoint mac does not verify with the journal mac_key\"\n                )",
        "test": "QuorumTests::test_journal_legacy_records_are_refused_by_default_and_need_matching_checkpoint",
    },
    {
        "id": "EQ38-journal-empty-breath-list-refused",
        "old": b"        if not breaths:\n            raise ValueError(\"journal record has an empty breath list\")",
        "new": b"        if False:  # MUT-EQ38\n            raise ValueError(\"journal record has an empty breath list\")",
        "test": "QuorumTests::test_journal_legacy_v1_record_loads_but_new_write_is_v2",
    },
    {
        "id": "EQ39-legacy-prefix-anchor-domain",
        "old": b"        return hmac.new(\n            self._mac_key, LEGACY_PREFIX_DOMAIN + encoded, hashlib.sha256\n        ).hexdigest()",
        "new": b"        return hmac.new(\n            self._mac_key, encoded, hashlib.sha256\n        ).hexdigest()  # MUT-EQ39",
        "test": "QuorumTests::test_journal_legacy_v1_record_loads_but_new_write_is_v2",
    },
    {
        "id": "EQ40-legacy-checkpoint-counters-matched-empty-prefix",
        "old": b"        counters == checkpoint.get(\"counters\")\n        and chain == checkpoint.get(\"chain_epoch\")",
        "new": b"        True  # MUT-EQ40: skip legacy checkpoint counters\n        and chain == checkpoint.get(\"chain_epoch\")",
        "test": "QuorumTests::test_journal_legacy_records_are_refused_by_default_and_need_matching_checkpoint",
    },
    {
        "id": "EQ34-journal-legacy-downgrade-refused",
        "old": b"            if last_mac is not None:\n                raise ValueError(\"legacy record after authenticated record\")",
        "new": b"            if False:  # MUT-EQ34\n                raise ValueError(\"legacy record after authenticated record\")",
        "test": "QuorumTests::test_journal_legacy_record_after_authenticated_record_is_refused",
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
    src = "src/era_quorum.py"
    path = ROOT / src
    original = path.read_bytes()
    rc, out = run_pytest()
    control_green = rc == 0 and "failed" not in out.lower()
    print(f"[control] unmutated era_quorum suite rc={rc} green={control_green}")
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
    (ROOT / "era-quorum-mutation-result.json").write_text(
        json.dumps(log, indent=2), encoding="utf-8")
    return 0 if (caught == total and restored and restored_green and control_green) else 1


if __name__ == "__main__":
    sys.exit(main())
