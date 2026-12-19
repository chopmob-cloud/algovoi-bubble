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
             "tests/test_bubble_custody_plugins.py",
             "tests/test_bubble_custody_broker.py"]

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
    {
        "id": "CUST9-plugin-entry-value-attribute-bound",
        "src": "src/bubble_custody_plugins.py",
        "testfile": "tests/test_bubble_custody_plugins.py",
        "old": b"    if not isinstance(target, type) or not isinstance(plugin, target):\n        raise PluginError(\n            \"plugin entry point attribute does not name the loaded plugin class\"\n        )",
        "new": b"    if False:  # MUT-CUST9: accept a mislabelled entry attribute\n        raise PluginError(\n            \"plugin entry point attribute does not name the loaded plugin class\"\n        )",
        "test": "CustodyPluginTests::test_allowlist_requires_distribution_pin_and_checks_version",
    },
    {
        "id": "CUST10-plugin-entry-value-module-bound",
        "src": "src/bubble_custody_plugins.py",
        "testfile": "tests/test_bubble_custody_plugins.py",
        "old": b"    if plugin_module != module_name:\n        raise PluginError(\n            \"plugin entry point module does not match the loaded plugin module\"\n        )",
        "new": b"    if False:  # MUT-CUST10: accept a mislabelled entry module\n        raise PluginError(\n            \"plugin entry point module does not match the loaded plugin module\"\n        )",
        "test": "CustodyPluginTests::test_allowlist_requires_distribution_pin_and_checks_version",
    },
    {
        "id": "CUST11-plugin-normalisation-pep503",
        "src": "src/bubble_custody_plugins.py",
        "testfile": "tests/test_bubble_custody_plugins.py",
        "old": b"    return re.sub(r\"[-_.]+\", \"-\", str(value)).lower()",
        "new": b"    return str(value).lower()  # MUT-CUST11: skip PEP 503 normalisation",
        "test": "CustodyPluginTests::test_allowlist_requires_distribution_pin_and_checks_version",
    },
    {
        "id": "CUST12-broker-sign-response-bound",
        "src": "src/bubble_custody_broker.py",
        "testfile": "tests/test_bubble_custody_broker.py",
        "old": b"        if (response.get(\"key_id\") != key_id\n                or response.get(\"algorithm\") != algorithm\n                or response.get(\"message_sha256\") != hashlib.sha256(raw).hexdigest()):\n            raise BH.HsmError(\"broker sign response does not match the request\")",
        "new": b"        if False:  # MUT-CUST12: accept an unbound broker sign response\n            raise BH.HsmError(\"broker sign response does not match the request\")",
        "test": "CustodyBrokerTests::test_client_refuses_a_sign_response_that_mismatches_the_request",
    },
    {
        "id": "CUST13-broker-public-key-algorithm-bound",
        "src": "src/bubble_custody_broker.py",
        "testfile": "tests/test_bubble_custody_broker.py",
        "old": b"        if response.get(\"algorithm\") != algorithm:\n            raise BH.HsmError(\"broker public_key response algorithm mismatch\")",
        "new": b"        if False:  # MUT-CUST13: accept a mislabelled broker public key\n            raise BH.HsmError(\"broker public_key response algorithm mismatch\")",
        "test": "CustodyBrokerTests::test_client_refuses_a_public_key_response_with_the_wrong_algorithm",
    },
    {
        "id": "CUST14-open-backend-near-match-refused",
        "src": "src/bubble_custody.py",
        "testfile": "tests/test_bubble_custody.py",
        "old": b"            if near in OPTION_NAMES and name not in OPTION_NAMES:",
        "new": b"            if False:  # MUT-CUST14: route near-match names to external plugins",
        "test": "LadderTests::test_unknown_backend_and_option_refused",
    },
    {
        "id": "CUST15-open-probe-positive-verify",
        "src": "src/bubble_custody_plugins.py",
        "testfile": "tests/test_bubble_custody_plugins.py",
        "old": b"            if provider.verify(key_id, probe_message, signature) is not True:",
        "new": b"            if False:  # MUT-CUST15: skip positive open-probe verify",
        "test": "CustodyPluginTests::test_tck_refuses_bad_signature_unstable_capabilities_and_lifecycle_leak",
    },
    {
        "id": "CUST16-tck-positive-verify",
        "src": "src/bubble_custody_plugins.py",
        "testfile": "tests/test_bubble_custody_plugins.py",
        "old": b"                if provider.verify(key_id, message, signature) is not True:",
        "new": b"                if False:  # MUT-CUST16: skip positive TCK verify",
        "test": "CustodyPluginTests::test_tck_refuses_bad_signature_unstable_capabilities_and_lifecycle_leak",
    },
    {
        "id": "CUST17-entry-trace-before-load-fail-closed",
        "src": "src/bubble_custody_plugins.py",
        "testfile": "tests/test_bubble_custody_plugins.py",
        "old": b"    if spec is None or not getattr(spec, \"origin\", None):\n        # Fail closed: a module that cannot be located before load is refused\n        # rather than relying only on the post-load module-file check.\n        raise PluginError(\n            \"entry-point module origin could not be located before load\"\n        )",
        "new": b"    if False:  # MUT-CUST17: skip pre-load entry origin check\n        # Fail closed: a module that cannot be located before load is refused\n        # rather than relying only on the post-load module-file check.\n        raise PluginError(\n            \"entry-point module origin could not be located before load\"\n        )",
        "test": "CustodyPluginTests::test_allowlist_requires_distribution_pin_and_checks_version",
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
