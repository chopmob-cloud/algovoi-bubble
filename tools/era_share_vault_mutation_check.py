#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""era_share_vault_mutation_check.py — prove vault and topology guards are load-bearing."""

import json
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
PY = sys.executable
ENV = dict(os.environ, PYTHONPATH=str(ROOT / "src"), PYTHONDONTWRITEBYTECODE="1")
VAULT = "src/era_share_vault.py"
TOPO = "src/era_custody_topology.py"
VAULT_TEST = "tests/test_era_share_vault.py"
TOPO_TEST = "tests/test_era_custody_topology.py"

MUTATIONS = [
    {
        "id": "SV1-drop-suite-from-aad",
        "src": VAULT, "old": b'        "suite": suite,\n',
        "new": b'        "suite": "",  # MUT-SV1\n',
        "test": f"{VAULT_TEST}::ShareVaultTests::test_canonical_aad_changes_for_every_bound_field",
    },
    {
        "id": "SV2-drop-share-index-from-aad",
        "src": VAULT, "old": b'        "share_index": share_index,\n',
        "new": b'        "share_index": 0,  # MUT-SV2\n',
        "test": f"{VAULT_TEST}::ShareVaultTests::test_canonical_aad_changes_for_every_bound_field",
    },
    {
        "id": "SV3-drop-root-commitment-from-aad",
        "src": VAULT, "old": b'        "root_commitment": root_commitment,\n',
        "new": b'        "root_commitment": "",  # MUT-SV3\n',
        "test": f"{VAULT_TEST}::ShareVaultTests::test_canonical_aad_changes_for_every_bound_field",
    },
    {
        "id": "SV4-drop-kdf-from-aad",
        "src": VAULT, "old": b'        "kdf": kdf,\n',
        "new": b'        "kdf": {},  # MUT-SV4\n',
        "test": f"{VAULT_TEST}::ShareVaultTests::test_canonical_aad_changes_for_every_bound_field",
    },
    {
        "id": "SV5-drop-salt-from-aad",
        "src": VAULT, "old": b'        "salt": salt,\n',
        "new": b'        "salt": "",  # MUT-SV5\n',
        "test": f"{VAULT_TEST}::ShareVaultTests::test_canonical_aad_changes_for_every_bound_field",
    },
    {
        "id": "SV6-drop-nonce-from-aad",
        "src": VAULT, "old": b'        "nonce": nonce,\n',
        "new": b'        "nonce": "",  # MUT-SV6\n',
        "test": f"{VAULT_TEST}::ShareVaultTests::test_canonical_aad_changes_for_every_bound_field",
    },
    {
        "id": "SV7-lower-kdf-floor",
        "src": VAULT, "old": b"        if value < KDF_FLOOR[key]:\n",
        "new": b"        if False:  # MUT-SV7\n",
        "test": f"{VAULT_TEST}::ShareVaultTests::test_kdf_floor_and_ceiling_refused_before_derive",
    },
    {
        "id": "SV8-allow-kdf-ceiling-overflow",
        "src": VAULT, "old": b"        if value > KDF_CEILING[key]:\n",
        "new": b"        if False:  # MUT-SV8\n",
        "test": f"{VAULT_TEST}::ShareVaultTests::test_kdf_floor_and_ceiling_refused_before_derive",
    },
    {
        "id": "SV9-accept-version-rollback",
        "src": VAULT,
        "old": b'    if type(envelope.get("version")) is not int or envelope.get("version") != ENVELOPE_VERSION:\n',
        "new": b"    if False:  # MUT-SV9\n",
        "test": f"{VAULT_TEST}::ShareVaultTests::test_float_version_refused",
    },
    {
        "id": "SV10-accept-unknown-envelope-field",
        "src": VAULT, "old": b"    if set(envelope) != _ENVELOPE_FIELDS:\n",
        "new": b"    if not _ENVELOPE_FIELDS.issubset(envelope):  # MUT-SV10\n",
        "test": f"{VAULT_TEST}::ShareVaultTests::test_version_rollback_and_schema_extra_field_refused",
    },
    {
        "id": "SV11-fixed-salt",
        "src": VAULT, "old": b"    salt = secrets.token_bytes(SALT_LEN)\n",
        "new": b'    salt = b"\\x00" * SALT_LEN  # MUT-SV11\n',
        "test": f"{VAULT_TEST}::ShareVaultTests::test_repeated_seals_use_distinct_salt_and_nonce",
    },
    {
        "id": "SV12-skip-topology-before-kdf",
        "src": VAULT,
        "old": b"        checked_custodians = assert_separation(custodians, minimum, k=k)\n",
        "new": b"        checked_custodians = list(custodians)  # MUT-SV12\n",
        "test": f"{VAULT_TEST}::ShareVaultTests::test_checked_reconstruction_refuses_topology_before_any_kdf",
    },
    {
        "id": "SV13-skip-reused-salt-check",
        "src": VAULT,
        "old": b'        if validated["salt"] in seen_salts or validated["nonce"] in seen_nonces:\n',
        "new": b"        if False:  # MUT-SV13\n",
        "test": f"{VAULT_TEST}::ShareVaultTests::test_checked_reconstruction_refuses_reused_salt_and_bad_metadata",
    },
    {
        "id": "SV14-return-leak-on-auth-failure",
        "src": VAULT,
        "old": b'    except InvalidTag as exc:\n        raise ShareVaultError("share envelope authentication failed") from exc\n',
        "new": b'    except InvalidTag as exc:\n        return bytearray(b"leak")  # MUT-SV14\n',
        "test": f"{VAULT_TEST}::ShareVaultTests::test_wrong_passphrase_refused",
    },
    {
        "id": "TL1-skip-effective-threshold-rule",
        "src": TOPO, "old": b"        if effective_threshold(items, k) < k:\n",
        "new": b"        if False:  # MUT-TL1\n",
        "test": f"{TOPO_TEST}::TopologyTests::test_same_domain_across_hosts_counts_as_one_failure_domain",
    },
    {
        "id": "TL2-loopback-alias-not-folded",
        "src": TOPO,
        "old": b'    if address.is_loopback:\n        return "loopback"\n',
        "new": b'    if address.is_loopback:\n        return str(address)  # MUT-TL2\n',
        "test": f"{TOPO_TEST}::TopologyTests::test_loopback_aliases_fold_and_ipv6_is_compressed",
    },
    {
        "id": "TL3-component-union-drops-host",
        "src": TOPO,
        "old": b"                    or custodians[i].host == custodians[j].host):\n",
        "new": b"                    and custodians[i].host == custodians[j].host):  # MUT-TL3\n",
        "test": f"{TOPO_TEST}::TopologyTests::test_same_domain_across_hosts_counts_as_one_failure_domain",
    },
]


def run_pytest(*targets):
    r = subprocess.run([PY, "-m", "pytest", *targets, "-q"], cwd=str(ROOT), env=ENV,
                       capture_output=True, text=True, encoding="utf-8", errors="replace")
    return r.returncode, (r.stdout + r.stderr)


def main():
    files = sorted({m["src"] for m in MUTATIONS})
    originals = {f: (ROOT / f).read_bytes() for f in files}
    rc, out = run_pytest(VAULT_TEST, TOPO_TEST)
    control_green = rc == 0 and "failed" not in out.lower()
    print(f"[control] vault+topology suites rc={rc} green={control_green}")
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
    rc, out = run_pytest(VAULT_TEST, TOPO_TEST)
    restored_green = rc == 0 and "failed" not in out.lower()
    print(f"[restore] byte-identical={restored} green={restored_green}")
    caught = sum(1 for r in results if r["state"] == "CAUGHT")
    total = len(MUTATIONS)
    missed = [r["id"] for r in results if r["state"] != "CAUGHT"]
    print(f"\nSUMMARY: {caught}/{total} caught; missed/unapplied={missed}")
    (ROOT / "era-share-vault-mutation-result.json").write_text(
        json.dumps({"control_green": control_green, "restored_identical": restored,
                    "restored_green": restored_green, "caught": caught,
                    "total": total, "missed": missed, "results": results}, indent=2),
        encoding="utf-8",
    )
    return 0 if caught == total and restored and restored_green and control_green else 1


if __name__ == "__main__":
    sys.exit(main())
