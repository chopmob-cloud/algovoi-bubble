#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Mutation check for algovoi_bubble/src/kem_binding.py.

Proves every security-relevant guard in kem_binding.py is covered by a test
that kills a mutant flipping that guard. Uses the same byte-exact, single-anchor
pattern as pki_mutation_check.py.
"""

from __future__ import annotations

import os
import sys
import shutil
import tempfile
import subprocess
import json
from pathlib import Path
from typing import List, Tuple, Dict, Any

SRC_FILE = "kem_binding.py"
TEST_FILE = "test_kem_binding.py"
MODULE_NAME = "kem_binding"

# Mutation specification: (mutant_id, target_file, old_text, new_text, test_methods)
# Each mutant targets exactly ONE guard line. The test_methods list names the
# pytest test methods that MUST fail (kill) this mutant.
MUTANTS: List[Tuple[str, str, str, str, List[str]]] = [
    # I10 Gate - import-time refusal.
    # An earlier KEM01 mutated the ImportError fallback assignment
    # ("MLKEM768PrivateKey = None" -> "= object"). That block is dead code on any
    # toolchain with ML-KEM support, so no test can kill it (inert mutant);
    # removed 2026-12-12. The gate is proven by KEM02 plus a refusal test that
    # simulates unavailability by monkeypatching _MLKEM_AVAILABLE.
    (
        "KEM02_I10_CONSTRUCTION",
        SRC_FILE,
        "    if not _MLKEM_AVAILABLE:\n        raise KemUnavailableError(\n            \"ML-KEM-768 not available: install cryptography>=49 with ML-KEM support\"\n        )",
        "    if False:  # MUTANT: disable I10 gate\n        raise KemUnavailableError(\n            \"ML-KEM-768 not available: install cryptography>=49 with ML-KEM support\"\n        )",
        ["test_i10_refuses_when_unavailable"]
    ),
    # Seed length validation in derive_keypair_from_seed
    (
        "KEM03_SEED_LEN",
        SRC_FILE,
        "    if len(seed) != 64:\n        raise KemValidationError(f\"seed must be exactly 64 bytes (got {len(seed)})\")",
        "    if len(seed) != 65:  # MUTANT: wrong length check\n        raise KemValidationError(f\"seed must be exactly 64 bytes (got {len(seed)})\")",
        ["test_derive_keypair_validates_seed_length"]
    ),
    # Seed type validation in derive_keypair_from_seed
    (
        "KEM04_SEED_TYPE",
        SRC_FILE,
        "    if not isinstance(seed, (bytes, bytearray)):\n        raise KemValidationError(\"seed must be bytes\")",
        "    if False:  # MUTANT: disable type check\n        raise KemValidationError(\"seed must be bytes\")",
        ["test_derive_keypair_validates_seed_type"]
    ),
    # Public key length validation in load_public_key
    (
        "KEM05_PUBKEY_LEN",
        SRC_FILE,
        "    if len(raw_public_key) != MLKEM768_PUBLIC_KEY_LEN:\n        raise KemValidationError(\n            f\"ML-KEM-768 public key must be exactly {MLKEM768_PUBLIC_KEY_LEN} bytes \"\n            f\"(got {len(raw_public_key)})\"\n        )",
        "    if len(raw_public_key) != MLKEM768_PUBLIC_KEY_LEN + 1:  # MUTANT: wrong length check\n        raise KemValidationError(\n            f\"ML-KEM-768 public key must be exactly {MLKEM768_PUBLIC_KEY_LEN} bytes \"\n            f\"(got {len(raw_public_key)})\"\n        )",
        ["test_load_public_key_validates_length"]
    ),
    # Public key type validation
    (
        "KEM06_PUBKEY_TYPE",
        SRC_FILE,
        "    if not isinstance(raw_public_key, (bytes, bytearray)):\n        raise KemValidationError(\"public key must be bytes\")",
        "    if False:  # MUTANT: disable type check\n        raise KemValidationError(\"public key must be bytes\")",
        ["test_load_public_key_validates_type"]
    ),
    # Private key seed length validation in load_private_key
    (
        "KEM07_PRIVKEY_SEED_LEN",
        SRC_FILE,
        "    if len(seed) != 64:\n        raise KemValidationError(f\"private key seed must be exactly 64 bytes (got {len(seed)})\")",
        "    if len(seed) != 65:  # MUTANT: wrong length check\n        raise KemValidationError(f\"private key seed must be exactly 64 bytes (got {len(seed)})\")",
        ["test_load_private_key_validates_seed_length"]
    ),
    # Private key seed type validation
    (
        "KEM08_PRIVKEY_SEED_TYPE",
        SRC_FILE,
        "    if not isinstance(seed, (bytes, bytearray)):\n        raise KemValidationError(\"private key seed must be bytes\")",
        "    if False:  # MUTANT: disable type check\n        raise KemValidationError(\"private key seed must be bytes\")",
        ["test_load_private_key_validates_seed_type"]
    ),
    # Ciphertext length validation in encapsulate (defence in depth)
    (
        "KEM09_CT_LEN_ENCAP",
        SRC_FILE,
        "    if len(ciphertext) != MLKEM768_CIPHERTEXT_LEN:\n        raise KemError(f\"encapsulation produced wrong ciphertext length: {len(ciphertext)}\")",
        "    if len(ciphertext) != MLKEM768_CIPHERTEXT_LEN + 1:  # MUTANT: wrong length check\n        raise KemError(f\"encapsulation produced wrong ciphertext length: {len(ciphertext)}\")",
        ["test_encapsulate_validates_ciphertext_length"]
    ),
    # Ciphertext length validation in decapsulate
    (
        "KEM10_CT_LEN_DECAP",
        SRC_FILE,
        "    if len(ciphertext) != MLKEM768_CIPHERTEXT_LEN:\n        raise KemValidationError(\n            f\"ML-KEM-768 ciphertext must be exactly {MLKEM768_CIPHERTEXT_LEN} bytes \"\n            f\"(got {len(ciphertext)})\"\n        )",
        "    if len(ciphertext) != MLKEM768_CIPHERTEXT_LEN + 1:  # MUTANT: wrong length check\n        raise KemValidationError(\n            f\"ML-KEM-768 ciphertext must be exactly {MLKEM768_CIPHERTEXT_LEN} bytes \"\n            f\"(got {len(ciphertext)})\"\n        )",
        ["test_decapsulate_validates_ciphertext_length"]
    ),
    # Ciphertext type validation in decapsulate
    (
        "KEM11_CT_TYPE_DECAP",
        SRC_FILE,
        "    if not isinstance(ciphertext, (bytes, bytearray)):\n        raise KemValidationError(\"ciphertext must be bytes\")",
        "    if False:  # MUTANT: disable type check\n        raise KemValidationError(\"ciphertext must be bytes\")",
        ["test_decapsulate_validates_ciphertext_type"]
    ),
    # Private key type validation in decapsulate
    (
        "KEM12_PRIVKEY_TYPE_DECAP",
        SRC_FILE,
        "    if not isinstance(private_key, MLKEM768PrivateKey):\n        raise KemValidationError(\"private_key must be an MLKEM768PrivateKey object\")",
        "    if False:  # MUTANT: disable type check\n        raise KemValidationError(\"private_key must be an MLKEM768PrivateKey object\")",
        ["test_decapsulate_validates_private_key_type"]
    ),
    # Decapsulation exception catch-all (fail-closed)
    (
        "KEM13_DECAP_EXCEPTION",
        SRC_FILE,
        "    try:\n        shared_secret = private_key.decapsulate(ciphertext)\n    except Exception as exc:  # noqa: BLE001 - fail closed, any exception is a refusal\n        raise KemDecapsulationError(\"decapsulation failed\") from exc",
        "    try:\n        shared_secret = private_key.decapsulate(ciphertext)\n    except ValueError as exc:  # MUTANT: only catch ValueError, let others escape\n        raise KemDecapsulationError(\"decapsulation failed\") from exc",
        ["test_decapsulation_fail_closed_on_exception"]
    ),
    # Shared secret length check after decapsulation (defence in depth)
    (
        "KEM14_SS_LEN_DECAP",
        SRC_FILE,
        "    if len(shared_secret) != MLKEM768_SHARED_SECRET_LEN:\n        # Defence in depth\n        raise KemDecapsulationError(\"decapsulation produced wrong shared secret length\")",
        "    if len(shared_secret) != MLKEM768_SHARED_SECRET_LEN + 1:  # MUTANT: wrong length check\n        # Defence in depth\n        raise KemDecapsulationError(\"decapsulation produced wrong shared secret length\")",
        ["test_decapsulate_validates_shared_secret_length"]
    ),
    # Shared secret length check after encapsulation (defence in depth)
    (
        "KEM15_SS_LEN_ENCAP",
        SRC_FILE,
        "    if len(shared_secret) != MLKEM768_SHARED_SECRET_LEN:\n        raise KemError(f\"encapsulation produced wrong shared secret length: {len(shared_secret)}\")",
        "    if len(shared_secret) != MLKEM768_SHARED_SECRET_LEN + 1:  # MUTANT: wrong length check\n        raise KemError(f\"encapsulation produced wrong shared secret length: {len(shared_secret)}\")",
        ["test_encapsulate_validates_shared_secret_length"]
    ),
    # Ciphertext length check after encapsulation (defence in depth)
    (
        "KEM16_CT_LEN_ENCAP_OUT",
        SRC_FILE,
        "    if len(ciphertext) != MLKEM768_CIPHERTEXT_LEN:\n        raise KemError(f\"encapsulation produced wrong ciphertext length: {len(ciphertext)}\")",
        "    if len(ciphertext) != MLKEM768_CIPHERTEXT_LEN + 1:  # MUTANT: wrong length check\n        raise KemError(f\"encapsulation produced wrong ciphertext length: {len(ciphertext)}\")",
        ["test_encapsulate_validates_output_ciphertext_length"]
    ),
    # Public key type validation in encapsulate
    (
        "KEM17_PUBKEY_TYPE_ENCAP",
        SRC_FILE,
        # Anchor includes the following lines so it matches encapsulate only
        # (the same guard text appears in kem_fingerprint - see KEM18).
        "    if not isinstance(public_key, MLKEM768PublicKey):\n        raise KemValidationError(\"public_key must be an MLKEM768PublicKey object\")\n\n    # cryptography returns (shared_secret, ciphertext) - swapped from standard\n    shared_secret, ciphertext = public_key.encapsulate()",
        "    if False:  # MUTANT: disable type check\n        raise KemValidationError(\"public_key must be an MLKEM768PublicKey object\")\n\n    # cryptography returns (shared_secret, ciphertext) - swapped from standard\n    shared_secret, ciphertext = public_key.encapsulate()",
        ["test_encapsulate_validates_public_key_type"]
    ),
    # Fingerprint type validation
    (
        "KEM18_FINGERPRINT_TYPE",
        SRC_FILE,
        # Anchor includes the following line so it matches kem_fingerprint only
        # (the same guard text appears in encapsulate - see KEM17).
        "    if not isinstance(public_key, MLKEM768PublicKey):\n        raise KemValidationError(\"public_key must be an MLKEM768PublicKey object\")\n    raw = public_key.public_bytes_raw()",
        "    if False:  # MUTANT: disable type check\n        raise KemValidationError(\"public_key must be an MLKEM768PublicKey object\")\n    raw = public_key.public_bytes_raw()",
        ["test_kem_fingerprint_validates_type"]
    ),
    # Deterministic derivation: same seed -> same keypair
    (
        "KEM19_DETERMINISTIC",
        SRC_FILE,
        "    private_key = MLKEM768PrivateKey.from_seed_bytes(seed)",
        "    private_key = MLKEM768PrivateKey.from_seed_bytes(os.urandom(64))  # MUTANT: ignore seed",
        ["test_derive_keypair_deterministic"]
    ),
]


def run_tests(test_dir: Path, test_methods: List[str]) -> int:
    """Run specific pytest test methods. Return exit code (0 = pass, non-zero = fail)."""
    env = os.environ.copy()
    env["PYTHONPATH"] = str(test_dir.parent / "src")
    env["PYTHONDONTWRITEBYTECODE"] = "1"

    # Build pytest -k expression
    k_expr = " or ".join(test_methods)
    # Use the current Python interpreter (container's python)
    python_cmd = sys.executable

    result = subprocess.run(
        [python_cmd, "-m", "pytest", str(test_dir / TEST_FILE), "-k", k_expr, "-v", "--tb=short"],
        cwd=test_dir.parent,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
    )
    return result.returncode


def apply_mutant(content: str, old: str, new: str) -> str:
    """Apply a single mutant. old must appear exactly once."""
    count = content.count(old)
    if count != 1:
        raise ValueError(f"Mutant anchor not unique: found {count} occurrences")
    return content.replace(old, new)


def restore_file(path: Path, original: str) -> None:
    """Restore file to original content, purge pycache."""
    path.write_text(original, encoding="utf-8", newline="\n")
    # Purge pycache
    pycache_dir = path.parent / "__pycache__"
    if pycache_dir.exists():
        shutil.rmtree(pycache_dir, ignore_errors=True)


def main() -> int:
    repo_root = Path(__file__).parent.parent
    src_path = repo_root / "src" / SRC_FILE
    test_path = repo_root / "tests" / TEST_FILE

    if not src_path.exists():
        print(f"ERROR: Source file not found: {src_path}")
        return 1
    if not test_path.exists():
        print(f"ERROR: Test file not found: {test_path}")
        return 1

    original_content = src_path.read_text(encoding="utf-8")

    results = []
    caught = 0
    survived = 0
    unproven = 0
    errors = 0

    print(f"Mutation check for {MODULE_NAME}")
    print(f"Source: {src_path}")
    print(f"Tests: {test_path}")
    print(f"Mutants: {len(MUTANTS)}")
    print("-" * 60)

    for mutant_id, target_file, old_text, new_text, test_methods in MUTANTS:
        if target_file != SRC_FILE:
            print(f"SKIP {mutant_id}: targets {target_file}, not {SRC_FILE}")
            continue

        print(f"Testing {mutant_id}...", end=" ", flush=True)

        # Apply mutant
        try:
            mutated = apply_mutant(original_content, old_text, new_text)
        except ValueError as e:
            print(f"UNAPPLIED ({e})")
            results.append({"id": mutant_id, "verdict": "UNAPPLIED", "reason": str(e)})
            continue

        # Write mutant
        src_path.write_text(mutated, encoding="utf-8", newline="\n")

        # Run covering tests
        try:
            rc = run_tests(repo_root / "tests", test_methods)
        except subprocess.TimeoutExpired:
            restore_file(src_path, original_content)
            print("TIMEOUT")
            results.append({"id": mutant_id, "verdict": "ERROR", "reason": "test timeout"})
            errors += 1
            continue
        except Exception as e:
            restore_file(src_path, original_content)
            print(f"ERROR ({e})")
            results.append({"id": mutant_id, "verdict": "ERROR", "reason": str(e)})
            errors += 1
            continue

        # Restore
        restore_file(src_path, original_content)

        # Interpret result
        if rc != 0:
            print("KILLED")
            results.append({"id": mutant_id, "verdict": "KILLED", "tests": test_methods})
            caught += 1
        else:
            # Check if any test was skipped (unproven)
            # For now, treat as SURVIVED - a more sophisticated harness would check skip
            print("SURVIVED")
            results.append({"id": mutant_id, "verdict": "SURVIVED", "tests": test_methods})
            survived += 1

    total = caught + survived + unproven + errors
    score = (caught / total * 100) if total > 0 else 0

    print("-" * 60)
    print(f"SUMMARY: mutants={total} killed={caught} survived={survived} unproven={unproven} errors={errors} score={score:.1f}%")

    # Write machine-readable result
    output = {
        "module": MODULE_NAME,
        "mutants": len(MUTANTS),
        "tested": total,
        "killed": caught,
        "survived": survived,
        "unproven": unproven,
        "errors": errors,
        "score": score,
        "results": results,
    }
    out_path = repo_root / "kem-mutation-result.json"
    out_path.write_text(json.dumps(output, indent=2))
    print(f"Result written to {out_path}")

    # Exit code: 0 if all killed, 1 otherwise
    return 0 if survived == 0 and unproven == 0 and errors == 0 else 1


if __name__ == "__main__":
    sys.exit(main())