# SPDX-License-Identifier: Apache-2.0
"""End-to-end SoftHSM demo: generate a P-256 key, sign, verify, destroy.

Usage (Windows, SoftHSM 2.5.0 x64 portable):

    set BUBBLE_HSM_PKCS11_MODULE=C:/path/to/softhsm2-x64.dll
    set BUBBLE_HSM_TOKEN_LABEL=bubble-hsm-test
    set BUBBLE_HSM_USER_PIN=1234
    py -3.12 examples/softhsm_roundtrip.py

The key label is unique per run and is destroyed before exit.
"""

from __future__ import annotations

import os
import sys
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from bubble_hsm import ECDSA_P256_SHA256, KeySpec, verify_with_public_key  # noqa: E402
from bubble_hsm_pkcs11 import Pkcs11Hsm  # noqa: E402


def main() -> int:
    module = os.environ.get("BUBBLE_HSM_PKCS11_MODULE")
    if not module:
        print("set BUBBLE_HSM_PKCS11_MODULE to a PKCS#11 library", file=sys.stderr)
        return 2
    label = f"bubble-hsm-demo-{os.getpid()}-{uuid.uuid4().hex[:8]}"
    with Pkcs11Hsm(
        module,
        token_label=os.environ.get("BUBBLE_HSM_TOKEN_LABEL", "bubble-hsm-test"),
        user_pin=os.environ.get("BUBBLE_HSM_USER_PIN", "1234"),
    ) as hsm:
        print("capabilities:", sorted(hsm.capabilities()))
        info = hsm.generate_key(
            KeySpec(algorithm=ECDSA_P256_SHA256, label=label))
        try:
            message = b"bubble delegates this signature to the HSM"
            signature = hsm.sign(info.key_id, message)
            assert hsm.verify(info.key_id, message, signature)
            assert verify_with_public_key(
                info.algorithm, info.public_key, message, signature)
            assert not hsm.verify(info.key_id, message + b"!", signature)
            print(f"key_id={info.key_id}")
            print(f"public_key ({len(info.public_key)} B): {info.public_key.hex()[:32]}...")
            print(f"signature  ({len(signature)} B DER): {signature.hex()[:32]}...")
            print("roundtrip: PASS")
        finally:
            hsm.destroy_key(label)
            print("key destroyed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
