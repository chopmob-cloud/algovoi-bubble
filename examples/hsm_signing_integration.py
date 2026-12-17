# SPDX-License-Identifier: Apache-2.0
"""hsm_signing_integration.py — Example: HSM-backed keys in Bubble signing.

Demonstrates that HSM keys (via bubble_hsm) work seamlessly with Bubble's
sign_binding module. The interface is compatible: both in-memory cryptography
keys and HSM keys expose .sign(message) and .public_key() with .verify() and
.public_bytes_raw() methods.

Requirements:
- SoftHSM or compatible PKCS#11 token
- Environment variables: BUBBLE_HSM_PKCS11_MODULE, BUBBLE_HSM_TOKEN_LABEL,
  BUBBLE_HSM_USER_PIN

Usage:
    export BUBBLE_HSM_PKCS11_MODULE=/path/to/softhsm2-x64.dll
    export BUBBLE_HSM_TOKEN_LABEL=my-token
    export BUBBLE_HSM_USER_PIN=1234
    python hsm_signing_integration.py
"""

from bubble_hsm import HsmProvider, KeySpec, ALG_ECDSA_P256, ALG_ED25519
from sign_binding import bundle_for, SignatureBundle, context_string
import os


def main():
    # Create HSM provider from environment
    hsm = HsmProvider.from_env()
    
    print("HSM capabilities:", hsm.capabilities())
    
    # Generate HSM-backed keys
    with hsm.generate(KeySpec(ALG_ECDSA_P256, "classical-hsm-key")) as classical_key:
        with hsm.generate(KeySpec(ALG_ED25519, "pqc-hsm-key")) as pqc_key:
            print(f"Generated classical key: {classical_key.key_id}")
            print(f"Generated PQC key: {pqc_key.key_id}")
            
            # Use HSM keys with sign_binding — no changes needed!
            payload = b"test payload for HSM signing"
            bundle = bundle_for(
                classical_key=classical_key,
                pqc_key=pqc_key,
                suite_id="hsm-demo",
                era=0,
                payload=payload,
            )
            
            print(f"Created signature bundle: {bundle.classical_sig.hex()[:32]}...")
            
            # Verify the signature
            verified = bundle.verify(
                classical_public_key=classical_key.public_key(),
                pqc_public_key=pqc_key.public_key(),
                suite_id="hsm-demo",
                era=0,
                payload=payload,
            )
            
            print(f"Signature verified: {verified}")
            
            if verified:
                print("✓ HSM integration successful!")
            else:
                print("✗ HSM integration failed!")
                return 1
    
    return 0


if __name__ == "__main__":
    exit(main())