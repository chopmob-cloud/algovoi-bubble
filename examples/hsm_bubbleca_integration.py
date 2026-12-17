"""Example: Using HSM-backed keys with BubbleCA.

This demonstrates how to wire HSM keys into the Bubble PKI certificate authority.
No changes to bubble_pki.py are required — HSM keys are interface-compatible
with sign_binding, which BubbleCA uses internally.

Prerequisites:
    pip install algovoi-bubble[hsm]  # adds python-pkcs11>=0.9

Environment:
    export BUBBLE_HSM_PKCS11_MODULE=/usr/lib/softhsm/libsofthsm2.so
    export BUBBLE_HSM_TOKEN_LABEL=my-hsm-token
    export BUBBLE_HSM_USER_PIN=1234
"""

from bubble_hsm_pkcs11 import Pkcs11Hsm
from bubble_hsm import KeySpec, ECDSA_P256_SHA256, ED25519
from bubble_pki import BubbleCA
import os

# Initialize HSM provider
hsm = Pkcs11Hsm(
    os.environ["BUBBLE_HSM_PKCS11_MODULE"],
    token_label=os.environ["BUBBLE_HSM_TOKEN_LABEL"],
    user_pin=os.environ["BUBBLE_HSM_USER_PIN"],
)

# Generate keys in HSM (non-extractable, require login)
ml_dsa_key = hsm.generate_key(KeySpec(ECDSA_P256_SHA256, "ca-ml-dsa"))
ed25519_key = hsm.generate_key(KeySpec(ED25519, "ca-ed25519"))

# Create BubbleCA with HSM keys
# BubbleCA accepts any key object that implements sign_binding interface
ca = BubbleCA.from_private_keys(
    ca_id="example-ca",
    ml_dsa_private_key=ml_dsa_key,
    ed25519_private_key=ed25519_key,
    habitat=b"\x00" * 32,  # 32-byte habitat digest
    sandbox=True,  # Set to False for production (requires transparency backend)
)

# Issue certificates — HSM keys sign transparently
cert = ca.self_sign(era=(0, 1000))
print(f"Issued cert: {cert.subject_id}")
print(f"ML-DSA public key: {cert.signing_key_bytes.hex()[:32]}...")
print(f"Ed25519 public key: {cert.classical_key_bytes.hex()}")

# Clean up HSM keys when done
hsm.destroy_key(ml_dsa_key.key_id)
hsm.destroy_key(ed25519_key.key_id)
hsm.close()

print("HSM keys destroyed. ERA preserved: keys were computable, not stored.")