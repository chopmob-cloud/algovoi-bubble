# SPDX-License-Identifier: Apache-2.0
"""Example: HSM-backed ML-DSA-65 and Ed25519 signing keys for Bubble.

Generates an ML-DSA-65 key pair with the PKCS#11 ML-DSA provider
(`bubble_hsm_mldsa.MlDsa65Pkcs11Hsm`) and an Ed25519 key pair with the
standard PKCS#11 provider (`bubble_hsm_pkcs11.Pkcs11Hsm`), then shows the
shared `HsmKey` signing facade.

`BubbleCA.from_private_keys` currently accepts only in-memory `cryptography`
key objects (it checks `isinstance(..., MLDSA65PrivateKey)` and
`isinstance(..., Ed25519PrivateKey)`), so wiring HSM-backed keys into a
BubbleCA is Stage 4 (outside the v1.0.0 scope and adopter-owned, docs/HSM-CUSTODY-DESIGN.md) and
is not shown here.

Prerequisites:
    pip install "algovoi-bubble[hsm]"  # adds python-pkcs11>=0.10.1

Environment:
    export BUBBLE_HSM_PKCS11_MODULE=/usr/lib/softhsm/libsofthsm2.so
    export BUBBLE_HSM_TOKEN_LABEL=my-hsm-token
    export BUBBLE_HSM_USER_PIN=1234
"""

import os

from bubble_hsm import ED25519, ML_DSA_65, HsmKey, KeySpec
from bubble_hsm_mldsa import MlDsa65Pkcs11Hsm
from bubble_hsm_pkcs11 import Pkcs11Hsm

module = os.environ["BUBBLE_HSM_PKCS11_MODULE"]
token_label = os.environ["BUBBLE_HSM_TOKEN_LABEL"]
user_pin = os.environ["BUBBLE_HSM_USER_PIN"]

# An ML-DSA-65 key needs the ML-DSA provider; the Ed25519 key uses the
# standard PKCS#11 provider.
ml_dsa_hsm = MlDsa65Pkcs11Hsm(
    module, token_label=token_label, user_pin=user_pin)
ed25519_hsm = Pkcs11Hsm(
    module, token_label=token_label, user_pin=user_pin)

ml_dsa_info = ml_dsa_hsm.generate_key(KeySpec(ML_DSA_65, "example-mldsa"))
ed25519_info = ed25519_hsm.generate_key(KeySpec(ED25519, "example-ed25519"))

# HsmKey gives both keys the sign/verify facade Bubble's signing helpers use.
ml_dsa_key = HsmKey(ml_dsa_hsm, ml_dsa_info.key_id)
ed25519_key = HsmKey(ed25519_hsm, ed25519_info.key_id)

message = b"example payload"
print("ML-DSA-65 signature bytes:", len(ml_dsa_key.sign(message)))
print("Ed25519 signature bytes:", len(ed25519_key.sign(message)))
print("ML-DSA-65 public key:", ml_dsa_key.public_key_bytes().hex()[:32], "...")

ml_dsa_hsm.destroy_key(ml_dsa_info.key_id)
ed25519_hsm.destroy_key(ed25519_info.key_id)
ml_dsa_hsm.close()
ed25519_hsm.close()

print("HSM keys destroyed. ERA preserved: keys were computable, not stored.")
