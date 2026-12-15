#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""gen_pki_demo.py — end-to-end PKI demonstration (sandbox only).

Builds a root CA -> intermediate CA -> leaf certificate entirely in memory,
verifies the chain through verify_chain(), and prints the verified leaf.  No
live keys, no network, no deployment.  Exits non-zero if any check fails.

Run:  PYTHONPATH=src python tools/gen_pki_demo.py
"""

import sys

from cryptography.hazmat.primitives.asymmetric import mlkem, mldsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import chain_context
from bubble_pki import BubbleCA, FixedEpochSource, verify_chain


def _keys():
    ed = Ed25519PrivateKey.generate()
    ml = mldsa.MLDSA65PrivateKey.generate()
    return ed, ml, ml.public_key().public_bytes_raw(), ed.public_key().public_bytes_raw()


def main() -> int:
    hab = chain_context.ALGORAND_MAINNET_HABITAT

    # Root CA: self-signed, sandbox mode (no transparency backend required).
    root_ed, root_ml, root_ml_pub, root_ed_pub = _keys()
    root_ca = BubbleCA("demo-root", root_ml, root_ed, hab, sandbox=True)
    root_cert = root_ca.self_sign((0, 1000))

    # Intermediate CA, issued by the root.
    inter_ed, inter_ml, inter_ml_pub, inter_ed_pub = _keys()
    inter_cert = root_ca.issue("demo-inter", inter_ml_pub, inter_ed_pub, (0, 200),
                               is_ca=True)
    inter_ca = BubbleCA("demo-inter", inter_ml, inter_ed, hab,
                        own_cert=inter_cert, sandbox=True)

    # Leaf cert, issued by the intermediate, carrying an ML-KEM-768 key.
    leaf_ed, leaf_ml, leaf_ml_pub, leaf_ed_pub = _keys()
    kem_pk = mlkem.MLKEM768PrivateKey.generate().public_key().public_bytes_raw()
    leaf_cert = inter_ca.issue("demo-leaf", leaf_ml_pub, leaf_ed_pub, (5, 50),
                               ml_kem_pk=kem_pk)

    result = verify_chain([leaf_cert, inter_cert, root_cert],
                          epoch_source=FixedEpochSource(10),
                          trust_anchors=[root_cert])

    print(f"verified subject_id={result['subject_id']!r}")
    print(f"issuer_id={result['issuer_id']!r} chain_depth={result['chain_depth']}")
    print(f"era={result['era']} habitat={result['habitat'].hex()}")
    print(f"keys: signing={len(result['signing_key_bytes'])}B "
          f"classical={len(result['classical_key_bytes'])}B "
          f"kem={len(result['encapsulation_key_bytes'])}B")
    return 0


if __name__ == "__main__":
    sys.exit(main())
