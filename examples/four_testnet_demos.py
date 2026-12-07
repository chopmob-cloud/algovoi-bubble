#!/usr/bin/env python3
"""four_testnet_demos.py — one secret, four testnets, four keys, no cross-open.

Run from the repository root:

    python examples/four_testnet_demos.py

What it does, in about five seconds:

1. One secret, one era (7), one message.
2. For each of four testnets (Sepolia, Bitcoin testnet3, Solana devnet,
   Algorand testnet) it derives an era key bound to that chain's habitat and
   seals the message with AES-256-GCM.
3. It opens each message again on its own chain: 4/4 must succeed.
4. It tries every cross-chain open (4 chains, 3 wrong chains each = 12):
   every one MUST be refused.
5. It tries the wrong era on each chain: 4/4 must be refused.
6. It prints the habitat digest and key fingerprint per chain, so you can see
   four distinct keys come out of the same secret.

Exit code is 0 only if every expected open succeeds and every expected
refusal actually happens. A demo that cannot fail is not a proof.

Chain bindings below were read live on 2026-12-07 and are recorded with their
source, because a habitat digest is a constant once created:

  Sepolia          EIP-155 chain id 11155111 (eth_chainId on
                   ethereum-sepolia-rpc.publicnode.com)
  Bitcoin testnet3 block 0
                   000000000933ea01ad0ee984209779baaec3ced90fa3f408719526f8d77f4943
                   (blockstream.info/testnet/api/block-height/0)
  Solana devnet    EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG
                   (getGenesisHash on api.devnet.solana.com)
  Algorand testnet genesis id testnet-v1.0, genesis hash
                   SGO1GKSzyE7IEPItTxCByw9x8FmnrCDexi9/cOUJOiI=
                   (block header "gh" on testnet-api.algonode.cloud)

No network access is needed at run time: the values above are fixed bindings,
the same way chain_context.py records mainnet ones.
"""

from __future__ import annotations

import base64
import hashlib
import os
import sys
from pathlib import Path

_HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(_HERE.parent / "src"))

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import chain_context as CC
import era_kdf

SUITE_ID = "bubble-hybrid-2026"
ERA = 7
PURPOSE = "era-key"
MESSAGE = b"settle 1 VOI to the agent that proved the work"
AAD = b"bubble-demo-v1"

# A fixed demo secret, so a reader can rerun and compare. It is public and
# must never be used for anything real.
DEMO_SECRET = bytes.fromhex(
    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")

# A fixed ML-KEM ciphertext digest, so the only varying KDF field is the chain.
MLKEM_CT_DIGEST = bytes.fromhex(
    "ce54357091d6e1df68b778b9d7dbcce81866649e25f40720372ab103ad3cf6fa")

_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _b58decode(s: str) -> bytes:
    """Base58 to bytes, leading '1's becoming zero bytes (Bitcoin alphabet)."""
    n = 0
    for c in s:
        n = n * 58 + _B58.index(c)
    body = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    pad = len(s) - len(s.lstrip("1"))
    return b"\x00" * pad + body


def habitats() -> dict[str, bytes]:
    """The four testnet habitats, built through the published factories."""
    return {
        "sepolia": CC.make_habitat_digest_evm(11155111, "sepolia"),
        "bitcoin-testnet3": CC.make_habitat_digest(
            genesis_id="bip122:000000000933ea01ad0ee984209779baaec3ced90fa3f408719526f8d77f4943",
            genesis_hash_b64=base64.b64encode(bytes.fromhex(
                "000000000933ea01ad0ee984209779baaec3ced90fa3f408719526f8d77f4943"
            )).decode(),
        ),
        "solana-devnet": CC.make_habitat_digest(
            genesis_id="solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG",
            genesis_hash_b64=base64.b64encode(
                _b58decode("EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG")
            ).decode(),
        ),
        "algorand-testnet": CC.make_habitat_digest(
            genesis_id="testnet-v1.0",
            genesis_hash_b64="SGO1GKSzyE7IEPItTxCByw9x8FmnrCDexi9/cOUJOiI=",
        ),
    }


def key_for(habitat: bytes, era: int = ERA) -> bytes:
    """The era key for one chain, from the shared demo secret."""
    return era_kdf.derive_era_key(
        DEMO_SECRET, suite_id=SUITE_ID, era=era,
        habitat_digest=habitat,
        mlkem_ct_digest=MLKEM_CT_DIGEST,
        purpose=PURPOSE,
    )


def seal(habitat: bytes, message: bytes, era: int = ERA) -> tuple[bytes, bytes]:
    """Seal one message under a chain's era key. Returns (nonce, ciphertext)."""
    nonce = os.urandom(12)
    ct = AESGCM(key_for(habitat, era)).encrypt(nonce, message, AAD)
    return nonce, ct


def try_open(habitat: bytes, nonce: bytes, ct: bytes, era: int = ERA) -> bytes | None:
    """Open, or return None if the AEAD refuses."""
    try:
        return AESGCM(key_for(habitat, era)).decrypt(nonce, ct, AAD)
    except InvalidTag:
        return None


def check_all() -> list[tuple[str, bool]]:
    """Every expected success and every expected refusal, as (label, passed)."""
    hab = habitats()
    names = list(hab)
    results: list[tuple[str, bool]] = []

    # 1. Same chain, same era: the message comes back.
    sealed = {}
    for name in names:
        nonce, ct = seal(hab[name], MESSAGE)
        sealed[name] = (nonce, ct)
        results.append(
            (f"open on {name}", try_open(hab[name], nonce, ct) == MESSAGE))

    # 2. Cross-chain: every wrong chain MUST be refused.
    for name in names:
        nonce, ct = sealed[name]
        for other in names:
            if other == name:
                continue
            results.append(
                (f"refuse {other} opening a {name} seal",
                 try_open(hab[other], nonce, ct) is None))

    # 3. Wrong era on the same chain MUST be refused.
    for name in names:
        nonce, ct = sealed[name]
        results.append(
            (f"refuse era {ERA + 1} opening a {name} era-{ERA} seal",
             try_open(hab[name], nonce, ct, era=ERA + 1) is None))

    # 4. Control: the refusals above come from the habitat binding, not from a
    #    broken cipher. With the binding removed (both sides use one habitat)
    #    the "wrong chain" open SUCCEEDS, and the keys are visibly equal.
    control_key = key_for(hab["sepolia"])
    results.append(("control: same habitat gives the same key",
                    control_key == key_for(hab["sepolia"])))
    results.append(("control: different habitat gives a different key",
                    control_key != key_for(hab["bitcoin-testnet3"])))
    return results


def main() -> int:
    hab = habitats()
    print("Bubble four-testnet demo: one secret, four chains, four keys")
    print(f"suite={SUITE_ID} era={ERA} purpose={PURPOSE}")
    print(f"secret sha256 = {hashlib.sha256(DEMO_SECRET).hexdigest()[:16]}...")
    print()
    print(f"{'chain':<18}{'habitat digest':<20}{'era key = sha256'}")
    for name, h in hab.items():
        k = key_for(h)
        print(f"{name:<18}{h.hex()[:16] + '...':<20}{hashlib.sha256(k).hexdigest()[:16]}...")
    print()

    results = check_all()
    for label, ok in results:
        print(f"  {'PASS' if ok else 'FAIL'}  {label}")

    passed = sum(1 for _, ok in results if ok)
    total = len(results)
    print()
    print(f"RESULT: {passed}/{total} checks passed")
    if passed != total:
        print("FAIL: a refusal did not happen, or an open did not return the message.")
        return 1
    print("PASS: every seal opened on its own chain, and every wrong chain and "
          "wrong era was refused.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
