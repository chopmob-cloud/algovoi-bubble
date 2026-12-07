#!/usr/bin/env python3
"""four_testnet_demos.py - one secret, four testnets, four keys, no cross-open.

Run from the repository root:

    python examples/four_testnet_demos.py

It prints the actual value at every step, so you can see the mechanism rather
than a green tick:

  1. the message, the AAD, and the demo secret fingerprint
  2. per chain: the habitat digest, the derived era key, the nonce, the
     ciphertext, and the plaintext that comes back
  3. the real refusals, with both keys side by side and the exception each
     raised: a seal from one chain opened with another chain's key, and a seal
     opened with the next era's key
  4. the full matrix: 4 same-chain opens, 12 cross-chain refusals, 4 wrong-era
     refusals, and 2 controls

Exit code is 0 only if every expected open succeeds and every expected refusal
actually fires. A demo that cannot fail is not a proof.

The demo secret is a published constant, so every key printed below is a demo
key and must never be used for anything real.

The chain bindings were read live on 2026-12-07 and are recorded here, because a
habitat digest is a constant once created:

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
import platform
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


def open_attempt(habitat: bytes, nonce: bytes, ct: bytes,
                 era: int = ERA) -> tuple[bytes | None, str | None]:
    """Open, returning (plaintext, None) or (None, exception name)."""
    try:
        return AESGCM(key_for(habitat, era)).decrypt(nonce, ct, AAD), None
    except InvalidTag:
        return None, "InvalidTag"


def try_open(habitat: bytes, nonce: bytes, ct: bytes,
             era: int = ERA) -> bytes | None:
    """Open, or return None if the AEAD refuses."""
    return open_attempt(habitat, nonce, ct, era)[0]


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
    print(f"python {platform.python_version()}  era={ERA}  suite={SUITE_ID}")
    print(f"message : {MESSAGE.decode()}")
    print(f"aad     : {AAD.decode()}")
    print(f"secret  : sha256={hashlib.sha256(DEMO_SECRET).hexdigest()}")
    print()

    sealed = {}
    for name, h in hab.items():
        k = key_for(h)
        nonce, ct = seal(h, MESSAGE)
        sealed[name] = (nonce, ct)
        back = try_open(h, nonce, ct)
        print(f"--- {name} ---")
        print(f"habitat digest : {h.hex()}")
        print(f"era key        : {k.hex()}")
        print(f"nonce          : {nonce.hex()}")
        print(f"ciphertext     : {ct.hex()}")
        print(f"open           : {'PASS' if back == MESSAGE else 'FAIL'}"
              f" -> {back.decode() if back is not None else None!r}")
        print()

    eth, btc = hab["sepolia"], hab["bitcoin-testnet3"]
    nonce, ct = sealed["sepolia"]
    print("--- refusals, with the actual keys that cause them ---")
    print(f"seal key (sepolia)          : {key_for(eth).hex()}")
    print(f"wrong chain key (bitcoin)   : {key_for(btc).hex()}")
    plain, err = open_attempt(btc, nonce, ct)
    print(f"open the sepolia seal with the bitcoin key: "
          f"{'REFUSED' if plain is None else 'OPENED'}"
          f" ({err or 'no error'}, {0 if plain is None else len(plain)} bytes returned)")
    print(f"wrong era key (era {ERA + 1})     : {key_for(eth, ERA + 1).hex()}")
    plain, err = open_attempt(eth, nonce, ct, era=ERA + 1)
    print(f"open the sepolia seal with the era-{ERA + 1} key: "
          f"{'REFUSED' if plain is None else 'OPENED'}"
          f" ({err or 'no error'}, {0 if plain is None else len(plain)} bytes returned)")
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
