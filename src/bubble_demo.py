# SPDX-License-Identifier: Apache-2.0
"""bubble_demo.py — one secret, four testnets, five mainnet chains, all 116 habitats.

The demo is the executable proof. It seals one message under era keys bound
to chain habitats and prints, at every step, the mechanism that produced the
result: the habitat digest, the era key, the nonce, the ciphertext, and the
recovered plaintext. Refusals are printed with both keys side by side and
the exception each raised — a seal from one chain opened with another chain's
key, and a seal opened with the next era's key.

Acts:
  1-4  four testnets (Sepolia, Bitcoin testnet3, Solana devnet, Algorand
       testnet): same-chain open, cross-chain refusals, wrong-era refusals,
       two controls. 22 checks.
  5    mainnet alignment: the top-five DeFiLlama TVL chains (read from the
       shipped table, never re-typed), sealed through the same mechanism.
       5 opens, 20 cross-chain refusals, 5 wrong-era refusals, 2 controls.
  6    full sweep: every bound chain in the shipped table, one at a time —
       each chain gets its own line (open, era+1 refusal, three foreign
       refusals), plus aggregates: the full 116x115 cross matrix, distinct
       keys/habitats, provenance completeness, and coverage of the table.

Exit code is 0 only if every check passes. A demo that cannot fail is not
a proof, so tests/test_demo_mainnet_sweep.py forces habitat collisions and
a dropped chain and requires check_all() to go red.
"""

from __future__ import annotations

import base64
import hashlib
import os
import platform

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


def mainnet_habitats() -> dict[str, bytes]:
    """The top-five DeFiLlama TVL chains, read from the shipped table.

    Never re-typed here: the names come from CC.TVL_TOP_50_KEYS and the
    digests from CC.ALL_HABITATS, so the demo cannot drift from the table
    that docs/CHAIN-COVERAGE.md is generated from.
    """
    top5 = list(CC.TVL_TOP_50_KEYS[:5])
    return {name: CC.ALL_HABITATS[name] for name in top5}


def sweep_habitats() -> dict[str, bytes]:
    """Every bound chain in the shipped table, TVL rank order first.

    TVL_TOP_50_KEYS order for the top 50, then the remaining bound chains
    alphabetically. Coverage of the table is itself a check (see check_all).
    """
    order = [n for n in CC.TVL_TOP_50_KEYS if n in CC.ALL_HABITATS]
    order += sorted(n for n in CC.ALL_HABITATS if n not in CC.TVL_TOP_50_KEYS)
    return {name: CC.ALL_HABITATS[name] for name in order}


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
    """Every expected success and every expected refusal, as (label, passed).

    174 checks: 22 testnet, 32 mainnet top-five, 120 full-sweep.
    """
    hab = habitats()
    names = list(hab)
    results: list[tuple[str, bool]] = []

    # Act 1-4: testnets. Same chain, same era: the message comes back.
    sealed = {}
    for name in names:
        nonce, ct = seal(hab[name], MESSAGE)
        sealed[name] = (nonce, ct)
        results.append(
            (f"open on {name}", try_open(hab[name], nonce, ct) == MESSAGE))

    # Cross-chain: every wrong chain MUST be refused.
    for name in names:
        nonce, ct = sealed[name]
        for other in names:
            if other == name:
                continue
            results.append(
                (f"refuse {other} opening a {name} seal",
                 try_open(hab[other], nonce, ct) is None))

    # Wrong era on the same chain MUST be refused.
    for name in names:
        nonce, ct = sealed[name]
        results.append(
            (f"refuse era {ERA + 1} opening a {name} era-{ERA} seal",
             try_open(hab[name], nonce, ct, era=ERA + 1) is None))

    # Controls: the refusals above come from the habitat binding, not from a
    # broken cipher. With the binding removed (both sides use one habitat)
    # the "wrong chain" open SUCCEEDS, and the keys are visibly equal.
    control_key = key_for(hab["sepolia"])
    results.append(("control: same habitat gives the same key",
                    control_key == key_for(hab["sepolia"])))
    results.append(("control: different habitat gives a different key",
                    control_key != key_for(hab["bitcoin-testnet3"])))

    # Act 5: mainnet alignment — top-five DeFiLlama TVL chains from the
    # shipped table, sealed through the same mechanism.
    mhab = mainnet_habitats()
    mnames = list(mhab)
    msealed = {}
    for name in mnames:
        nonce, ct = seal(mhab[name], MESSAGE)
        msealed[name] = (nonce, ct)
        results.append(
            (f"mainnet open on {name}",
             try_open(mhab[name], nonce, ct) == MESSAGE))
    for name in mnames:
        nonce, ct = msealed[name]
        for other in mnames:
            if other == name:
                continue
            results.append(
                (f"mainnet refuse {other} opening a {name} seal",
                 try_open(mhab[other], nonce, ct) is None))
    for name in mnames:
        nonce, ct = msealed[name]
        results.append(
            (f"mainnet refuse era {ERA + 1} opening a {name} era-{ERA} seal",
             try_open(mhab[name], nonce, ct, era=ERA + 1) is None))
    mkeys = {name: key_for(h) for name, h in mhab.items()}
    tkeys = {key_for(h) for h in hab.values()}
    results.append(("control: mainnet keys differ from testnet keys",
                    not (set(mkeys.values()) & tkeys)))
    results.append(("control: five mainnet chains give five distinct keys",
                    len(set(mkeys.values())) == len(mnames)))

    # Act 6: full sweep — every bound chain, one at a time.
    shab = sweep_habitats()
    skeys = {name: key_for(h) for name, h in shab.items()}
    sciphers = {name: AESGCM(k) for name, k in skeys.items()}
    snext = {name: AESGCM(key_for(h, ERA + 1)) for name, h in shab.items()}
    results.append(("sweep covers every bound chain in the shipped table",
                    set(shab) == set(CC.ALL_HABITATS)))
    snonce: dict[str, bytes] = {}
    sct: dict[str, bytes] = {}
    names6 = list(shab)
    for i, name in enumerate(names6):
        try:
            nonce = os.urandom(12)
            ct = sciphers[name].encrypt(nonce, MESSAGE, AAD)
            snonce[name], sct[name] = nonce, ct
            parts: list[str] = []
            if sciphers[name].decrypt(nonce, ct, AAD) != MESSAGE:
                parts.append("open FAILED")
            try:
                snext[name].decrypt(nonce, ct, AAD)
                parts.append("era+1 OPENED")
            except InvalidTag:
                pass
            for k in (1, 2, 3):
                other = names6[(i + k) % len(names6)]
                try:
                    sciphers[other].decrypt(nonce, ct, AAD)
                    parts.append(f"{other} OPENED")
                except InvalidTag:
                    pass
            results.append(
                (f"sweep {name}: open, era+1 refused, 3 foreign refused"
                 if not parts else f"sweep {name}: {'; '.join(parts)}",
                 not parts))
        except Exception as e:  # a broken habitat must fail the chain's check
            results.append((f"sweep {name}: ERROR {type(e).__name__}: {e}", False))

    # Aggregates.
    refused = 0
    attempts = 0
    for i, ni in enumerate(names6):
        nonce, ct = snonce[ni], sct[ni]
        for j, nj in enumerate(names6):
            if i == j:
                continue
            attempts += 1
            try:
                sciphers[nj].decrypt(nonce, ct, AAD)
            except InvalidTag:
                refused += 1
    results.append((f"sweep aggregate: {refused}/{attempts} foreign opens refused",
                    refused == attempts == len(names6) * (len(names6) - 1)))
    results.append((f"sweep aggregate: {len(names6)} distinct habitats and "
                    f"{len(names6)} distinct era keys",
                    len(set(shab.values())) == len(names6) == len(set(skeys.values()))))
    results.append(("sweep aggregate: every chain has habitat provenance",
                    all(name in CC.HABITAT_PROVENANCE
                        and CC.HABITAT_PROVENANCE[name].get("kind")
                        and CC.HABITAT_PROVENANCE[name].get("detail")
                        for name in names6)))
    return results


def main() -> int:
    hab = habitats()
    print("Bubble demo: one secret, four testnets, five mainnet chains, "
          "all 116 bound habitats")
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

    mhab = mainnet_habitats()
    print("--- mainnet alignment: top-five DeFiLlama TVL chains, shipped table ---")
    for name, h in mhab.items():
        prov = CC.HABITAT_PROVENANCE.get(name, {})
        k = key_for(h)
        nonce, ct = seal(h, MESSAGE)
        back = try_open(h, nonce, ct)
        print(f"--- {name} ---")
        print(f"provenance     : {prov.get('kind', '?')} — {prov.get('detail', '?')}")
        print(f"habitat digest : {h.hex()}")
        print(f"era key        : {k.hex()}")
        print(f"open           : {'PASS' if back == MESSAGE else 'FAIL'}")
    print()
    first, second = mnames_pair(mhab)
    nonce, ct = seal(mhab[first], MESSAGE)
    print(f"seal key ({first})            : {key_for(mhab[first]).hex()}")
    print(f"wrong chain key ({second}) : {key_for(mhab[second]).hex()}")
    plain, err = open_attempt(mhab[second], nonce, ct)
    print(f"open the {first} seal with the {second} key: "
          f"{'REFUSED' if plain is None else 'OPENED'}"
          f" ({err or 'no error'})")
    print(f"open the {first} seal with the era-{ERA + 1} key: "
          f"{'REFUSED' if (try_open(mhab[first], nonce, ct, era=ERA + 1) is None) else 'OPENED'}")
    print()

    print("--- full sweep: every bound chain, one at a time ---")
    shab = sweep_habitats()
    for i, (name, h) in enumerate(shab.items()):
        k = key_for(h)
        back = try_open(h, *seal(h, MESSAGE))
        prov = CC.HABITAT_PROVENANCE.get(name, {})
        print(f"  {i + 1:2d}/116 {name:<14} {prov.get('kind', '?'):<16} "
              f"habitat {h.hex()[:16]}… key {k.hex()[:16]}… "
              f"open {'PASS' if back == MESSAGE else 'FAIL'}")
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
    print("PASS: every seal opened on its own chain, and every wrong chain "
          "and wrong era was refused — four testnets, five mainnet chains and "
          f"all {len(shab)} bound habitats.")
    return 0


def mnames_pair(mhab: dict[str, bytes]) -> tuple[str, str]:
    """The first two mainnet chain names, for the refusal display."""
    names = list(mhab)
    return names[0], names[1]


if __name__ == "__main__":
    raise SystemExit(main())