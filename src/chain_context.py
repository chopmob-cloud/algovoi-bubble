# SPDX-License-Identifier: Apache-2.0
"""chain_context.py -- Bubble framework chain context for all supported chains.

Provides habitat digest construction so era keys derived on one chain are
cryptographically distinct from those derived on any other, even when the
same secret material is used.  Pass the habitat_digest to era_kdf.derive_era_key()
as the chain-binding field.

Three factory functions:
  make_habitat_digest()     -- AVM and non-EVM chains with known genesis
  make_habitat_digest_evm() -- EVM chains: binds to EIP-155 chain_id + name
  make_habitat_digest_named() -- non-EVM chains where only a network name/id is
                                  verifiable (deterministic from name alone)

Coverage: 116 habitats.  The 50 chains in the DeFiLlama DeFi TVL top 50 read
2026-12-06 (``TVL_TOP_50``), plus 66 retained habitats: VOI, the Bitcoin-family
UTXO chains, Polkadot and Kusama, three Cosmos chains, and 19 smaller EVM
networks (``EXTRA_HABITATS``).

Verification status per chain is documented inline.
Genesis values and chain IDs verified 2026-12-06 unless noted.

Re-verify AVM/VOI at any time:
  curl -s https://mainnet-api.algonode.cloud/v2/transactions/params \\
    | python3 -c "import sys,json; d=json.load(sys.stdin); print(d['genesis-id'], d['genesis-hash'])"
  curl -s https://mainnet-api.voi.nodely.dev/v2/transactions/params \\
    | python3 -c "import sys,json; d=json.load(sys.stdin); print(d['genesis-id'], d['genesis-hash'])"
"""

import base64
import hashlib

# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _b64_from_hex(*parts: str) -> str:
    b = b"".join(bytes.fromhex(p.lstrip("0x")) for p in parts)
    if len(b) != 32:
        raise ValueError(f"expected 32 bytes, got {len(b)}")
    return base64.b64encode(b).decode()


def _b64_from_parts(*parts) -> str:
    b = b""
    for p in parts:
        b += p if isinstance(p, (bytes, bytearray)) else bytes.fromhex(p.lstrip("0x"))
    if len(b) != 32:
        raise ValueError(f"expected 32 bytes, got {len(b)}")
    return base64.b64encode(b).decode()


def _b58d32(s: str) -> bytes:
    ALPHA = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    n = 0
    for c in s.encode():
        n = n * 58 + ALPHA.index(c)
    return n.to_bytes(32, "big")


# ---------------------------------------------------------------------------
# AVM chain constants  (Algorand Virtual Machine: Algorand, VOI)
# Verified live 2026-12-06 via public algod /v2/transactions/params
# ---------------------------------------------------------------------------

ALGORAND_MAINNET = {
    "genesis_id":   "mainnet-v1.0",
    "genesis_hash": "wGHE2Pwdvd7S12BL5FaOP20EGYesN73ktiC1qzkkit8=",
}

VOI_MAINNET = {
    "genesis_id":   "voimain-v1.0",
    "genesis_hash": "r20fSQI8gWe/kFZziNonSPCXLwcQmH/nxROvnnueWOk=",
}

# ---------------------------------------------------------------------------
# EVM chain constants  (habitat uses make_habitat_digest_evm(chain_id, name))
# Binding is the EIP-155 chain_id, which is what the digest commits to; the
# genesis hash is documentary only and is absent (None) where it was not
# fetched.  chain_id provenance is recorded per entry in HABITAT_PROVENANCE
# under "chain_id_provenance": "rpc" (confirmed by calling eth_chainId on a
# public mainnet RPC), "chainlist" (ChainList id, no public RPC answered), or
# "snapshot" (taken from the DeFiLlama snapshot, not RPC-probed). The
# 2026-12-08 expansion entries are snapshot-sourced; the source of every
# probed entry is recorded beside it in the comment.
# ---------------------------------------------------------------------------

ETHEREUM_MAINNET = {"chain_id": 1, "name": "ethereum",
    "genesis_hash_hex": "d4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3"}
ARC_MAINNET = {"chain_id": 5042, "name": "arc"}

_EVM_CHAINS: dict = {
    "somnia": (50321, None),  # added 2026-12-08, expansion unit 34
    "gatelayer": (10088, None),  # added 2026-12-08, expansion unit 32
    "movement": (3073, None),  # added 2026-12-08, expansion unit 30
    "bob": (60808, None),  # added 2026-12-08, expansion unit 28
    "kub": (96, None),  # added 2026-12-08, expansion unit 26
    "fluent": (25363, None),  # added 2026-12-08, expansion unit 20
    "citrea": (4114, None),  # added 2026-12-08, expansion unit 18
    "elysium": (99901, None),  # expansion unit 8; rebound named->eip155 2026-12-08 per owner decision; chain_id from DeFiLlama snapshot, not RPC-probed
    "ronin": (2020, None),  # added 2026-12-08, expansion unit 17
    "flow": (747, None),  # added 2026-12-08, expansion unit 16
    "megaeth": (4326, None),  # added 2026-12-08, expansion unit 15
    "soneium": (1868, None),  # added 2026-12-08, expansion unit 14
    "reya": (1729, None),  # added 2026-12-08, expansion unit 12
    "sonic": (146, None),  # added 2026-12-08, expansion unit 11
    "immutable": (13371, None),  # added 2026-12-08, expansion unit 10
    "fraxtal": (252, None),  # added 2026-12-08, expansion unit 5
    "etherlink": (42793, None),  # added 2026-12-08, expansion unit 4
    "unichain": (130, None),  # added 2026-12-08, expansion unit 2
    "ethereum":     (1,            "d4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3"),
    "bnb":          (56,           "0d21840abff46b96c84b2ac9e10e4f5cdaeb5693cb665db62a2f3b02d2d57b5b"),
    "polygon":      (137,          "a9c28ce2141b56c474f1dc504bee9b01eb1bd7d1a507580d5519d4437a97de1b"),
    "avalanche":    (43114,        "31ced5b9beb7f8782b014660da0cb18cc409f121f408186886e1ca3e8eeca96b"),
    "arbitrum":     (42161,        "7ee576b35482195fc49205cec9af72ce14f003b9ae69f6ba0faef4514be8b442"),
    "optimism":     (10,           "7ca38a1916c42007829c55e69d3e9a73265554b586a499015373241b8a3fa48b"),
    "base":         (8453,         "f712aa9241cc24369b143cf6dce85f0902a9731e70d66818a3a5845b296c73dd"),
    "fantom":       (250,          None),
    "gnosis":       (100,          "4f1dd23188aab3a76b463e4af801b52b1248ef073c648cbdc4c9333d3da79756"),
    "cronos":       (25,           "a7f4e603aa51239a15e0a3fafb15c6e4c6d6f2c39c55770330efd2fa5afc12a9"),
    "celo":         (42220,        "19ea3339d3c8cda97235bc8293240d5b9dadcdfbb5d4b0b90ee731cac1bd11c3"),
    "zksync_era":   (324,          "e8e77626586f73b955364c7b4bbf0bb7f7685ebd40e852b164633a4acbd3244c"),
    "linea":        (59144,        "b6762a65689107b2326364aefc18f94cda413209fab35c00d4af51eaa20ffbc6"),
    "scroll":       (534352,       "bbc05efd412b7cd47a2ed0e5ddfcf87af251e414ea4c801d78b6784513180a80"),
    "mantle":       (5000,         "0a0eb32c4b024b28da5bf83356f7987c1b0612bbfbc9156186c59c834bfcd013"),
    "metis":        (1088,         "9e3354e081a54a57190bdb8948a597c840ea5dd496b0322864d4585f4a716892"),
    "mode":         (34443,        "b0f682e12fc555fd5ce8fce51a59a67d66a5b46be28611a168260a549dac8a9b"),
    "okx":          (66,           "8482608e043853008ec67b012f91bd80bcf17bf7b6c10127754b937d91a39632"),
    "aurora":       (1313161554,   "0475c3f1fb767b161d8691d243a8daa3ff1621c181d21ca215b327d72df7fd11"),
    "etc":          (61,           "d4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3"),
    "manta":        (169,          "710b33d206fc550549c39801e9c1ca80d85399bf6e0881987e40e706c2f2f453"),
    "arc":          (5042,         None),
    "zora":         (7777777,      "47555a45a1af8d4728ca337a1e48375a83919b1ea16591e070a07388b7364e29"),
    "harmony":      (1666600000,   "b4d158b82ac8a653c42b78697ab1cd0c6a0d9a15ab3bc34130f0b719fb174d2a"),
    "moonbeam":     (1284,         None),
    "moonriver":    (1285,         None),
    "blast":        (81457,        None),
    "klaytn":       (8217,         None),
    "kava_evm":     (2222,         None),
    "polygon_zkevm":(1101,         None),
    # --- added 2026-12-06 for the DeFiLlama TVL top 50 (chain_id via eth_chainId)
    "xlayer":       (196,          None),     # rpc.xlayer.tech -> 196
    "pulsechain":   (369,          None),     # rpc.pulsechain.com -> 369
    "flare":        (14,           None),     # flare-api.flare.network -> 14
    "morph":        (2818,         None),     # rpc-quicknode.morphl2.io -> 2818
    "monad":        (143,          None),     # monad-mainnet.drpc.org -> 143
    "plasma":       (9745,         None),     # rpc.plasma.to -> 9745
    "ink":          (57073,        None),     # rpc-qnd.inkonchain.com -> 57073
    "berachain":    (80094,        None),     # rpc.berachain.com -> 80094
    "worldchain":   (480,          None),     # worldchain-mainnet.g.alchemy.com -> 480
    "katana":       (747474,       None),     # rpc.katana.network -> 747474
    "rootstock":    (30,           None),     # public-node.rsk.co -> 30
    "pharos":       (1672,         None),     # rpc.pharos.xyz -> 1672
    "stable":       (988,          None),     # rpc.stable.xyz -> 988
    "tempo":        (4217,         None),     # rpc.tempo.xyz -> 4217
    "rise":         (4153,         None),     # rpc.risechain.com -> 4153
    "hedera":       (295,          None),     # mainnet.hashio.io (Hedera EVM) -> 295
    "bot_chain":    (677,          None),     # rpc.botchain.ai -> 677
    "anubis":       (6714,         None),     # ChainList 6714; rpc.anubispace.org unreachable
    "robinhood":    (4663,         None),     # ChainList 4663; no public RPC probed
}

# chain_id provenance for the EVM entries above. "snapshot" means the id was
# taken from the DeFiLlama snapshot on 2026-12-08 and was not RPC-probed, so a
# consumer that requires a live-verified binding must treat it as unproven;
# the digest still commits to the id. "chainlist" means ChainList only, no
# public RPC answered (see the entry's own comment).
_SNAPSHOT_ONLY_EVM: frozenset[str] = frozenset({
    "somnia", "gatelayer", "movement", "bob", "kub", "fluent", "citrea",
    "elysium", "ronin", "flow", "megaeth", "soneium", "reya", "sonic",
    "immutable", "fraxtal", "etherlink", "unichain",
})
_CHAINLIST_ONLY_EVM: frozenset[str] = frozenset({"anubis", "robinhood"})

# ---------------------------------------------------------------------------
# UTXO chain constants
# BTC: 5 leading zero bytes + 27 non-zero bytes; verified blockstream.info
# BCH: shares BTC genesis block (forked at block 478558), different genesis_id
# LTC, DOGE: verified via blockcypher.com
# ---------------------------------------------------------------------------

BTC_MAINNET = {
    "genesis_id":   "bip122:bitcoin",
    "genesis_hash": _b64_from_parts(bytes(5), "19d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"),
}
BCH_MAINNET = {"genesis_id": "bip122:bitcoin-cash", "genesis_hash": BTC_MAINNET["genesis_hash"]}
LTC_MAINNET = {"genesis_id": "bip122:litecoin",
    "genesis_hash": _b64_from_hex("12a765e31ffd4059bada1e25190f6e98c99d9714d334efa41a195a7e7e04bfe2")}
DOGE_MAINNET = {"genesis_id": "bip122:dogecoin",
    "genesis_hash": _b64_from_hex("1a91e3dace36e2be3bf030a65679fe821aa1d6ef92e7c9902eb318182c355691")}

# ---------------------------------------------------------------------------
# Substrate chain constants
# Verified live 2026-12-06 via public RPC chain_getBlockHash(0)
# ---------------------------------------------------------------------------

POLKADOT_MAINNET = {"genesis_id": "substrate:polkadot",
    "genesis_hash": _b64_from_hex("91b171bb158e2d3848fa23a9f1c25182fb8e20313b2c1eb49219da7a70ce90c3")}
KUSAMA_MAINNET = {"genesis_id": "substrate:kusama",
    "genesis_hash": _b64_from_hex("b0a8d493285c2df73290dfb7e61f870f17b41801197a149ca93654499ea3dafe")}

# ---------------------------------------------------------------------------
# Solana constants
# genesis hash verified live 2026-12-06 via getGenesisHash RPC
# 5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d (base58)
# ---------------------------------------------------------------------------

SOLANA_MAINNET = {
    "genesis_id":   "solana:mainnet",
    "genesis_hash": base64.b64encode(_b58d32("5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d")).decode(),
}

# ---------------------------------------------------------------------------
# Cardano
#
# Cardano has no live-verifiable genesis *block*: the Byron genesis is a
# configuration file, and the public indexers do not serve a height-0 row for
# it (koios `block_height=0` returns 404).  An earlier revision of this module
# carried a hash taken from `blocks?limit=1&offset=0`, which returns the TIP,
# not genesis; that value was wrong and has been removed.  Cardano is therefore
# bound by its canonical network name and its provenance says "named", not
# "genesis".  Replace with a genesis-bound habitat if a reproducible hash of
# the Byron genesis is ever published by an indexer.
# ---------------------------------------------------------------------------

CARDANO_MAINNET = {
    "genesis_id":     "cardano:mainnet",
    "canonical_name": "cardano:mainnet",
}

# ---------------------------------------------------------------------------
# XRPL constants
# Ledger 32570 -- the earliest surviving XRPL ledger (ledgers 1-32569 were
# lost in the network's early days).  Hash verified live 2026-12-06 via
# s1.ripple.com ledger method.
# ---------------------------------------------------------------------------

XRPL_MAINNET = {"genesis_id": "xrpl:mainnet",
    "genesis_hash": _b64_from_hex("4109C6F2045FC7EFF4CDE8F9905D19C28820D86304080FF886B299F0206E42B5")}

# ---------------------------------------------------------------------------
# Stellar constants
# Horizon does not retain ledger 1; habitat is derived from the network
# passphrase via SHA-256 (deterministic, unique, used in every tx signing).
# Passphrase: "Public Global Stellar Network ; September 2015"
# ---------------------------------------------------------------------------

STELLAR_MAINNET = {
    "genesis_id":   "stellar:mainnet",
    "genesis_hash": base64.b64encode(
        hashlib.sha256(b"Public Global Stellar Network ; September 2015").digest()
    ).decode(),
}

# ---------------------------------------------------------------------------
# Tron
# Genesis block id verified live 2026-12-06 via TronGrid
# (POST https://api.trongrid.io/wallet/getblockbynum {"num": 0}).  The value
# has 8 leading zero bytes, so it is assembled from parts rather than typed as
# one hex literal.
# ---------------------------------------------------------------------------

TRON_MAINNET = {
    "genesis_id":   "tron:mainnet",
    "genesis_hash": _b64_from_parts(bytes(8), "1ebf88508a03865c71d452e25f4d51194196a1d22b6653dc"),
}

# ---------------------------------------------------------------------------
# Antelope chains (XPR Network, Vaulta)
#
# An Antelope chain_id is the SHA-256 of the genesis state, so it is a
# genesis-derived 32-byte identifier, not a network label.  Both values were
# read live 2026-12-06 from the chains' own /v1/get_info endpoints.  Their
# provenance kind is "chain-id-sha256" -- genesis-derived, but not a block
# header hash, so it is not labelled "genesis".
# ---------------------------------------------------------------------------

XPR_MAINNET = {
    "chain_id": "384da888112027f0321850a169f737c33e53b388aad48b5adace4bab97f437e0",
    "source":   "https://proton.eosusa.io/v1/get_info",
}
VAULTA_MAINNET = {
    "chain_id": "aca376f206b8fc25a6ed44dbdc66547c36c6c33e3a119ffbeaef943642f0e906",
    "source":   "https://eos.greymass.com/v1/get_info",
}

# ---------------------------------------------------------------------------
# Named chains -- non-EVM chains where no live genesis hash was retrievable
# ---------------------------------------------------------------------------

NAMED_CHAINS: dict[str, str] = {
    "gala": "gala:mainnet",  # added 2026-12-08, expansion unit 37
    "wemix30": "wemix30:mainnet",  # added 2026-12-08, expansion unit 36
    "aleo": "aleo:mainnet",  # added 2026-12-08, expansion unit 35
    "zigchain": "zigchain:mainnet",  # added 2026-12-08, expansion unit 33
    "initia": "initia:mainnet",  # added 2026-12-08, expansion unit 31
    "verus": "verus:mainnet",  # added 2026-12-08, expansion unit 29
    "ontology": "ontology:mainnet",  # added 2026-12-08, expansion unit 27
    "fuelignition": "fuelignition:mainnet",  # added 2026-12-08, expansion unit 25
    "waves": "waves:mainnet",  # added 2026-12-08, expansion unit 24
    "conflux": "conflux:mainnet",  # added 2026-12-08, expansion unit 23
    "merlin": "merlin:mainnet",  # added 2026-12-08, expansion unit 22
    "icp": "icp:mainnet",  # added 2026-12-08, expansion unit 21
    "bifrostnetwork": "bifrostnetwork:mainnet",  # added 2026-12-08, expansion unit 19
    "multiversx": "multiversx:mainnet",  # added 2026-12-08, expansion unit 13
    "chainflip": "chainflip:mainnet",  # added 2026-12-08, expansion unit 9
    "stratochain": "stratochain:mainnet",  # added 2026-12-08, expansion unit 7
    "canton": "canton:mainnet",  # added 2026-12-08, expansion unit 6
    "sei": "sei:mainnet",  # added 2026-12-08, expansion unit 3
    "tezos": "tezos:mainnet",  # added 2026-12-08, expansion unit 1
    "cosmos_hub":  "cosmos:cosmoshub-4",
    "near":        "near:mainnet:9820210",
    "aptos":       "aptos:mainnet:1",
    "sui":         "sui:mainnet",
    "ton":         "ton:mainnet",
    "injective":   "cosmos:injective-1",
    "osmosis":     "cosmos:osmosis-1",
    "stacks":      "stacks:mainnet:1",
    # --- added 2026-12-06 for the DeFiLlama TVL top 50
    # Cosmos SDK and other networks whose chain-id string was read live and
    # carries no genesis artefact.  Hyperliquid L1 is HyperCore, not the
    # separate HyperEVM chain (EIP-155 999), so it is named, not eip155.
    "provenance":  "cosmos:pio-mainnet-1",   # api.provenance.io node_info
    "dydx":        "cosmos:dydx-mainnet-1",  # dydx-rest.publicnode.com node_info
    "thorchain":   "thorchain:mainnet",
    "hyperliquid": "hyperliquid:mainnet",
    "mixin":       "mixin:mainnet",
    "starknet":    "starknet:mainnet",
    # --- added 2026-12-08, expansion unit 1: DeFiLlama live top-100 rank 49
    # (gecko_id=hydradx; renamed HydraDX->Hydration on 2026-12-08, so the pinned
    # 12-07 snapshot still lists it as HydraDX - see ALIASES in gen_chain_catalogue)
    "hydration":   "hydration:mainnet",
}

# ---------------------------------------------------------------------------
# Domain-tag reservation
#
# make_habitat_digest_evm() prefixes its preimage with b"evm\x00" and
# make_habitat_digest_named() with b"named\x00".  Without a matching tag of its
# own, make_habitat_digest() would be able to reproduce either preimage exactly
# by taking genesis_id="evm" (or "named") and a crafted 32-byte hash:
#
#   genesis: "evm" || 0x00 || raw32   ==   "evm\x00" || chain_id8 || 0x00 || name
#            when raw32 = chain_id8 || 0x00 || name            (8 + 1 + 23 = 32)
#
# No value of ours does this, but the property is claimed in the module
# docstring, so the tags are reserved and the collision is refused rather
# than left constructible.  Reserving keeps every published habitat value
# unchanged, where adding a new prefix to make_habitat_digest() would not.
# ---------------------------------------------------------------------------

RESERVED_GENESIS_IDS: frozenset[str] = frozenset({"evm", "named"})


# ---------------------------------------------------------------------------
# Factory: AVM, UTXO, Substrate, Solana, Cardano, XRPL, Stellar
# ---------------------------------------------------------------------------

def make_habitat_digest(*, genesis_id: str, genesis_hash_b64: str) -> bytes:
    """Return a 32-byte habitat digest binding era keys to one chain.

    Commits to genesis_id (string) + null separator + raw genesis hash bytes.
    genesis_id must not contain null bytes.
    """
    if not isinstance(genesis_id, str) or not genesis_id:
        raise ValueError("genesis_id must be a non-empty string")
    if "\x00" in genesis_id:
        raise ValueError(
            "genesis_id must not contain null bytes; the null byte is used "
            "as a separator in the preimage and its presence would undermine "
            "the collision-resistance argument"
        )
    if genesis_id in RESERVED_GENESIS_IDS:
        raise ValueError(
            f"genesis_id {genesis_id!r} is reserved as a domain tag by another "
            "factory; using it would let this factory reproduce that factory's "
            "preimage exactly (see RESERVED_GENESIS_IDS)"
        )
    try:
        raw = base64.b64decode(genesis_hash_b64, validate=True)
    except Exception as exc:
        raise ValueError(f"genesis_hash_b64 is not valid base64: {exc}") from exc
    if len(raw) != 32:
        raise ValueError(f"genesis hash must decode to 32 bytes, got {len(raw)}")
    h = hashlib.sha256()
    h.update(genesis_id.encode("utf-8"))
    h.update(b"\x00")
    h.update(raw)
    return h.digest()


# ---------------------------------------------------------------------------
# Factory: EVM chains (EIP-155 chain_id)
# ---------------------------------------------------------------------------

def make_habitat_digest_evm(chain_id: int, name: str) -> bytes:
    """Return a 32-byte habitat digest for an EVM chain, bound to its chain_id.

    chain_id is the EIP-155 chain identifier (immutable for mainnet chains).
    name is included in the preimage for disambiguation.
    """
    if isinstance(chain_id, bool) or not isinstance(chain_id, int) or chain_id <= 0:
        raise ValueError(f"chain_id must be a positive integer, got {chain_id!r}")
    if chain_id >= 2**64:
        raise ValueError(
            f"chain_id must fit the EIP-155 u64 bound (< 2**64), got {chain_id!r}")
    if not isinstance(name, str) or not name or "\x00" in name:
        raise ValueError("name must be a non-empty string without null bytes")
    h = hashlib.sha256()
    h.update(b"evm\x00")
    h.update(chain_id.to_bytes(8, "big"))
    h.update(b"\x00")
    h.update(name.encode("utf-8"))
    return h.digest()


# ---------------------------------------------------------------------------
# Factory: named non-EVM chains (network identifier only)
# ---------------------------------------------------------------------------

def make_habitat_digest_named(canonical_name: str) -> bytes:
    """Return a 32-byte habitat digest derived from a canonical name.

    Used for non-EVM chains where no live genesis hash was verifiable.
    Should be replaced with a genesis-bound habitat once available.
    """
    if not isinstance(canonical_name, str) or not canonical_name:
        raise ValueError("canonical_name must be a non-empty string")
    if "\x00" in canonical_name:
        raise ValueError("canonical_name must not contain null bytes")
    h = hashlib.sha256()
    h.update(b"named\x00")
    h.update(canonical_name.encode("utf-8"))
    return h.digest()


# ---------------------------------------------------------------------------
# Pre-computed habitats -- import and use directly
# ---------------------------------------------------------------------------

ALGORAND_MAINNET_HABITAT: bytes = make_habitat_digest(
    genesis_id=ALGORAND_MAINNET["genesis_id"], genesis_hash_b64=ALGORAND_MAINNET["genesis_hash"])
VOI_MAINNET_HABITAT: bytes = make_habitat_digest(
    genesis_id=VOI_MAINNET["genesis_id"], genesis_hash_b64=VOI_MAINNET["genesis_hash"])

# One habitat per EVM entry, generated from _EVM_CHAINS so that the habitat
# set and the provenance table can never disagree about which chains exist.
_EVM_HABITATS: dict[str, bytes] = {
    _name: make_habitat_digest_evm(_cid, _name)
    for _name, (_cid, _genesis) in _EVM_CHAINS.items()
}

ETHEREUM_MAINNET_HABITAT:  bytes = _EVM_HABITATS["ethereum"]
BNB_MAINNET_HABITAT:       bytes = _EVM_HABITATS["bnb"]
POLYGON_MAINNET_HABITAT:   bytes = _EVM_HABITATS["polygon"]
AVALANCHE_MAINNET_HABITAT: bytes = _EVM_HABITATS["avalanche"]
ARBITRUM_MAINNET_HABITAT:  bytes = _EVM_HABITATS["arbitrum"]
OPTIMISM_MAINNET_HABITAT:  bytes = _EVM_HABITATS["optimism"]
BASE_MAINNET_HABITAT:      bytes = _EVM_HABITATS["base"]
FANTOM_MAINNET_HABITAT:    bytes = _EVM_HABITATS["fantom"]
GNOSIS_MAINNET_HABITAT:    bytes = _EVM_HABITATS["gnosis"]
CRONOS_MAINNET_HABITAT:    bytes = _EVM_HABITATS["cronos"]
CELO_MAINNET_HABITAT:      bytes = _EVM_HABITATS["celo"]
ZKSYNC_ERA_HABITAT:        bytes = _EVM_HABITATS["zksync_era"]
LINEA_MAINNET_HABITAT:     bytes = _EVM_HABITATS["linea"]
SCROLL_MAINNET_HABITAT:    bytes = _EVM_HABITATS["scroll"]
MANTLE_MAINNET_HABITAT:    bytes = _EVM_HABITATS["mantle"]
METIS_MAINNET_HABITAT:     bytes = _EVM_HABITATS["metis"]
MODE_MAINNET_HABITAT:      bytes = _EVM_HABITATS["mode"]
OKX_MAINNET_HABITAT:       bytes = _EVM_HABITATS["okx"]
AURORA_MAINNET_HABITAT:    bytes = _EVM_HABITATS["aurora"]
ETC_MAINNET_HABITAT:       bytes = _EVM_HABITATS["etc"]
MANTA_MAINNET_HABITAT:     bytes = _EVM_HABITATS["manta"]
ARC_MAINNET_HABITAT:       bytes = _EVM_HABITATS["arc"]
ZORA_MAINNET_HABITAT:      bytes = _EVM_HABITATS["zora"]
HARMONY_MAINNET_HABITAT:   bytes = _EVM_HABITATS["harmony"]
MOONBEAM_MAINNET_HABITAT:  bytes = _EVM_HABITATS["moonbeam"]
MOONRIVER_MAINNET_HABITAT: bytes = _EVM_HABITATS["moonriver"]
BLAST_MAINNET_HABITAT:     bytes = _EVM_HABITATS["blast"]
KLAYTN_MAINNET_HABITAT:    bytes = _EVM_HABITATS["klaytn"]
KAVA_EVM_HABITAT:          bytes = _EVM_HABITATS["kava_evm"]
POLYGON_ZKEVM_HABITAT:     bytes = _EVM_HABITATS["polygon_zkevm"]

TRON_MAINNET_HABITAT:  bytes = make_habitat_digest(
    genesis_id=TRON_MAINNET["genesis_id"], genesis_hash_b64=TRON_MAINNET["genesis_hash"])
XPR_MAINNET_HABITAT:    bytes = make_habitat_digest(
    genesis_id="antelope:xpr", genesis_hash_b64=_b64_from_hex(XPR_MAINNET["chain_id"]))
VAULTA_MAINNET_HABITAT: bytes = make_habitat_digest(
    genesis_id="antelope:vaulta", genesis_hash_b64=_b64_from_hex(VAULTA_MAINNET["chain_id"]))


BTC_MAINNET_HABITAT:  bytes = make_habitat_digest(
    genesis_id=BTC_MAINNET["genesis_id"], genesis_hash_b64=BTC_MAINNET["genesis_hash"])
BCH_MAINNET_HABITAT:  bytes = make_habitat_digest(
    genesis_id=BCH_MAINNET["genesis_id"], genesis_hash_b64=BCH_MAINNET["genesis_hash"])
LTC_MAINNET_HABITAT:  bytes = make_habitat_digest(
    genesis_id=LTC_MAINNET["genesis_id"], genesis_hash_b64=LTC_MAINNET["genesis_hash"])
DOGE_MAINNET_HABITAT: bytes = make_habitat_digest(
    genesis_id=DOGE_MAINNET["genesis_id"], genesis_hash_b64=DOGE_MAINNET["genesis_hash"])

POLKADOT_MAINNET_HABITAT: bytes = make_habitat_digest(
    genesis_id=POLKADOT_MAINNET["genesis_id"], genesis_hash_b64=POLKADOT_MAINNET["genesis_hash"])
KUSAMA_MAINNET_HABITAT: bytes = make_habitat_digest(
    genesis_id=KUSAMA_MAINNET["genesis_id"], genesis_hash_b64=KUSAMA_MAINNET["genesis_hash"])

SOLANA_MAINNET_HABITAT:  bytes = make_habitat_digest(
    genesis_id=SOLANA_MAINNET["genesis_id"], genesis_hash_b64=SOLANA_MAINNET["genesis_hash"])
CARDANO_MAINNET_HABITAT: bytes = make_habitat_digest_named(
    CARDANO_MAINNET["canonical_name"])
XRPL_MAINNET_HABITAT:    bytes = make_habitat_digest(
    genesis_id=XRPL_MAINNET["genesis_id"], genesis_hash_b64=XRPL_MAINNET["genesis_hash"])
STELLAR_MAINNET_HABITAT: bytes = make_habitat_digest(
    genesis_id=STELLAR_MAINNET["genesis_id"], genesis_hash_b64=STELLAR_MAINNET["genesis_hash"])

COSMOS_HUB_HABITAT:    bytes = make_habitat_digest_named(NAMED_CHAINS["cosmos_hub"])
NEAR_MAINNET_HABITAT:  bytes = make_habitat_digest_named(NAMED_CHAINS["near"])
APTOS_MAINNET_HABITAT: bytes = make_habitat_digest_named(NAMED_CHAINS["aptos"])
SUI_MAINNET_HABITAT:   bytes = make_habitat_digest_named(NAMED_CHAINS["sui"])
TON_MAINNET_HABITAT:   bytes = make_habitat_digest_named(NAMED_CHAINS["ton"])
INJECTIVE_HABITAT:     bytes = make_habitat_digest_named(NAMED_CHAINS["injective"])
OSMOSIS_HABITAT:       bytes = make_habitat_digest_named(NAMED_CHAINS["osmosis"])
STACKS_HABITAT:        bytes = make_habitat_digest_named(NAMED_CHAINS["stacks"])
HYDRATION_MAINNET_HABITAT: bytes = make_habitat_digest_named(NAMED_CHAINS["hydration"])
GALA_MAINNET_HABITAT: bytes = make_habitat_digest_named(NAMED_CHAINS["gala"])
WEMIX30_MAINNET_HABITAT: bytes = make_habitat_digest_named(NAMED_CHAINS["wemix30"])
ALEO_MAINNET_HABITAT: bytes = make_habitat_digest_named(NAMED_CHAINS["aleo"])
SOMNIA_HABITAT: bytes = make_habitat_digest_evm(50321, "somnia")
ZIGCHAIN_MAINNET_HABITAT: bytes = make_habitat_digest_named(NAMED_CHAINS["zigchain"])
GATELAYER_HABITAT: bytes = make_habitat_digest_evm(10088, "gatelayer")
INITIA_MAINNET_HABITAT: bytes = make_habitat_digest_named(NAMED_CHAINS["initia"])
MOVEMENT_HABITAT: bytes = make_habitat_digest_evm(3073, "movement")
VERUS_MAINNET_HABITAT: bytes = make_habitat_digest_named(NAMED_CHAINS["verus"])
BOB_HABITAT: bytes = make_habitat_digest_evm(60808, "bob")
ONTOLOGY_MAINNET_HABITAT: bytes = make_habitat_digest_named(NAMED_CHAINS["ontology"])
KUB_HABITAT: bytes = make_habitat_digest_evm(96, "kub")
FUELIGNITION_MAINNET_HABITAT: bytes = make_habitat_digest_named(NAMED_CHAINS["fuelignition"])
WAVES_MAINNET_HABITAT: bytes = make_habitat_digest_named(NAMED_CHAINS["waves"])
CONFLUX_MAINNET_HABITAT: bytes = make_habitat_digest_named(NAMED_CHAINS["conflux"])
MERLIN_MAINNET_HABITAT: bytes = make_habitat_digest_named(NAMED_CHAINS["merlin"])
ICP_MAINNET_HABITAT: bytes = make_habitat_digest_named(NAMED_CHAINS["icp"])
FLUENT_HABITAT: bytes = make_habitat_digest_evm(25363, "fluent")
BIFROSTNETWORK_MAINNET_HABITAT: bytes = make_habitat_digest_named(NAMED_CHAINS["bifrostnetwork"])
CITREA_HABITAT: bytes = make_habitat_digest_evm(4114, "citrea")
RONIN_HABITAT: bytes = make_habitat_digest_evm(2020, "ronin")
FLOW_HABITAT: bytes = make_habitat_digest_evm(747, "flow")
MEGAETH_HABITAT: bytes = make_habitat_digest_evm(4326, "megaeth")
SONEIUM_HABITAT: bytes = make_habitat_digest_evm(1868, "soneium")
MULTIVERSX_MAINNET_HABITAT: bytes = make_habitat_digest_named(NAMED_CHAINS["multiversx"])
REYA_HABITAT: bytes = make_habitat_digest_evm(1729, "reya")
SONIC_HABITAT: bytes = make_habitat_digest_evm(146, "sonic")
IMMUTABLE_HABITAT: bytes = make_habitat_digest_evm(13371, "immutable")
CHAINFLIP_MAINNET_HABITAT: bytes = make_habitat_digest_named(NAMED_CHAINS["chainflip"])
ELYSIUM_MAINNET_HABITAT: bytes = make_habitat_digest_evm(99901, "elysium")
STRATOCHAIN_MAINNET_HABITAT: bytes = make_habitat_digest_named(NAMED_CHAINS["stratochain"])
CANTON_MAINNET_HABITAT: bytes = make_habitat_digest_named(NAMED_CHAINS["canton"])
FRAXTAL_HABITAT: bytes = make_habitat_digest_evm(252, "fraxtal")
ETHERLINK_HABITAT: bytes = make_habitat_digest_evm(42793, "etherlink")
SEI_MAINNET_HABITAT: bytes = make_habitat_digest_named(NAMED_CHAINS["sei"])
UNICHAIN_HABITAT: bytes = make_habitat_digest_evm(130, "unichain")
TEZOS_MAINNET_HABITAT: bytes = make_habitat_digest_named(NAMED_CHAINS["tezos"])


# ---------------------------------------------------------------------------
# Convenience: all habitats as a dict keyed by chain name
# ---------------------------------------------------------------------------

ALL_HABITATS: dict[str, bytes] = {
    "gala": GALA_MAINNET_HABITAT,
    "wemix30": WEMIX30_MAINNET_HABITAT,
    "aleo": ALEO_MAINNET_HABITAT,
    "somnia": SOMNIA_HABITAT,
    "zigchain": ZIGCHAIN_MAINNET_HABITAT,
    "gatelayer": GATELAYER_HABITAT,
    "initia": INITIA_MAINNET_HABITAT,
    "movement": MOVEMENT_HABITAT,
    "verus": VERUS_MAINNET_HABITAT,
    "bob": BOB_HABITAT,
    "ontology": ONTOLOGY_MAINNET_HABITAT,
    "kub": KUB_HABITAT,
    "fuelignition": FUELIGNITION_MAINNET_HABITAT,
    "waves": WAVES_MAINNET_HABITAT,
    "conflux": CONFLUX_MAINNET_HABITAT,
    "merlin": MERLIN_MAINNET_HABITAT,
    "icp": ICP_MAINNET_HABITAT,
    "fluent": FLUENT_HABITAT,
    "bifrostnetwork": BIFROSTNETWORK_MAINNET_HABITAT,
    "citrea": CITREA_HABITAT,
    "ronin": RONIN_HABITAT,
    "flow": FLOW_HABITAT,
    "megaeth": MEGAETH_HABITAT,
    "soneium": SONEIUM_HABITAT,
    "multiversx": MULTIVERSX_MAINNET_HABITAT,
    "reya": REYA_HABITAT,
    "sonic": SONIC_HABITAT,
    "immutable": IMMUTABLE_HABITAT,
    "chainflip": CHAINFLIP_MAINNET_HABITAT,
    "elysium": ELYSIUM_MAINNET_HABITAT,
    "stratochain": STRATOCHAIN_MAINNET_HABITAT,
    "canton": CANTON_MAINNET_HABITAT,
    "fraxtal": FRAXTAL_HABITAT,
    "etherlink": ETHERLINK_HABITAT,
    "sei": SEI_MAINNET_HABITAT,
    "unichain": UNICHAIN_HABITAT,
    "tezos": TEZOS_MAINNET_HABITAT,
    "hydration":     HYDRATION_MAINNET_HABITAT,
    "algorand":      ALGORAND_MAINNET_HABITAT,
    "voi":           VOI_MAINNET_HABITAT,
    # every EVM chain in _EVM_CHAINS, bound to its EIP-155 chain_id
    **_EVM_HABITATS,
    "btc":           BTC_MAINNET_HABITAT,
    "bch":           BCH_MAINNET_HABITAT,
    "ltc":           LTC_MAINNET_HABITAT,
    "doge":          DOGE_MAINNET_HABITAT,
    "polkadot":      POLKADOT_MAINNET_HABITAT,
    "kusama":        KUSAMA_MAINNET_HABITAT,
    "solana":        SOLANA_MAINNET_HABITAT,
    "cardano":       CARDANO_MAINNET_HABITAT,
    "xrpl":          XRPL_MAINNET_HABITAT,
    "stellar":       STELLAR_MAINNET_HABITAT,
    "cosmos_hub":    COSMOS_HUB_HABITAT,
    "near":          NEAR_MAINNET_HABITAT,
    "aptos":         APTOS_MAINNET_HABITAT,
    "sui":           SUI_MAINNET_HABITAT,
    "ton":           TON_MAINNET_HABITAT,
    "injective":     INJECTIVE_HABITAT,
    "osmosis":       OSMOSIS_HABITAT,
    "stacks":        STACKS_HABITAT,
    "tron":          TRON_MAINNET_HABITAT,
    "xpr":           XPR_MAINNET_HABITAT,
    "vaulta":        VAULTA_MAINNET_HABITAT,
    "hyperliquid":   make_habitat_digest_named(NAMED_CHAINS["hyperliquid"]),
    "mixin":         make_habitat_digest_named(NAMED_CHAINS["mixin"]),
    "starknet":      make_habitat_digest_named(NAMED_CHAINS["starknet"]),
    "thorchain":     make_habitat_digest_named(NAMED_CHAINS["thorchain"]),
    "provenance":    make_habitat_digest_named(NAMED_CHAINS["provenance"]),
    "dydx":          make_habitat_digest_named(NAMED_CHAINS["dydx"]),
}


# ---------------------------------------------------------------------------
# Habitat provenance
#
# R4: a digest that is not derived from an on-chain genesis artefact must say
# so in the data, not only in a comment.  Consumers can therefore refuse to
# treat a named or passphrase-derived habitat as genesis-bound.
# ---------------------------------------------------------------------------

PROVENANCE_KINDS: dict[str, str] = {
    "genesis":           "bound to a live-verified genesis block hash",
    "eip155":            "bound to the EIP-155 chain_id; any genesis hash is documentary only",
    "earliest-ledger":   "derived from the earliest surviving ledger, not the genesis ledger",
    "passphrase-sha256": "SHA-256 of the network passphrase, not a genesis block hash",
    "chain-id-sha256":   "the chain's own 32-byte Antelope chain_id, the SHA-256 of its genesis state; not a block header hash",
    "named":             "canonical network name only; NOT genesis-bound",
}

HABITAT_PROVENANCE: dict[str, dict[str, str]] = {}

for _chain in ("algorand", "voi", "btc", "bch", "ltc", "doge",
               "polkadot", "kusama", "solana", "tron"):
    HABITAT_PROVENANCE[_chain] = {"kind": "genesis",
                                  "detail": PROVENANCE_KINDS["genesis"]}

for _chain, _rec in (("xpr", XPR_MAINNET), ("vaulta", VAULTA_MAINNET)):
    HABITAT_PROVENANCE[_chain] = {"kind": "chain-id-sha256",
                                  "detail": PROVENANCE_KINDS["chain-id-sha256"],
                                  "chain_id": _rec["chain_id"],
                                  "source": _rec["source"]}

for _chain in _EVM_CHAINS:
    _prov = ("snapshot" if _chain in _SNAPSHOT_ONLY_EVM
             else "chainlist" if _chain in _CHAINLIST_ONLY_EVM
             else "rpc")
    HABITAT_PROVENANCE[_chain] = {"kind": "eip155",
                                  "detail": PROVENANCE_KINDS["eip155"],
                                  "chain_id": str(_EVM_CHAINS[_chain][0]),
                                  "chain_id_provenance": _prov}

HABITAT_PROVENANCE["xrpl"] = {"kind": "earliest-ledger",
                              "detail": PROVENANCE_KINDS["earliest-ledger"],
                              "ledger_index": "32570"}

HABITAT_PROVENANCE["stellar"] = {"kind": "passphrase-sha256",
                                 "detail": PROVENANCE_KINDS["passphrase-sha256"],
                                 "passphrase": "Public Global Stellar Network ; September 2015"}

HABITAT_PROVENANCE["cardano"] = {
    "kind": "named",
    "detail": ("Byron genesis is a configuration file, not a chain block, and no "
               "public indexer serves a height-0 row for it; bound to the canonical "
               "network name only, NOT genesis-bound"),
    "canonical_name": CARDANO_MAINNET["canonical_name"],
}

for _chain in NAMED_CHAINS:
    HABITAT_PROVENANCE[_chain] = {"kind": "named",
                                  "detail": PROVENANCE_KINDS["named"],
                                  "canonical_name": NAMED_CHAINS[_chain]}

del _chain


# ---------------------------------------------------------------------------
# Chain ranking: the 50 chains by DeFi TVL, recorded with its source and the
# day it was read.
#
# The ranking is data, not a comment: the README table and the docs table are
# both generated from these tuples, and a test re-renders them and compares
# the result with the committed files, so a habitat added or removed without
# regenerating the tables fails the suite.
# ---------------------------------------------------------------------------

TVL_TOP_50: tuple[tuple[int, str, str], ...] = (
    ( 1, "Ethereum", "ethereum"),
    ( 2, "Solana", "solana"),
    ( 3, "Tron", "tron"),
    ( 4, "Base", "base"),
    ( 5, "BSC", "bnb"),
    ( 6, "Hyperliquid L1", "hyperliquid"),
    ( 7, "Arbitrum", "arbitrum"),
    ( 8, "Robinhood Chain", "robinhood"),
    ( 9, "Monad", "monad"),
    (10, "Bitcoin", "btc"),
    (11, "Arc", "arc"),
    (12, "Ink", "ink"),
    (13, "Polygon", "polygon"),
    (14, "Anubis", "anubis"),
    (15, "Avalanche", "avalanche"),
    (16, "OP Mainnet", "optimism"),
    (17, "Plasma", "plasma"),
    (18, "Sui", "sui"),
    (19, "X Layer", "xlayer"),
    (20, "Stable", "stable"),
    (21, "Stellar", "stellar"),
    (22, "Provenance", "provenance"),
    (23, "Near", "near"),
    (24, "Pharos", "pharos"),
    (25, "Flare", "flare"),
    (26, "Gnosis", "gnosis"),
    (27, "Cronos", "cronos"),
    (28, "Tempo", "tempo"),
    (29, "Mixin", "mixin"),
    (30, "dYdX", "dydx"),
    (31, "Mantle", "mantle"),
    (32, "Stacks", "stacks"),
    (33, "Cardano", "cardano"),
    (34, "Rootstock", "rootstock"),
    (35, "PulseChain", "pulsechain"),
    (36, "Algorand", "algorand"),
    (37, "Aptos", "aptos"),
    (38, "BOT Chain", "bot_chain"),
    (39, "Starknet", "starknet"),
    (40, "TON", "ton"),
    (41, "RISE", "rise"),
    (42, "XPR Network", "xpr"),
    (43, "XRPL", "xrpl"),
    (44, "Vaulta", "vaulta"),
    (45, "THORChain", "thorchain"),
    (46, "Katana", "katana"),
    (47, "Berachain", "berachain"),
    (48, "World Chain", "worldchain"),
    (49, "Morph", "morph"),
    (50, "Hedera", "hedera"),
)

TVL_TOP_50_KEYS: tuple[str, ...] = tuple(_key for _rank, _name, _key in TVL_TOP_50)

#: Habitat keys that are supported but sit outside the recorded top 50.
EXTRA_HABITATS: tuple[str, ...] = tuple(
    sorted(set(ALL_HABITATS) - set(TVL_TOP_50_KEYS)))

TVL_SNAPSHOT: dict = {
    "source": "https://api.llama.fi/v2/chains",
    "metric": "DeFi TVL in USD, all chains, ranked descending",
    "fetched_utc": "2026-12-06",
    "tvl_usd": {
        "ethereum": 32272248261,
        "solana": 4196078455,
        "tron": 3743759474,
        "base": 3656850948,
        "bnb": 3647684640,
        "hyperliquid": 2200149255,
        "arbitrum": 1043635964,
        "robinhood": 923027416,
        "monad": 654399146,
        "btc": 577879149,
        "arc": 564632515,
        "ink": 560503209,
        "polygon": 551595726,
        "anubis": 424722755,
        "avalanche": 381609320,
        "optimism": 360099638,
        "plasma": 360063698,
        "sui": 303824850,
        "xlayer": 261382719,
        "stable": 233913375,
        "stellar": 198189779,
        "provenance": 150324943,
        "near": 135554718,
        "pharos": 108841201,
        "flare": 95353780,
        "gnosis": 66295437,
        "cronos": 64971102,
        "tempo": 63125930,
        "mixin": 58324019,
        "dydx": 54923662,
        "mantle": 51773780,
        "stacks": 42659701,
        "cardano": 39535529,
        "rootstock": 39036261,
        "pulsechain": 37856496,
        "algorand": 36930350,
        "aptos": 36431105,
        "bot_chain": 34478067,
        "starknet": 34137181,
        "ton": 34016417,
        "rise": 32636404,
        "xpr": 31329709,
        "xrpl": 25279599,
        "vaulta": 24768924,
        "thorchain": 24158745,
        "katana": 23786171,
        "berachain": 21900279,
        "worldchain": 19906836,
        "morph": 19059360,
        "hedera": 18724581,
    },
}
