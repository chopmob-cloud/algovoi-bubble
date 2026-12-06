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

Coverage: 50 chains across AVM, EVM, UTXO, Substrate, Solana, Cardano, XRPL,
Stellar, Cosmos, NEAR, Aptos, Sui, TON and others.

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
# genesis_hash_hex included for documentary reference only
# Chain IDs are EIP-155 canonical; genesis hashes fetched live 2026-12-06
# ---------------------------------------------------------------------------

ETHEREUM_MAINNET = {"chain_id": 1, "name": "ethereum",
    "genesis_hash_hex": "d4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3"}
ARC_MAINNET = {"chain_id": 5042, "name": "arc"}

_EVM_CHAINS: dict = {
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
}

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
# Named chains -- non-EVM chains where no live genesis hash was retrievable
# ---------------------------------------------------------------------------

NAMED_CHAINS: dict[str, str] = {
    "cosmos_hub":  "cosmos:cosmoshub-4",
    "near":        "near:mainnet:9820210",
    "aptos":       "aptos:mainnet:1",
    "sui":         "sui:mainnet",
    "ton":         "ton:mainnet",
    "injective":   "cosmos:injective-1",
    "osmosis":     "cosmos:osmosis-1",
    "stacks":      "stacks:mainnet:1",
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

ETHEREUM_MAINNET_HABITAT:  bytes = make_habitat_digest_evm(1, "ethereum")
BNB_MAINNET_HABITAT:       bytes = make_habitat_digest_evm(56, "bnb")
POLYGON_MAINNET_HABITAT:   bytes = make_habitat_digest_evm(137, "polygon")
AVALANCHE_MAINNET_HABITAT: bytes = make_habitat_digest_evm(43114, "avalanche")
ARBITRUM_MAINNET_HABITAT:  bytes = make_habitat_digest_evm(42161, "arbitrum")
OPTIMISM_MAINNET_HABITAT:  bytes = make_habitat_digest_evm(10, "optimism")
BASE_MAINNET_HABITAT:      bytes = make_habitat_digest_evm(8453, "base")
FANTOM_MAINNET_HABITAT:    bytes = make_habitat_digest_evm(250, "fantom")
GNOSIS_MAINNET_HABITAT:    bytes = make_habitat_digest_evm(100, "gnosis")
CRONOS_MAINNET_HABITAT:    bytes = make_habitat_digest_evm(25, "cronos")
CELO_MAINNET_HABITAT:      bytes = make_habitat_digest_evm(42220, "celo")
ZKSYNC_ERA_HABITAT:        bytes = make_habitat_digest_evm(324, "zksync_era")
LINEA_MAINNET_HABITAT:     bytes = make_habitat_digest_evm(59144, "linea")
SCROLL_MAINNET_HABITAT:    bytes = make_habitat_digest_evm(534352, "scroll")
MANTLE_MAINNET_HABITAT:    bytes = make_habitat_digest_evm(5000, "mantle")
METIS_MAINNET_HABITAT:     bytes = make_habitat_digest_evm(1088, "metis")
MODE_MAINNET_HABITAT:      bytes = make_habitat_digest_evm(34443, "mode")
OKX_MAINNET_HABITAT:       bytes = make_habitat_digest_evm(66, "okx")
AURORA_MAINNET_HABITAT:    bytes = make_habitat_digest_evm(1313161554, "aurora")
ETC_MAINNET_HABITAT:       bytes = make_habitat_digest_evm(61, "etc")
MANTA_MAINNET_HABITAT:     bytes = make_habitat_digest_evm(169, "manta")
ARC_MAINNET_HABITAT:       bytes = make_habitat_digest_evm(5042, "arc")
ZORA_MAINNET_HABITAT:      bytes = make_habitat_digest_evm(7777777, "zora")
HARMONY_MAINNET_HABITAT:   bytes = make_habitat_digest_evm(1666600000, "harmony")
MOONBEAM_MAINNET_HABITAT:  bytes = make_habitat_digest_evm(1284, "moonbeam")
MOONRIVER_MAINNET_HABITAT: bytes = make_habitat_digest_evm(1285, "moonriver")
BLAST_MAINNET_HABITAT:     bytes = make_habitat_digest_evm(81457, "blast")
KLAYTN_MAINNET_HABITAT:    bytes = make_habitat_digest_evm(8217, "klaytn")
KAVA_EVM_HABITAT:          bytes = make_habitat_digest_evm(2222, "kava_evm")
POLYGON_ZKEVM_HABITAT:     bytes = make_habitat_digest_evm(1101, "polygon_zkevm")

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


# ---------------------------------------------------------------------------
# Convenience: all habitats as a dict keyed by chain name
# ---------------------------------------------------------------------------

ALL_HABITATS: dict[str, bytes] = {
    "algorand":      ALGORAND_MAINNET_HABITAT,
    "voi":           VOI_MAINNET_HABITAT,
    "ethereum":      ETHEREUM_MAINNET_HABITAT,
    "bnb":           BNB_MAINNET_HABITAT,
    "polygon":       POLYGON_MAINNET_HABITAT,
    "avalanche":     AVALANCHE_MAINNET_HABITAT,
    "arbitrum":      ARBITRUM_MAINNET_HABITAT,
    "optimism":      OPTIMISM_MAINNET_HABITAT,
    "base":          BASE_MAINNET_HABITAT,
    "fantom":        FANTOM_MAINNET_HABITAT,
    "gnosis":        GNOSIS_MAINNET_HABITAT,
    "cronos":        CRONOS_MAINNET_HABITAT,
    "celo":          CELO_MAINNET_HABITAT,
    "zksync_era":    ZKSYNC_ERA_HABITAT,
    "linea":         LINEA_MAINNET_HABITAT,
    "scroll":        SCROLL_MAINNET_HABITAT,
    "mantle":        MANTLE_MAINNET_HABITAT,
    "metis":         METIS_MAINNET_HABITAT,
    "mode":          MODE_MAINNET_HABITAT,
    "okx":           OKX_MAINNET_HABITAT,
    "aurora":        AURORA_MAINNET_HABITAT,
    "etc":           ETC_MAINNET_HABITAT,
    "manta":         MANTA_MAINNET_HABITAT,
    "arc":           ARC_MAINNET_HABITAT,
    "zora":          ZORA_MAINNET_HABITAT,
    "harmony":       HARMONY_MAINNET_HABITAT,
    "moonbeam":      MOONBEAM_MAINNET_HABITAT,
    "moonriver":     MOONRIVER_MAINNET_HABITAT,
    "blast":         BLAST_MAINNET_HABITAT,
    "klaytn":        KLAYTN_MAINNET_HABITAT,
    "kava_evm":      KAVA_EVM_HABITAT,
    "polygon_zkevm": POLYGON_ZKEVM_HABITAT,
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
    "named":             "canonical network name only; NOT genesis-bound",
}

HABITAT_PROVENANCE: dict[str, dict[str, str]] = {}

for _chain in ("algorand", "voi", "btc", "bch", "ltc", "doge",
               "polkadot", "kusama", "solana"):
    HABITAT_PROVENANCE[_chain] = {"kind": "genesis",
                                  "detail": PROVENANCE_KINDS["genesis"]}

for _chain in _EVM_CHAINS:
    HABITAT_PROVENANCE[_chain] = {"kind": "eip155",
                                  "detail": PROVENANCE_KINDS["eip155"],
                                  "chain_id": str(_EVM_CHAINS[_chain][0])}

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
