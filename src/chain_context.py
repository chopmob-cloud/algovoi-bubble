"""chain_context.py -- Bubble framework chain context for all supported chains.

Provides habitat digest construction so era keys derived on one chain are
cryptographically distinct from those derived on any other, even when the
same secret material is used.

The habitat_digest is passed to era_kdf.derive_era_key() as the chain-binding
field.  Changing the chain changes every era key derived from it.

Two factory functions:
  make_habitat_digest()     -- AVM and UTXO chains: binds to genesis_id + genesis_hash
  make_habitat_digest_evm() -- EVM chains: binds to EIP-155 chain_id + name

Genesis values and chain IDs verified 2026-12-06:
  Algorand: https://mainnet-api.algonode.cloud/v2/transactions/params
  VOI:      https://mainnet-api.voi.nodely.dev/v2/transactions/params
  Ethereum: https://etherscan.io/block/0 (genesis hash field, consensus-known)
  Bitcoin:  https://blockstream.info/api/block/000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f
  ARC:      EIP-155 chain ID 5042 (genesis RPC unreachable 2026-12-06; re-verify when available)
  XRPL:     Pending live genesis ledger hash verification

Re-verify AVM/VOI before production deployment:
  curl -s https://mainnet-api.algonode.cloud/v2/transactions/params \\
    | python3 -c "import sys,json; d=json.load(sys.stdin); print(d['genesis-id'], d['genesis-hash'])"
  curl -s https://mainnet-api.voi.nodely.dev/v2/transactions/params \\
    | python3 -c "import sys,json; d=json.load(sys.stdin); print(d['genesis-id'], d['genesis-hash'])"
"""

import base64
import hashlib

# ---------------------------------------------------------------------------
# Verified genesis constants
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
# EVM chain constants (Ethereum, ARC — bound by EIP-155 chain_id)
# ---------------------------------------------------------------------------

ETHEREUM_MAINNET = {
    "chain_id": 1,
    "name": "ethereum",
    # genesis_hash included for documentary reference; habitat uses chain_id
    "genesis_hash_hex": "d4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3",
}

ARC_MAINNET = {
    "chain_id": 5042,
    "name": "arc",
    # genesis RPC unreachable 2026-12-06; habitat uses chain_id only
    # re-verify genesis_hash when RPC becomes available
}

# ---------------------------------------------------------------------------
# Bitcoin constants (UTXO; bound by genesis block hash)
# genesis hash verified live 2026-12-06 via blockstream.info
# ---------------------------------------------------------------------------

BTC_MAINNET = {
    "genesis_id":       "bip122:mainnet",
    "genesis_hash_hex": "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f",
    # Note: Bitcoin block hashes are displayed in reversed byte order; this is
    # the display-order hash (as returned by blockstream.info and all block
    # explorers).  The habitat digest uses these bytes directly.
    "genesis_hash": base64.b64encode(
        bytes.fromhex("000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f")
    ).decode(),
}

# ---------------------------------------------------------------------------
# XRPL constants (pending live genesis ledger hash verification)
# ---------------------------------------------------------------------------

XRPL_MAINNET = {
    "genesis_id":   "xrpl:mainnet",
    "genesis_hash": None,  # TODO: verify via s1.ripple.com ledger index 1
    # Re-verify: curl -s -X POST https://s1.ripple.com:51234
    #   -H 'Content-Type: application/json'
    #   -d '{"method":"ledger","params":[{"ledger_index":1,"binary":false}]}'
    #   | python3 -c "import sys,json; d=json.load(sys.stdin);
    #     print(d['result']['ledger']['ledger_hash'])"
}


# ---------------------------------------------------------------------------
# Factory: AVM and Bitcoin chains (genesis_id + genesis_hash)
# ---------------------------------------------------------------------------

def make_habitat_digest(*, genesis_id: str, genesis_hash_b64: str) -> bytes:
    """Return a 32-byte habitat digest that binds era keys to one chain.

    The digest commits to the genesis ID (string) and the raw genesis hash
    bytes (decoded from base64), separated by a zero byte to prevent any
    concatenation collision.  A collision requires breaking SHA-256 on both
    inputs simultaneously.

    Usage::

        from chain_context import ALGORAND_MAINNET_HABITAT
        from era_kdf import derive_era_key

        key = derive_era_key(
            secret,
            suite_id="bubble-avm-pqc-v1",
            era=0,
            habitat_digest=ALGORAND_MAINNET_HABITAT,
            mlkem_ct_digest=b"\\x00" * 32,
            purpose="seal",
        )
    """
    if not isinstance(genesis_id, str) or not genesis_id:
        raise ValueError("genesis_id must be a non-empty string")
    if "\x00" in genesis_id:
        raise ValueError(
            "genesis_id must not contain null bytes; the null byte is used "
            "as a separator in the preimage and its presence would undermine "
            "the collision-resistance argument")
    try:
        raw = base64.b64decode(genesis_hash_b64)
    except Exception as exc:
        raise ValueError(f"genesis_hash_b64 is not valid base64: {exc}") from exc
    if len(raw) != 32:
        raise ValueError(
            f"genesis hash must decode to 32 bytes, got {len(raw)}")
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
    name is a human-readable label for documentation (e.g. 'ethereum', 'arc');
    it is included in the preimage so habitats from different named chains with
    the same chain_id (impossible for mainnet, possible for testnets) differ.

    Usage::

        from chain_context import ETHEREUM_MAINNET_HABITAT
        from era_kdf import derive_era_key

        key = derive_era_key(
            secret,
            suite_id="bubble-evm-pqc-v1",
            era=0,
            habitat_digest=ETHEREUM_MAINNET_HABITAT,
            mlkem_ct_digest=b"\\x00" * 32,
            purpose="seal",
        )
    """
    if isinstance(chain_id, bool) or not isinstance(chain_id, int) or chain_id <= 0:
        raise ValueError(f"chain_id must be a positive integer, got {chain_id!r}")
    if not isinstance(name, str) or not name or "\x00" in name:
        raise ValueError("name must be a non-empty string without null bytes")
    h = hashlib.sha256()
    h.update(b"evm\x00")
    h.update(chain_id.to_bytes(8, "big"))
    h.update(b"\x00")
    h.update(name.encode("utf-8"))
    return h.digest()


# ---------------------------------------------------------------------------
# Pre-computed habitats for direct import
# ---------------------------------------------------------------------------

ALGORAND_MAINNET_HABITAT: bytes = make_habitat_digest(
    genesis_id=ALGORAND_MAINNET["genesis_id"],
    genesis_hash_b64=ALGORAND_MAINNET["genesis_hash"],
)

VOI_MAINNET_HABITAT: bytes = make_habitat_digest(
    genesis_id=VOI_MAINNET["genesis_id"],
    genesis_hash_b64=VOI_MAINNET["genesis_hash"],
)

ETHEREUM_MAINNET_HABITAT: bytes = make_habitat_digest_evm(
    chain_id=ETHEREUM_MAINNET["chain_id"],
    name=ETHEREUM_MAINNET["name"],
)

ARC_MAINNET_HABITAT: bytes = make_habitat_digest_evm(
    chain_id=ARC_MAINNET["chain_id"],
    name=ARC_MAINNET["name"],
)

BTC_MAINNET_HABITAT: bytes = make_habitat_digest(
    genesis_id=BTC_MAINNET["genesis_id"],
    genesis_hash_b64=BTC_MAINNET["genesis_hash"],
)
