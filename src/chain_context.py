"""chain_context.py -- Bubble framework chain context for Algorand and VOI.

Provides habitat digest construction so era keys derived on Algorand mainnet
are cryptographically distinct from those derived on VOI mainnet, even when
the same secret material is used.

The habitat_digest is passed to era_kdf.derive_era_key() as the
chain-binding field.  Changing the chain changes every era key derived from
it -- an era key minted on VOI cannot be replayed on Algorand.

Genesis values verified live from public node APIs 2026-12-06:
  Algorand: https://mainnet-api.algonode.cloud/v2/transactions/params
  VOI:      https://mainnet-api.voi.nodely.dev/v2/transactions/params

Re-verify before production deployment:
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
# Habitat digest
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
