from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Dict

# ----------------------------------------------------------------------
# Constants
# ----------------------------------------------------------------------
MAGIC: bytes = b"BBL1"
VERSION: int = 1
# Expected fields in the JSON body (sorted for deterministic output)
FIELDS = (
    "version",
    "epoch",
    "window",
    "policy",
    "habitat_digest",
    "chain_anchor",
    "issued_day",
)

# A sane upper bound for the JSON body size – prevents allocating absurd buffers.
_MAX_BODY_LEN = 4096


# ----------------------------------------------------------------------
# Exceptions
# ----------------------------------------------------------------------
class HeaderError(ValueError):
    """Raised for any parsing or verification problem with a bubble header."""
    pass


# ----------------------------------------------------------------------
# Data structure
# ----------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class Header:
    version: int
    epoch: int
    window: int
    policy: str
    habitat_digest: str
    chain_anchor: str
    issued_day: int


# ----------------------------------------------------------------------
# Helper utilities
# ----------------------------------------------------------------------
def _ensure_fields(body: Dict[str, Any]) -> None:
    """Validate that the JSON body contains exactly the expected fields."""
    body_keys = set(body.keys())
    expected_keys = set(FIELDS)
    if body_keys != expected_keys:
        missing = expected_keys - body_keys
        extra = body_keys - expected_keys
        parts = []
        if missing:
            parts.append(f"missing fields: {', '.join(sorted(missing))}")
        if extra:
            parts.append(f"extra fields: {', '.join(sorted(extra))}")
        raise HeaderError("; ".join(parts))


def _json_body(header: Header) -> bytes:
    """Serialize a Header into a deterministic JSON byte string."""
    # Build a plain dict preserving the field order (sorted_keys will reorder anyway)
    data = {
        "version": header.version,
        "epoch": header.epoch,
        "window": header.window,
        "policy": header.policy,
        "habitat_digest": header.habitat_digest,
        "chain_anchor": header.chain_anchor,
        "issued_day": header.issued_day,
    }
    # Compact representation, deterministic ordering
    return json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


# ----------------------------------------------------------------------
# Public API
# ----------------------------------------------------------------------
def encode(h: Header) -> bytes:
    """
    Encode a Header into the binary frame:
        MAGIC | 4‑byte big‑endian length | JSON body
    """
    if h.version != VERSION:
        raise HeaderError(f"unsupported version {h.version}")

    body = _json_body(h)
    body_len = len(body)

    if body_len == 0 or body_len > _MAX_BODY_LEN:
        raise HeaderError("implausible body length")

    length_bytes = body_len.to_bytes(4, "big")
    return MAGIC + length_bytes + body


def decode(blob: bytes) -> Header:
    """
    Decode a binary frame into a Header, performing strict validation.
    """
    # Basic size checks
    min_len = len(MAGIC) + 4  # magic + length field
    if len(blob) < min_len:
        raise HeaderError("blob too short")

    # Magic verification
    if not blob.startswith(MAGIC):
        raise HeaderError("invalid magic")

    # Extract length
    length_bytes = blob[len(MAGIC) : len(MAGIC) + 4]
    body_len = int.from_bytes(length_bytes, "big")

    if body_len == 0 or body_len > _MAX_BODY_LEN:
        raise HeaderError("implausible body length")

    expected_total = len(MAGIC) + 4 + body_len
    if len(blob) != expected_total:
        raise HeaderError("blob length mismatch (truncation or trailing bytes)")

    # Parse JSON body
    body_bytes = blob[len(MAGIC) + 4 : expected_total]
    try:
        body = json.loads(body_bytes.decode("utf-8"))
    except Exception as exc:
        raise HeaderError(f"invalid JSON body: {exc}") from exc

    if not isinstance(body, dict):
        raise HeaderError("JSON body is not an object")

    # Field validation
    _ensure_fields(body)

    # Version check (must match the constant)
    if body.get("version") != VERSION:
        raise HeaderError(f"unsupported version {body.get('version')}")

    # Construct Header
    try:
        header = Header(
            version=body["version"],
            epoch=body["epoch"],
            window=body["window"],
            policy=body["policy"],
            habitat_digest=body["habitat_digest"],
            chain_anchor=body["chain_anchor"],
            issued_day=body["issued_day"],
        )
    except Exception as exc:
        raise HeaderError(f"invalid field types: {exc}") from exc

    return header


def verify(
    blob: bytes,
    *,
    current_epoch: int,
    policy_window: int,
    habitat_digest: str,
    chain_anchor: str,
) -> Header:
    """
    Verify a header against the supplied policy parameters.

    Checks (in order):
        1. chain_anchor matches
        2. habitat_digest matches
        3. era freshness: current_epoch must be <= epoch + min(window, policy_window)

    Returns the decoded Header on success; raises HeaderError on any failure.
    """
    header = decode(blob)

    # Chain anchor check
    if header.chain_anchor != chain_anchor:
        raise HeaderError(f"chain anchor mismatch (expected {chain_anchor}, got {header.chain_anchor})")

    # Habitat digest check – the error message must contain the word "habitat"
    if header.habitat_digest != habitat_digest:
        raise HeaderError(
            f"habitat digest mismatch (expected {habitat_digest}, got {header.habitat_digest})"
        )

    # Era freshness check
    effective_window = min(header.window, policy_window)
    expiry_epoch = header.epoch + effective_window
    if current_epoch > expiry_epoch:
        raise HeaderError(
            f"era expired: current epoch {current_epoch} exceeds allowed up to {expiry_epoch}"
        )

    return header
