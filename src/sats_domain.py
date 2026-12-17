# SPDX-License-Identifier: Apache-2.0
"""Domain-separation framing for signed artefacts.

Each signed payload is framed as MAGIC || 4-byte big-endian tag length || tag || canonical data,
with distinct tags for root, manifest, block and nonce artefacts.
"""
from __future__ import annotations

import struct
from typing import Dict

# --------------------------------------------------------------------------- #
# Public constants
# --------------------------------------------------------------------------- #

MAGIC: bytes = b"SATSD1"

# Tags for the four artefact kinds. Values are non‑empty strings and must be distinct.
TAGS: Dict[str, str] = {
    "root": "root",
    "manifest": "manifest",
    "block": "block",
    "nonce": "nonce",
}

# --------------------------------------------------------------------------- #
# Exceptions
# --------------------------------------------------------------------------- #

class DomainTagError(ValueError):
    """Raised when an unknown artefact kind is supplied to the domain‑separation helpers."""
    pass

# --------------------------------------------------------------------------- #
# Helper utilities
# --------------------------------------------------------------------------- #

def _tag_bytes(kind: str) -> bytes:
    """Return the tag for *kind* as UTF‑8 bytes, raising DomainTagError if unknown."""
    try:
        tag_str = TAGS[kind]
    except KeyError as exc:
        raise DomainTagError(f"unknown kind: {kind!r}") from exc
    return tag_str.encode("utf-8")

def _framed_data(kind: str, canonical: bytes) -> bytes:
    """
    Build the byte sequence that is actually signed/verified:
        MAGIC || 4‑byte big‑endian length || tag || canonical
    """
    tag = _tag_bytes(kind)
    length_prefix = struct.pack(">I", len(tag))
    return MAGIC + length_prefix + tag + canonical

# --------------------------------------------------------------------------- #
# Public API
# --------------------------------------------------------------------------- #

def tag_for(kind: str) -> bytes:
    """
    Return the raw tag bytes for *kind*.
    Raises DomainTagError if *kind* is not one of the supported artefact types.
    """
    return _tag_bytes(kind)

def sign(priv_key, kind: str, canonical: bytes) -> bytes:
    """
    Sign *canonical* data under the domain of *kind* using *priv_key*.
    The data that is signed is the framed representation described in the module docstring.
    Returns the raw signature bytes.
    """
    data = _framed_data(kind, canonical)
    return priv_key.sign(data)

def verify(pub_key, kind: str, canonical: bytes, signature: bytes) -> bool:
    """
    Verify that *signature* is a valid signature over *canonical* data under the domain *kind*
    using *pub_key*. Returns True on success, False otherwise.
    """
    data = _framed_data(kind, canonical)
    try:
        pub_key.verify(signature, data)
        return True
    except Exception:
        return False
