# SPDX-License-Identifier: Apache-2.0
"""root_custody.py — root-key rotation custody controls (G1).

Models a root-key rotation as a composite-authority act, exactly per
``docs/ROOT-KEY-CUSTODY-DESIGN.md`` §2: not a single CA self-operation, but
a k-of-n lineage co-sign over a challenge that commits to the old root's
identity and the proposed new keys.

This module shapes the challenge and nothing else.  Threshold counting,
era-binding, distinct-lineage dedup and hybrid signature verification are
100% ``composite_authority.CompositeAuthority``'s job, already mutation-proven
by ``tools/authority_mutation_check.py``.  ``approve_rotation`` does not catch,
wrap or reinterpret anything the authority raises or returns — it delegates.

Zero new cryptographic primitive: this module only hashes (domain-separated,
length-prefixed framing) to shape the challenge; it signs and verifies
nothing itself.
"""

from __future__ import annotations

import hashlib
from typing import Iterable

from composite_authority import AuthorityProof, CompositeAuthority

__all__ = ["propose_rotation", "approve_rotation"]

# Domain separation: a rotation challenge can never collide with a challenge
# built for some other authority act that happens to concatenate similar bytes.
_DOMAIN = b"bubble-root-rotation-v1"


def _field(value: bytes) -> bytes:
    """Length-prefix one field so concatenation is unambiguous.

    Without a length prefix, (short_digest + long_pk) and
    (long_digest + short_pk) could be crafted to collide on raw concatenation;
    the 8-byte big-endian length makes the split of each field unambiguous.
    """
    return len(value).to_bytes(8, "big") + value


def propose_rotation(old_root_cert, new_classical_pk: bytes, new_pqc_pk: bytes,
                      *, nonce: bytes) -> bytes:
    """Build the rotation challenge binding the old root, both new keys and a nonce.

    The challenge commits to ``old_root_cert.cert_digest()`` (so a proof
    cannot be replayed against a different root's rotation), both proposed
    new public keys (so a co-signer's proof is over the exact keys being
    proposed, not a substitutable pair), and ``nonce``.

    ``nonce`` is mandatory, not optional: ``composite_authority.py``'s own
    docstring states the replay bound is the challenge itself within an
    era — a caller that reused the same challenge would leave proofs
    replayable for the life of that era. A rotation-proposal helper that
    forgot the nonce would build an unaudited weakness on top of an audited
    primitive, so a missing or empty nonce is refused here rather than left
    to the caller to remember.
    """
    old_digest = old_root_cert.cert_digest()
    if not isinstance(old_digest, (bytes, bytearray)) or not old_digest:
        raise ValueError(
            "old_root_cert.cert_digest() must return non-empty bytes")
    if not isinstance(new_classical_pk, (bytes, bytearray)) or not new_classical_pk:
        raise ValueError("new_classical_pk must be non-empty bytes")
    if not isinstance(new_pqc_pk, (bytes, bytearray)) or not new_pqc_pk:
        raise ValueError("new_pqc_pk must be non-empty bytes")
    if not isinstance(nonce, (bytes, bytearray)) or not nonce:
        raise ValueError("nonce is mandatory and must be non-empty bytes")
    return hashlib.sha256(
        _field(_DOMAIN)
        + _field(bytes(old_digest))
        + _field(bytes(new_classical_pk))
        + _field(bytes(new_pqc_pk))
        + _field(bytes(nonce))
    ).digest()


def approve_rotation(authority: CompositeAuthority, challenge: bytes,
                      proofs: Iterable[AuthorityProof]) -> dict:
    """Approve a proposed rotation by delegating entirely to the authority.

    Does nothing but call ``authority.authorize(challenge, proofs)`` and
    propagate its result or its ``AuthorityError`` verbatim. No threshold
    counting, era-binding, or signature verification happens here — that is
    ``CompositeAuthority``'s job alone, inherited by composition.
    """
    return authority.authorize(challenge, proofs)
