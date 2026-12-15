# SPDX-License-Identifier: Apache-2.0
"""composite_authority.py — era-bound threshold-composite authority (sandbox reference model).

The authority is the element the ERA cannot lose.  An authority act (issue,
revoke, admit-merge) is valid only when k of n registered lineages each present
an era-bound proof: a hybrid SignatureBundle signature over the act's
challenge, made in the current authentic era.  One lineage alone authorises
nothing — "1 ERA is not enough" — and a proof from a stale era, an
unauthenticated source, an unregistered lineage or a tampered signature is
refused.

Why this honours the core:
  * ERA is the anchor: the proof's validity is bound to the era via the
    sign_binding context string ("bubble-sig-v1|<suite>|era=<era>"), so a
    captured or old-era proof cannot be replayed — verify reconstructs the
    message with the CURRENT authentic era and fails closed.  Within one era
    the challenge itself is the replay bound: a caller that reuses the same
    challenge leaves proofs replayable for the life of that era, so it must
    put a unique nonce in the challenge.
  * Composition: k-of-n means authority strength grows with the number of
    lineages that must cooperate; no single lineage can authorise alone.
  * Biological merge alignment: this is the authority layer a future merge is
    gated on — two bubbles (lineages) must co-sign, mirroring "merge when its
    key matches another bubble".

Almost no new crypto surface: signing/verification reuses the audited
sign_binding primitives (era-bound context string, AND-verification that
refuses one key occupying both roles); the epoch gate reuses the same
EpochSource protocol as bubble_pki (F1: an unauthenticated source is refused).

Sandbox reference model only; keys are generated in-memory by callers.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Iterable, List, Sequence

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
try:
    from cryptography.hazmat.primitives.asymmetric import mldsa as _mldsa
except ImportError:  # backend absent: the I10 guards below then fail closed
    _mldsa = None

import sign_binding
from bubble_pki import EpochSource

__all__ = [
    "AUTHORITY_SUITE",
    "AuthorityError",
    "AuthorityProof",
    "CompositeAuthority",
    "Lineage",
]

# A distinct suite token: authority proofs must not be replayable as data
# keys or as PKI signature material.
AUTHORITY_SUITE = "bubble-authority-v1"

# Protocol constants (not tunables): Ed25519 public key is 32 bytes (RFC 8032);
# ML-DSA-65 public key is 1952 bytes (FIPS 204).  Lengths are validated so a
# malformed registered key fails closed instead of reaching verify().
_ED25519_PK_LEN = 32
_MLDSA65_PK_LEN = 1952

if _mldsa is not None:
    _MLDSA65_PK = _mldsa.MLDSA65PublicKey
else:  # pragma: no cover - exercised only on a toolchain without ML-DSA
    _MLDSA65_PK = None


class AuthorityError(Exception):
    """Refusal raised by the composite authority.  Fail closed, never degrade."""


def _check_pk_bytes(value: object, length: int, what: str) -> bytes:
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise AuthorityError(f"{what} must be bytes, got {type(value).__name__}")
    raw = bytes(value)
    if len(raw) != length:
        raise AuthorityError(
            f"{what} must be exactly {length} bytes, got {len(raw)}")
    return raw


@dataclass(frozen=True)
class Lineage:
    """One registered lineage: its current verification key material.

    ``classical_pk`` is an Ed25519 public key; ``pqc_pk`` an ML-DSA-65 public
    key.  Both are required — the authority verifies hybrid (AND) proofs, so a
    lineage that can present only one half cannot prove.
    """

    lineage_id: str
    classical_pk: bytes
    pqc_pk: bytes

    def __post_init__(self) -> None:
        if not isinstance(self.lineage_id, str) or not self.lineage_id:
            raise AuthorityError("lineage_id must be a non-empty str")
        if any(ord(c) < 0x20 or ord(c) == 0x7F for c in self.lineage_id):
            raise AuthorityError("lineage_id must not contain control characters")
        # Frozen dataclass: use object.__setattr__ to normalise to bytes.
        object.__setattr__(self, "classical_pk",
                           _check_pk_bytes(self.classical_pk, _ED25519_PK_LEN,
                                           "classical_pk"))
        object.__setattr__(self, "pqc_pk",
                           _check_pk_bytes(self.pqc_pk, _MLDSA65_PK_LEN, "pqc_pk"))


@dataclass(frozen=True)
class AuthorityProof:
    """A lineage's presented proof: its hybrid signature over the challenge.

    ``pqc_sig`` may be None (a lineage that failed to produce its PQC half);
    such a proof is not a hybrid proof and is refused at verification.
    """

    lineage_id: str
    classical_sig: bytes
    pqc_sig: bytes | None


class CompositeAuthority:
    """k-of-n era-bound composite authority over registered lineages.

    ``authorize(challenge, proofs)`` returns a result dict only when at least
    ``threshold`` DISTINCT registered lineages each present a valid era-bound
    hybrid signature over ``challenge`` in the current authentic era;
    otherwise it raises AuthorityError.  An unauthenticated epoch source is
    refused before any proof is examined (F1).
    """

    def __init__(self, *, lineages: Iterable[Lineage], threshold: int,
                 epoch_source: EpochSource, suite_id: str = AUTHORITY_SUITE) -> None:
        if _MLDSA65_PK is None:
            raise AuthorityError(
                "ML-DSA-65 is unavailable in this toolchain; refusing rather "
                "than degrading to a classical authority (I10)")
        rows = list(lineages)
        if not rows:
            raise AuthorityError("authority requires at least one lineage")
        by_id: Dict[str, Lineage] = {}
        seen_classical: set = set()
        seen_pqc: set = set()
        for row in rows:
            if not isinstance(row, Lineage):
                raise AuthorityError(
                    f"lineages must be Lineage instances, got {type(row).__name__}")
            if row.lineage_id in by_id:
                raise AuthorityError(
                    f"duplicate lineage_id: {row.lineage_id!r}")
            # Key uniqueness: one key registered under two ids would hand a
            # single holder two votes, defeating the k-of-n composite property.
            if row.classical_pk in seen_classical:
                raise AuthorityError(
                    f"lineage {row.lineage_id!r} reuses a classical key already "
                    "registered under another lineage")
            seen_classical.add(row.classical_pk)
            if row.pqc_pk in seen_pqc:
                raise AuthorityError(
                    f"lineage {row.lineage_id!r} reuses a PQC key already "
                    "registered under another lineage")
            seen_pqc.add(row.pqc_pk)
            by_id[row.lineage_id] = row
        if not isinstance(threshold, int) or isinstance(threshold, bool):
            raise AuthorityError(f"threshold must be an int, got {type(threshold).__name__}")
        if threshold < 1 or threshold > len(by_id):
            raise AuthorityError(
                f"threshold must satisfy 1 <= threshold <= {len(by_id)}, got {threshold}")
        # Validate the suite token through the audited context string so a bad
        # token fails closed here, not silently inside verify().
        try:
            sign_binding.context_string(suite_id=suite_id, era=0)
        except (ValueError, TypeError) as exc:
            raise AuthorityError(f"invalid suite_id: {exc}") from exc
        self._lineages = by_id
        self._threshold = threshold
        self._epoch_source = epoch_source
        self._suite_id = suite_id

    @property
    def threshold(self) -> int:
        return self._threshold

    def authorize(self, challenge: bytes,
                  proofs: Iterable[AuthorityProof]) -> dict:
        """Authorise an act iff >= threshold distinct lineages co-sign it.

        Returns ``{"authorized": True, "era": int, "lineages": [...],
        "threshold": int}``.  Raises AuthorityError on any refusal:
        unauthenticated source, empty challenge, non-AuthorityProof element,
        unknown lineage, fewer than threshold distinct valid co-signers.
        """
        if not isinstance(challenge, bytes) or not challenge:
            raise AuthorityError("challenge must be non-empty bytes")
        # F1: the era gate is checked before any proof is examined.  A broken
        # or hostile epoch source raises instead of answering; that refusal is
        # converted to AuthorityError so the contract stays uniform.
        try:
            authentic = self._epoch_source.is_authentic()
        except Exception as exc:
            raise AuthorityError(
                f"epoch source raised on is_authentic: {exc}") from exc
        if authentic is not True:
            raise AuthorityError("epoch source is not authentic (F1)")
        try:
            era = self._epoch_source.current_epoch()
        except Exception as exc:
            raise AuthorityError(
                f"epoch source raised on current_epoch: {exc}") from exc
        if not isinstance(era, int) or isinstance(era, bool) or era < 0:
            raise AuthorityError(f"epoch source yielded a non-era value: {era!r}")

        # A non-iterable or raising proofs argument is a refusal, not a
        # crash: convert it so the contract stays uniformly AuthorityError.
        try:
            presented = [p for p in proofs]
        except Exception as exc:
            raise AuthorityError(
                f"proofs must be an iterable of AuthorityProof: {exc}") from exc
        valid_ids: List[str] = []
        for proof in presented:
            if not isinstance(proof, AuthorityProof):
                raise AuthorityError(
                    f"proofs must be AuthorityProof instances, got {type(proof).__name__}")
            if not isinstance(proof.lineage_id, str):
                # Refuse, never leak a TypeError from the registry lookup.
                raise AuthorityError(
                    f"proof.lineage_id must be a str, got "
                    f"{type(proof.lineage_id).__name__}")
            lineage = self._lineages.get(proof.lineage_id)
            if lineage is None:
                # An unregistered lineage is an attack signal: refuse outright.
                raise AuthorityError(f"unregistered lineage: {proof.lineage_id!r}")
            if self._verify(proof, lineage, challenge=challenge, era=era):
                # A lineage counts once toward the threshold, however many
                # proofs it presents.
                if proof.lineage_id not in valid_ids:
                    valid_ids.append(proof.lineage_id)

        if len(valid_ids) < self._threshold:
            raise AuthorityError(
                f"composite authority requires {self._threshold} of "
                f"{len(self._lineages)} lineages; only {len(valid_ids)} "
                f"presented a valid era-bound proof")

        return {
            "authorized": True,
            "era": era,
            "lineages": sorted(valid_ids),
            "threshold": self._threshold,
        }

    def _verify(self, proof: AuthorityProof, lineage: Lineage, *,
                challenge: bytes, era: int) -> bool:
        """Verify one proof against its lineage's current keys in the current era.

        Fail closed on malformed input: a ValueError/TypeError from key parsing
        or argument typing is a refusal, never a pass. Any other exception (an
        unexpected crash) propagates instead of being scored as an invalid proof,
        so a broken verifier is distinguishable from a rejected signature.
        """
        if _MLDSA65_PK is None:
            return False
        try:
            classical_pub = Ed25519PublicKey.from_public_bytes(lineage.classical_pk)
            pqc_pub = _MLDSA65_PK.from_public_bytes(lineage.pqc_pk)
            bundle = sign_binding.SignatureBundle(proof.classical_sig, proof.pqc_sig)
            # `is True` so a future non-bool truthy return from sign_binding
            # can never count as a pass; verify() returns a real bool today.
            return bundle.verify(
                classical_public_key=classical_pub,
                pqc_public_key=pqc_pub,
                suite_id=self._suite_id,
                era=era,
                payload=challenge,
            ) is True
        except (ValueError, TypeError):
            return False