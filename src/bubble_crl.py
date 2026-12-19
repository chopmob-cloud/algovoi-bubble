# SPDX-License-Identifier: Apache-2.0
"""bubble_crl.py — issuer-signed Certificate Revocation List (CRL) for bubble_pki.

F19: an issuer-signed, hybrid-signed (ML-DSA-65 + Ed25519) list of revoked
cert digests, scoped to one habitat and issued at one era.  No OCSP — see
PKI-THREAT-MODEL.md Section 4 for the reasoning (a CRL is a static artifact
with no live signing/availability surface, appropriate for a small consumer
population; short-lived certs, not this module, are the primary revocation
story).  No new cryptographic primitive: signing reuses
sign_binding.bundle_for, the exact hybrid bundle bubble_pki.py's BubCert
already uses and that the KAT already covers (ML-DSA-65 / ML-KEM-768 only).
This module adds no new primitive, only a new signed payload shape and a new
suite id (CRL_SUITE) as a domain separator.

Security properties enforced, each with a covering test. Every load-bearing
guard is mutation-proven by tools/crl_mutation_check.py:

  C1  Only a CA cert (bubble_pki's is_ca, F16/F17) may issue or be trusted
      to have issued a CRL; a non-CA cert is refused both at issuance and
      at verification.
  C2  The signature binds issuer_id, era, habitat and the exact revoked set
      (canonical CBOR); any tamper is caught at signature verification.
  C3  A CRL's habitat must match the issuer cert's habitat; a cross-habitat
      CRL cannot be trusted against that issuer.
  C4  A CRL's claimed issuer_id must match the presented issuer cert's
      subject_id; a CRL cannot be trusted against an unrelated cert.
  C5  Revoked entries are exact 32-byte digests (SHA-256 of a full encoded
      cert); a malformed entry is refused at construction/decode.

Sandbox reference model only.  No live wiring.  Stage 4 (live issuance) is outside the v1.0.0 scope and adopter-owned, the same boundary as bubble_pki.py.
"""

from __future__ import annotations

from typing import Optional, Sequence

import cbor2

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

try:  # I10: a toolchain without ML-DSA-65 must refuse, never degrade.
    from cryptography.hazmat.primitives.asymmetric.mldsa import (
        MLDSA65PrivateKey,
        MLDSA65PublicKey,
    )
    HYBRID_PQC_AVAILABLE = True
except (ImportError, AttributeError):  # pragma: no cover - toolchain guard
    MLDSA65PrivateKey = None  # type: ignore[assignment]
    MLDSA65PublicKey = None  # type: ignore[assignment]
    HYBRID_PQC_AVAILABLE = False

import sign_binding

__all__ = ["BubCRL", "BubCRLError", "CRL_SUITE"]

CRL_SUITE = "bubble-crl-v1"
"""SignatureBundle context suite id for CRLs — distinct from bubble_pki's
SIG_SUITE, since the signed payload shape differs (domain separation)."""

_SCHEMA_VERSION = 1
_HABITAT_LEN = 32  # matches bubble_pki._HABITAT_LEN by convention


class BubCRLError(Exception):
    """Raised for any CRL construction, decode or verification failure."""


def _validate_crl_common(*, issuer_id, era, habitat, revoked) -> None:
    if not isinstance(issuer_id, str) or not issuer_id:
        raise BubCRLError("issuer_id must be a non-empty str")
    if isinstance(era, bool) or not isinstance(era, int) or era < 0:
        raise BubCRLError("era must be a non-negative int")
    if not isinstance(habitat, (bytes, bytearray)) or len(habitat) != _HABITAT_LEN:
        raise BubCRLError(f"habitat must be {_HABITAT_LEN} bytes")
    if not isinstance(revoked, (list, tuple, set, frozenset)):
        raise BubCRLError("revoked must be a sequence of 32-byte digests")
    for d in revoked:
        if not isinstance(d, (bytes, bytearray)) or len(d) != 32:
            raise BubCRLError("each revoked entry must be a 32-byte digest")


def _crl_tbs_map(*, issuer_id: str, era: int, habitat: bytes, revoked) -> dict:
    """The exact map that gets signed.  `revoked` must already be in a
    deterministic (sorted) order so the TBS bytes are reproducible."""
    return {
        "v": _SCHEMA_VERSION,
        "iid": issuer_id,
        "era": era,
        "hab": habitat,
        "rev": list(revoked),
    }


class BubCRL:
    """An immutable, issuer-signed certificate revocation list."""

    __slots__ = ("_issuer_id", "_era", "_habitat", "_revoked", "_ed_sig", "_ml_sig")

    def __init__(self, *, issuer_id: str, era: int, habitat: bytes,
                 revoked: Sequence[bytes], ed_sig: bytes, ml_sig: bytes) -> None:
        revoked = [bytes(d) for d in revoked]
        _validate_crl_common(issuer_id=issuer_id, era=era, habitat=habitat, revoked=revoked)
        if not isinstance(ed_sig, (bytes, bytearray)) or not ed_sig:
            raise BubCRLError("ed_sig must be non-empty bytes")
        if not isinstance(ml_sig, (bytes, bytearray)) or not ml_sig:
            raise BubCRLError("ml_sig must be non-empty bytes")
        self._issuer_id = issuer_id
        self._era = era
        self._habitat = bytes(habitat)
        self._revoked = frozenset(revoked)
        self._ed_sig = bytes(ed_sig)
        self._ml_sig = bytes(ml_sig)

    @property
    def issuer_id(self) -> str:
        return self._issuer_id

    @property
    def era(self) -> int:
        return self._era

    @property
    def habitat(self) -> bytes:
        return self._habitat

    @property
    def revoked_digests(self) -> frozenset:
        return self._revoked

    def is_revoked(self, cert_digest: bytes) -> bool:
        return bytes(cert_digest) in self._revoked

    # --- serialisation -----------------------------------------------------

    def tbs(self) -> bytes:
        d = _crl_tbs_map(issuer_id=self._issuer_id, era=self._era,
                          habitat=self._habitat, revoked=sorted(self._revoked))
        return cbor2.dumps(d, canonical=True)

    def encode(self) -> bytes:
        d = _crl_tbs_map(issuer_id=self._issuer_id, era=self._era,
                          habitat=self._habitat, revoked=sorted(self._revoked))
        d["ed_sig"] = self._ed_sig
        d["ml_sig"] = self._ml_sig
        return cbor2.dumps(d, canonical=True)

    @classmethod
    def decode(cls, data: bytes) -> "BubCRL":
        if not isinstance(data, (bytes, bytearray)):
            raise BubCRLError("CRL data must be bytes")
        try:
            d = cbor2.loads(bytes(data))
        except Exception as exc:  # noqa: BLE001 - any decode fault is a refusal
            raise BubCRLError(f"CRL is not valid CBOR: {exc}") from exc
        if not hasattr(d, "get"):
            raise BubCRLError("CRL is not a CBOR map")

        def need(key):
            if key not in d:
                raise BubCRLError(f"CRL missing required field: {key}")
            return d[key]

        version = need("v")
        if version != _SCHEMA_VERSION:
            raise BubCRLError(f"unsupported CRL schema version: {version}")
        rev = need("rev")
        if not isinstance(rev, (list, tuple)):
            raise BubCRLError("rev must be an array")
        return cls(
            issuer_id=need("iid"), era=need("era"), habitat=need("hab"),
            revoked=[bytes(x) for x in rev],
            ed_sig=need("ed_sig"), ml_sig=need("ml_sig"),
        )

    # --- issuance ------------------------------------------------------

    @classmethod
    def issue(cls, *, issuer_cert, ml_dsa_private_key, ed25519_private_key,
              era: int, revoked: Sequence[bytes]) -> "BubCRL":
        """Issue a CRL on behalf of `issuer_cert` (a bubble_pki.BubCert-shaped
        object, duck-typed to avoid a circular import on bubble_pki).

        C1: `issuer_cert` must be a CA cert.
        """
        if not HYBRID_PQC_AVAILABLE:  # pragma: no cover - toolchain guard
            raise BubCRLError(
                "ML-DSA-65 is unavailable in this toolchain; refusing to issue "
                "a CRL rather than degrade to a classical stand-in (I10)"
            )
        if not getattr(issuer_cert, "is_ca", False):
            raise BubCRLError("CRL issuer cert is not a CA (basicConstraints)")
        software_pair = (isinstance(ml_dsa_private_key, MLDSA65PrivateKey)
                         and isinstance(ed25519_private_key, Ed25519PrivateKey))
        half_pair = (sign_binding.is_signing_half(ml_dsa_private_key)
                     and sign_binding.is_signing_half(ed25519_private_key))
        if not (software_pair or half_pair):
            raise BubCRLError(
                "keys must be an MLDSA65PrivateKey/Ed25519PrivateKey pair or "
                "a SigningHalf pair (raw bytes are refused, F8)")
        if half_pair and not software_pair:
            ed_half = ed25519_private_key
            ml_half = ml_dsa_private_key
        else:
            ed_half = sign_binding.SoftwareSigningHalf(ed25519_private_key)
            ml_half = sign_binding.SoftwareSigningHalf(ml_dsa_private_key)
        try:
            ml_pub = ml_half.public_key_bytes()
            ed_pub = ed_half.public_key_bytes()
        except Exception as exc:  # noqa: BLE001
            raise BubCRLError("signing half public key is invalid") from exc
        if not isinstance(ml_pub, (bytes, bytearray)) or len(ml_pub) != 1952:
            raise BubCRLError("ML-DSA-65 signing half must expose 1952-byte public key")
        if not isinstance(ed_pub, (bytes, bytearray)) or len(ed_pub) != 32:
            raise BubCRLError("Ed25519 signing half must expose 32-byte public key")
        try:
            issuer_ml = issuer_cert.signing_key_bytes
            issuer_ed = issuer_cert.classical_key_bytes
        except Exception as exc:  # noqa: BLE001 - malformed cert is a refusal
            raise BubCRLError("issuer cert public keys are invalid") from exc
        if bytes(ml_pub) != bytes(issuer_ml):
            raise BubCRLError(
                "CRL ML-DSA-65 signing half does not match issuer cert signing key")
        if bytes(ed_pub) != bytes(issuer_ed):
            raise BubCRLError(
                "CRL Ed25519 signing half does not match issuer cert classical key")
        issuer_id = issuer_cert.subject_id
        habitat = issuer_cert.habitat
        revoked = [bytes(d) for d in revoked]
        _validate_crl_common(issuer_id=issuer_id, era=era, habitat=habitat, revoked=revoked)
        tbs_map = _crl_tbs_map(issuer_id=issuer_id, era=era, habitat=habitat,
                                revoked=sorted(revoked))
        tbs = cbor2.dumps(tbs_map, canonical=True)
        bundle = sign_binding.bundle_from_halves(
            classical_half=ed_half, pqc_half=ml_half,
            suite_id=CRL_SUITE, era=era, payload=tbs,
        )
        return cls(issuer_id=issuer_id, era=era, habitat=habitat, revoked=revoked,
                    ed_sig=bundle.classical_sig, ml_sig=bundle.pqc_sig)

    # --- verification --------------------------------------------------

    def verify_issuer(self, issuer_cert) -> None:
        """Verify this CRL was genuinely signed by `issuer_cert`.

        Fail-closed: raises BubCRLError on ANY mismatch (not a CA, wrong
        habitat, wrong issuer_id, bad signature) rather than returning a
        boolean a caller could ignore.  Order: C1, C3, C4, C2.
        """
        if not getattr(issuer_cert, "is_ca", False):
            raise BubCRLError("CRL issuer is not a CA (basicConstraints)")
        if issuer_cert.habitat != self._habitat:
            raise BubCRLError("CRL habitat does not match issuer cert habitat")
        if issuer_cert.subject_id != self._issuer_id:
            raise BubCRLError("CRL issuer_id does not match issuer cert subject_id")
        try:
            ed_pub = Ed25519PublicKey.from_public_bytes(issuer_cert.classical_key_bytes)
            ml_pub = MLDSA65PublicKey.from_public_bytes(issuer_cert.signing_key_bytes)
        except Exception as exc:  # noqa: BLE001 - invalid key bytes are a refusal
            raise BubCRLError("issuer cert public key is invalid") from exc
        bundle = sign_binding.SignatureBundle(self._ed_sig, self._ml_sig)
        ok = bundle.verify(
            classical_public_key=ed_pub, pqc_public_key=ml_pub,
            suite_id=CRL_SUITE, era=self._era, payload=self.tbs(),
        )
        if not ok:
            raise BubCRLError("CRL signature verification failed")
