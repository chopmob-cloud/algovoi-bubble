# SPDX-License-Identifier: Apache-2.0
"""bubble_pki.py — PQC-native certificate infrastructure on Bubble primitives.

A Public Key Infrastructure (PKI) layer built directly on the Bubble sandbox
primitives.  It issues ML-DSA-65 + Ed25519 (hybrid) certificates binding a
subject identity to a signing key (and optionally an ML-KEM-768 encapsulation
key), scoped to an epoch-bounded era and a chain habitat digest.

Design grounded in:
  * sign_binding.SignatureBundle — AND-verification, key-role separation,
    context-string binding of suite+era (proven in the public edition);
  * chain_context.make_habitat_digest — 32-byte per-chain binding.

Security properties enforced, each with a covering test. The load-bearing guard of each property is mutation-proven by tools/pki_mutation_check.py — except F10, whose guarantee is structural (keys are exposed only by role, never as one generic public_key) and is proven by test_no_generic_public_key:

  F1  Epoch freshness comes from an EpochSource, never a bare caller integer.
      A source that reports is_authentic() == False is refused, and the epoch
      must fall within the presented leaf's era window.
  F2  Trust anchors are self-signed root BubCerts; the presented chain must
      terminate at a byte-identical anchor, whose own era must cover the epoch.
  F3  The signature algorithm is bound in the TBS ("alg"); an unknown value is
      refused.  A cert signed one way cannot be presented as another.
  F4  The signature context era ("signed_at") is stored and committed, so the
      SignatureBundle context is reconstructed exactly, not guessed.
  F5  Every cert in the chain shares the leaf's habitat; a cross-habitat chain
      is refused.
  F6  Era windows are coherent (0 <= start <= end) at construction AND decode;
      enforced in _validate_common (mutation-proven) — the single gate both
      paths pass through — with BubbleCA._coerce_era pre-validating the same
      window as defence in depth.
  F7  Public-key byte lengths are validated (ML-DSA-65 1952, Ed25519 32,
      ML-KEM-768 1184) before any key operation.
  F8  The CA accepts live key objects (MLDSA65PrivateKey / Ed25519PrivateKey),
      never raw secret bytes, regardless of the sandbox flag.
  F9  The chain is a supplied list; duplicate/cyclic links are refused via a
      visited set, and depth is bounded.
  F10 Keys are exposed by role (signing / encapsulation / classical), never as
      one generic public_key, so a KEM key cannot be used to verify.
  F11 A production CA cannot be constructed without a transparency backend;
      issues are recorded before the cert is returned.  ScittTransparencyBackend
      is a concrete backend recording to any trusted SCITT TS URL (sebbi.pro is
      one option, not a default).
  F12 Identity strings (subject_id, issuer_id, ca_id) are stripped of
      surrounding whitespace; control characters are refused in subject_id
      and issuer_id.
  F15 A second issuance for the same subject and era is refused.
  F16 basicConstraints: a cert is CA or not (is_ca) and may carry a pathLen
      cap.  A non-CA cert cannot occupy a non-leaf chain position, and a
      pathLen violation is refused.  The root is always implicitly a CA.
  F17 Key-usage separation: a BubbleCA whose own certificate is not a CA
      cert refuses to sign anything via issue() (reuses F16's is_ca field,
      no new wire data).
  F18 Suite/algorithm pairing: the suite used to sign or verify is looked
      up from the cert's committed alg, never assumed to be the module's
      bare SIG_SUITE constant, so a future second suite cannot be silently
      mismatched against the wrong alg.
  F20 CRL consultation is an explicit, caller-supplied opt-in to verify_chain
      (absent CRL behaves exactly as before — no silent default).  A CRL
      presented but itself invalid (wrong issuer, wrong habitat, bad
      signature — see bubble_crl.py's C1-C5) fails the WHOLE chain closed,
      never silently treated as "no CRL".  A cert whose digest is listed is
      refused regardless of its own signature validity.
  F21 A caller-configured max_era_span policy cap refuses issuing (issue()
      or self_sign()) a cert whose era window is wider than the cap; no cap
      (None) means no restriction.  The primary mitigation for compromised
      keys is short-lived certs (this), not revocation (F20) — see
      PKI-THREAT-MODEL.md Section 4.

Sandbox reference model only.  No live wiring and no destructive capability
in this module.  Hardware key custody ships separately as the optional
``hsm`` extra (``bubble_hsm_pkcs11``); Stage 4 live issuance is outside the v1.0.0 scope and adopter-owned.
"""

from __future__ import annotations

import hashlib
from typing import Optional, Protocol, Sequence, runtime_checkable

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
import scitt_binding
from bubble_crl import BubCRL, BubCRLError
from suite_registry import Registry, ResurrectionRefused

__all__ = [
    "ALG",
    "SIG_SUITE",
    "BubCert",
    "BubCertError",
    "BubbleCA",
    "EpochSource",
    "FixedEpochSource",
    "TransparencyBackend",
    "ScittTransparencyBackend",
    "SEBBI_PRO_URL",
    "verify_chain",
]

# --- fixed constants -------------------------------------------------------

ALG = "bubble-pki-hybrid-v1"
"""The only signature algorithm this edition can produce or accept (F3)."""

SIG_SUITE = "bubble-pki-v1"
"""SignatureBundle context suite id (matches sign_binding token rules)."""

_KNOWN_ALGS = frozenset({ALG})

# F18: the suite that produced a cert's signature is looked up from its alg,
# never assumed to be the bare SIG_SUITE constant.  Today this is a singleton
# pairing; it is the hook a second suite (crypto agility) attaches to later.
_ALG_SUITE_MAP = {ALG: SIG_SUITE}

# Public-key byte lengths for the primitives bound by ALG (F7).
_MLDSA65_PK_LEN = 1952
_MLKEM768_PK_LEN = 1184
_ED25519_PK_LEN = 32
_HABITAT_LEN = 32

# G3 (crypto-agility wiring): a second suite id over the SAME ML-DSA-65 +
# Ed25519 primitive family -- wire-format agility, not a new primitive.
# Falcon (and any other liboqs-only family) stays excluded; _KNOWN_ALGS is
# untouched by this suite, since it resolves to the one alg this edition
# can produce.
SIG_SUITE_V2 = "bubble-pki-v2"

# G3: suite_id -> (alg, dsa_pk_len, kem_pk_len, ed_pk_len) -- the REVERSE of
# _ALG_SUITE_MAP (which maps alg -> suite_id, for verification). Issuance
# needs this reverse direction plus the primitive shape a suite implies;
# this is a new, small lookup, not a reuse of _ALG_SUITE_MAP as-is (design
# note docs/ROOT-KEY-CUSTODY-DESIGN.md section 1). Every entry here resolves
# to the one alg this edition can produce: both suites are the same
# primitive family, so _KNOWN_ALGS gains nothing from this table existing.
_SUITE_SHAPE = {
    SIG_SUITE: (ALG, _MLDSA65_PK_LEN, _MLKEM768_PK_LEN, _ED25519_PK_LEN),
    SIG_SUITE_V2: (ALG, _MLDSA65_PK_LEN, _MLKEM768_PK_LEN, _ED25519_PK_LEN),
}

# Bumped only when the wire schema changes incompatibly.
_SCHEMA_VERSION = 1

# Hard cap on the number of certs in one chain, and on the depth the decoder
# will accept a caller-supplied value at (F9).
_DEFAULT_MAX_CHAIN_DEPTH = 8


class BubCertError(Exception):
    """Raised for any certificate construction, decode or verification failure."""


def _suite_for_alg(alg: str) -> str:
    """F18: the signature suite pinned to `alg`, refusing an unregistered one.

    A cert's committed alg must resolve to the exact suite that signed it;
    this is the single lookup both signing and verification go through, so
    alg and suite can never silently drift apart once a second suite exists.
    """
    suite = _ALG_SUITE_MAP.get(alg)
    if suite is None:
        raise BubCertError(f"no signature suite registered for algorithm: {alg!r}")
    return suite


def _resolve_suite_shape(suite_id: str) -> tuple[str, int, int, int]:
    """G3: reverse of _suite_for_alg -- suite_id -> (alg, dsa_pk_len,
    kem_pk_len, ed_pk_len). Refuses an unregistered suite_id rather than
    guessing a shape for it.
    """
    shape = _SUITE_SHAPE.get(suite_id)
    if shape is None:
        raise BubCertError(f"no primitive shape registered for suite: {suite_id!r}")
    return shape


def _negotiate_suite(registry, era_start: int) -> tuple[str, int, int, int]:
    """G3 issuance-side suite selection.

    Negotiates the in-service suite for `era_start` and resolves it to its
    (alg, dsa_pk_len, kem_pk_len, ed_pk_len) shape. Exceptions raised by
    `registry.negotiate` (e.g. NoSuiteForEra) propagate verbatim: a registry
    that is wired in and fails to negotiate is a refusal, never a silent
    fall-back to the default alg.

    F22: Registry.shred() is permanent, so a suite reported as shredded must
    never be used to issue, even if something handed it to us as "the
    negotiated suite" -- checked explicitly rather than trusted implicitly.
    """
    suite = registry.negotiate(era_start)
    if suite.status == "shredded":
        raise ResurrectionRefused(
            f"suite {suite.suite_id!r} was shredded and cannot be used to issue (F22)"
        )
    return _resolve_suite_shape(suite.suite_id)


def _check_against_shape(dsa_pk: bytes, ed_pk: bytes, kem_pk: Optional[bytes],
                          shape: tuple[str, int, int, int]) -> None:
    """G3: the key material about to be used must match the negotiated
    suite's declared shape, not just this edition's hardcoded constants."""
    _alg, dsa_len, kem_len, ed_len = shape
    if len(dsa_pk) != dsa_len:
        raise BubCertError(
            f"ML-DSA-65 key is {len(dsa_pk)} bytes; negotiated suite expects {dsa_len}"
        )
    if len(ed_pk) != ed_len:
        raise BubCertError(
            f"Ed25519 key is {len(ed_pk)} bytes; negotiated suite expects {ed_len}"
        )
    if kem_pk is not None and len(kem_pk) != kem_len:
        raise BubCertError(
            f"ml_kem_pk is {len(kem_pk)} bytes; negotiated suite expects {kem_len}"
        )


# --- freshness source (F1) -------------------------------------------------

@runtime_checkable
class EpochSource(Protocol):
    """The PKI's root of freshness.

    A verifier MUST NOT accept a bare integer epoch: any caller could pass a
    value that makes an expired cert current.  Instead the epoch is obtained
    from a source that also reports whether it is authentic.  In the sandbox
    this is FixedEpochSource; in production it is a chain-verified settlement
    round supplied by the caller.
    """

    def current_epoch(self) -> int:
        ...

    def is_authentic(self) -> bool:
        ...


class FixedEpochSource:
    """Sandbox/test epoch source.

    `authentic=True` mirrors a chain-verified settlement round; `authentic=False`
    lets tests prove that an unauthenticated source is refused (F1).
    """

    def __init__(self, epoch: int, *, authentic: bool = True) -> None:
        if isinstance(epoch, bool) or not isinstance(epoch, int) or epoch < 0:
            raise ValueError("epoch must be a non-negative int")
        self._epoch = epoch
        self._authentic = bool(authentic)

    def current_epoch(self) -> int:
        return self._epoch

    def is_authentic(self) -> bool:
        return self._authentic


# --- transparency backend (F11) --------------------------------------------

@runtime_checkable
class TransparencyBackend(Protocol):
    """Append-only issuance log (SCITT-shaped) the CA must record to.

    A production CA cannot exist without one, so a compromised CA cannot issue
    silently: every certificate digest is recorded before the cert is handed
    back.
    """

    def register(self, cert_digest: bytes, cert_bytes: bytes) -> dict:
        ...


# --- concrete SCITT transparency backend (F11) -----------------------------

#: One example of a public SCITT Transparency Service. Any trusted SCITT TS
#: URL works; this constant documents one option, it is not a default.
SEBBI_PRO_URL = "https://sebbi.pro"


class ScittTransparencyBackend:
    """Record every issuance to a SCITT Transparency Service at a caller-chosen
    trusted URL.

    ``base_url`` is the operator's choice, not this module's: any trusted SCITT
    TS works (a self-hosted scittles instance, ``SEBBI_PRO_URL``, or another
    service). ``http`` is an injected callable with the signature

        http(method, url, *, headers, body, timeout) -> (status, headers, body)

    (see :class:`scitt_binding.ScrapiTransport`); ``signing_key`` is the
    Ed25519 key the CA uses as its SCITT identity. ``register`` signs the cert
    bytes as a COSE_Sign1 statement and submits them to ``{base_url}/entries``,
    returning the cert digest and the receipt the TS returned.

    No network call is made by this module itself: the caller supplies ``http``
    so a test double can stand in for the live service.
    """

    def __init__(self, base_url, http, *, signing_key, key_id=None,
                 token=None, poll_interval=1.0, max_attempts=20, timeout=None):
        if not isinstance(signing_key, Ed25519PrivateKey):
            raise BubCertError("signing_key must be an Ed25519PrivateKey")
        self._transport = scitt_binding.ScrapiTransport(
            base_url, http, token=token, poll_interval=poll_interval,
            max_attempts=max_attempts, timeout=timeout)
        self._signing_key = signing_key
        self._key_id = key_id

    def register(self, cert_digest: bytes, cert_bytes: bytes) -> dict:
        stmt = {"cert_digest": cert_digest.hex(), "cert": cert_bytes}
        wire = scitt_binding.sign_statement(self._signing_key, stmt, self._key_id)
        receipt = self._transport.submit(wire)
        return {"cert_digest": cert_digest.hex(), "receipt": receipt}


# --- certificate -----------------------------------------------------------

def _norm_id(value):
    """F12: normalise an identity string by stripping surrounding whitespace, so
    " agent " and "agent" are the same subject.  Case-sensitive exact match is the
    v1 rule (documented in the security plan).  A non-str value passes through
    untouched so the type check in _validate_common raises the proper BubCertError."""
    return value.strip() if isinstance(value, str) else value


def _tbs_map(
    *,
    version: int,
    alg: str,
    subject_id: str,
    dsa_pk: bytes,
    kem_pk: Optional[bytes],
    ed_pk: bytes,
    era_start: int,
    era_end: int,
    signed_at: int,
    habitat: bytes,
    issuer_id: str,
    issuer_digest: Optional[bytes],
    is_ca: bool,
    path_len: Optional[int],
) -> dict:
    """The exact map that gets signed.  Every committed field is present;
    a field omitted here is not committed by the signature."""
    return {
        "v": version,
        "alg": alg,
        "sid": subject_id,
        "dsa_pk": dsa_pk,
        "kem_pk": kem_pk,          # None is encoded as CBOR null and committed
        "ed_pk": ed_pk,
        "era": [era_start, era_end],
        "sat": signed_at,
        "hab": habitat,
        "iid": issuer_id,
        "isd": issuer_digest,      # digest of issuer cert, or None for a root
        "ca": is_ca,               # F16: basicConstraints CA flag
        "pl": path_len,            # F16: basicConstraints pathLen cap, or None
    }


def _validate_common(
    *,
    version: int,
    alg: str,
    subject_id: str,
    dsa_pk: bytes,
    kem_pk: Optional[bytes],
    ed_pk: bytes,
    era_start: int,
    era_end: int,
    signed_at: int,
    habitat: bytes,
    issuer_id: str,
    issuer_digest: Optional[bytes],
    is_ca: bool,
    path_len: Optional[int],
) -> None:
    """Validate types, sizes and coherence before any key operation (F3/F6/F7/F16)."""
    if version != _SCHEMA_VERSION:
        raise BubCertError(f"unsupported schema version: {version}")
    if alg not in _KNOWN_ALGS:
        raise BubCertError(f"unknown algorithm: {alg!r}")
    if not isinstance(subject_id, str) or not subject_id:
        raise BubCertError("subject_id must be a non-empty str")
    if not isinstance(issuer_id, str) or not issuer_id:
        raise BubCertError("issuer_id must be a non-empty str")
    for name in ("subject_id", "issuer_id"):
        val = subject_id if name == "subject_id" else issuer_id
        if any(ord(c) < 0x20 or ord(c) == 0x7F for c in val):
            raise BubCertError(f"{name} must not contain control characters")
    if not isinstance(dsa_pk, (bytes, bytearray)):
        raise BubCertError("dsa_pk must be bytes")
    if len(dsa_pk) != _MLDSA65_PK_LEN:
        raise BubCertError(
            f"dsa_pk must be {_MLDSA65_PK_LEN} bytes for ML-DSA-65 (got {len(dsa_pk)})"
        )
    if kem_pk is not None:
        if not isinstance(kem_pk, (bytes, bytearray)):
            raise BubCertError("kem_pk must be bytes or None")
        if len(kem_pk) != _MLKEM768_PK_LEN:
            raise BubCertError(
                f"kem_pk must be {_MLKEM768_PK_LEN} bytes for ML-KEM-768 (got {len(kem_pk)})"
            )
    if not isinstance(ed_pk, (bytes, bytearray)):
        raise BubCertError("ed_pk must be bytes")
    if len(ed_pk) != _ED25519_PK_LEN:
        raise BubCertError(
            f"ed_pk must be {_ED25519_PK_LEN} bytes for Ed25519 (got {len(ed_pk)})"
        )
    if not isinstance(habitat, (bytes, bytearray)):
        raise BubCertError("habitat must be bytes")
    if len(habitat) != _HABITAT_LEN:
        raise BubCertError(
            f"habitat must be {_HABITAT_LEN} bytes (got {len(habitat)})"
        )
    for name, val in (("era_start", era_start), ("era_end", era_end), ("signed_at", signed_at)):
        if isinstance(val, bool) or not isinstance(val, int):
            raise BubCertError(f"{name} must be an int")
        if val < 0:
            raise BubCertError(f"{name} must be non-negative")
    if era_start > era_end:
        raise BubCertError(
            f"era start ({era_start}) must be <= era end ({era_end})"
        )
    if issuer_digest is not None:
        if not isinstance(issuer_digest, (bytes, bytearray)) or len(issuer_digest) != 32:
            raise BubCertError("issuer_digest must be 32 bytes or None")
    if not isinstance(is_ca, bool):
        raise BubCertError("is_ca must be a bool")
    if path_len is not None:
        if isinstance(path_len, bool) or not isinstance(path_len, int) or path_len < 0:
            raise BubCertError("path_len must be a non-negative int or None")
        if not is_ca:
            raise BubCertError("path_len requires is_ca=True")


class BubCert:
    """An immutable hybrid certificate.

    Private state is stored under underscore names; public keys are exposed
    only by role (F10):
        signing_key_bytes        -> ML-DSA-65 public key (verify signatures)
        encapsulation_key_bytes   -> ML-KEM-768 public key, or None (KEM only)
        classical_key_bytes       -> Ed25519 public key (verify classical half)
    """

    __slots__ = (
        "_v", "_alg", "_sid", "_dsa_pk", "_kem_pk", "_ed_pk",
        "_era_start", "_era_end", "_sat", "_hab", "_iid", "_isd",
        "_is_ca", "_path_len",
        "_ed_sig", "_ml_sig",
    )

    def __init__(
        self,
        *,
        version: int,
        alg: str,
        subject_id: str,
        dsa_pk: bytes,
        kem_pk: Optional[bytes],
        ed_pk: bytes,
        era_start: int,
        era_end: int,
        signed_at: int,
        habitat: bytes,
        issuer_id: str,
        issuer_digest: Optional[bytes],
        is_ca: bool,
        path_len: Optional[int],
        ed_sig: bytes,
        ml_sig: bytes,
    ) -> None:
        subject_id = _norm_id(subject_id)
        issuer_id = _norm_id(issuer_id)
        _validate_common(
            version=version, alg=alg, subject_id=subject_id, dsa_pk=dsa_pk,
            kem_pk=kem_pk, ed_pk=ed_pk, era_start=era_start, era_end=era_end,
            signed_at=signed_at, habitat=habitat, issuer_id=issuer_id,
            issuer_digest=issuer_digest, is_ca=is_ca, path_len=path_len,
        )
        if not isinstance(ed_sig, (bytes, bytearray)) or not ed_sig:
            raise BubCertError("ed_sig must be non-empty bytes")
        if not isinstance(ml_sig, (bytes, bytearray)) or not ml_sig:
            raise BubCertError("ml_sig must be non-empty bytes")
        self._v = version
        self._alg = alg
        self._sid = subject_id
        self._dsa_pk = bytes(dsa_pk)
        self._kem_pk = bytes(kem_pk) if kem_pk is not None else None
        self._ed_pk = bytes(ed_pk)
        self._era_start = era_start
        self._era_end = era_end
        self._sat = signed_at
        self._hab = bytes(habitat)
        self._iid = issuer_id
        self._isd = bytes(issuer_digest) if issuer_digest is not None else None
        self._is_ca = is_ca
        self._path_len = path_len
        self._ed_sig = bytes(ed_sig)
        self._ml_sig = bytes(ml_sig)

    # --- read-only, role-typed accessors (F10) -----------------------------

    @property
    def version(self) -> int:
        return self._v

    @property
    def alg(self) -> str:
        return self._alg

    @property
    def subject_id(self) -> str:
        return self._sid

    @property
    def issuer_id(self) -> str:
        return self._iid

    @property
    def signing_key_bytes(self) -> bytes:
        """ML-DSA-65 public key.  For signature verification only."""
        return self._dsa_pk

    @property
    def encapsulation_key_bytes(self) -> Optional[bytes]:
        """ML-KEM-768 public key, or None.  For key encapsulation only."""
        return self._kem_pk

    @property
    def classical_key_bytes(self) -> bytes:
        """Ed25519 public key.  For verifying the classical signature half."""
        return self._ed_pk

    @property
    def era(self) -> tuple[int, int]:
        return (self._era_start, self._era_end)

    @property
    def signed_at(self) -> int:
        return self._sat

    @property
    def habitat(self) -> bytes:
        return self._hab

    @property
    def issuer_digest(self) -> Optional[bytes]:
        """Digest of the issuer's cert, or None for a self-signed root."""
        return self._isd

    @property
    def is_self_signed(self) -> bool:
        return self._isd is None

    @property
    def is_ca(self) -> bool:
        """F16: whether this cert may sign other certs (basicConstraints)."""
        return self._is_ca

    @property
    def path_len(self) -> Optional[int]:
        """F16: max number of intermediate CAs this cert may have below it
        before the leaf, or None for no cap."""
        return self._path_len

    # --- serialisation -----------------------------------------------------

    def tbs(self) -> bytes:
        """The canonical to-be-signed bytes: every _tbs_map field, including the
        issuer digest link ("isd"); only the two signatures are excluded."""
        d = _tbs_map(
            version=self._v, alg=self._alg, subject_id=self._sid,
            dsa_pk=self._dsa_pk, kem_pk=self._kem_pk, ed_pk=self._ed_pk,
            era_start=self._era_start, era_end=self._era_end, signed_at=self._sat,
            habitat=self._hab, issuer_id=self._iid, issuer_digest=self._isd,
            is_ca=self._is_ca, path_len=self._path_len,
        )
        return cbor2.dumps(d, canonical=True)

    def encode(self) -> bytes:
        """Full canonical encoding, including both signatures."""
        d = _tbs_map(
            version=self._v, alg=self._alg, subject_id=self._sid,
            dsa_pk=self._dsa_pk, kem_pk=self._kem_pk, ed_pk=self._ed_pk,
            era_start=self._era_start, era_end=self._era_end, signed_at=self._sat,
            habitat=self._hab, issuer_id=self._iid, issuer_digest=self._isd,
            is_ca=self._is_ca, path_len=self._path_len,
        )
        d["ed_sig"] = self._ed_sig
        d["ml_sig"] = self._ml_sig
        return cbor2.dumps(d, canonical=True)

    def cert_digest(self) -> bytes:
        """SHA-256 over the full encoded cert (its identity as a chain link)."""
        return hashlib.sha256(self.encode()).digest()

    @classmethod
    def decode(cls, data: bytes) -> "BubCert":
        """Decode and fully validate a cert.  Refuses malformed input."""
        if not isinstance(data, (bytes, bytearray)):
            raise BubCertError("cert data must be bytes")
        try:
            d = cbor2.loads(bytes(data))
        except Exception as exc:  # noqa: BLE001 - any decode fault is a refusal
            raise BubCertError(f"cert is not valid CBOR: {exc}") from exc
        if not hasattr(d, "get"):
            raise BubCertError("cert is not a CBOR map")
        return cls._from_map(d)

    @classmethod
    def _from_map(cls, d) -> "BubCert":
        # cbor2 6.x decodes maps as frozendict; access via .get works on both.
        def need(key):
            if key not in d:
                raise BubCertError(f"cert missing required field: {key}")
            return d[key]

        era = need("era")
        if not isinstance(era, (list, tuple)) or len(era) != 2:
            raise BubCertError("era must be a 2-element array")
        kem = d.get("kem_pk", None)
        isd = d.get("isd", None)
        return cls(
            version=need("v"),
            alg=need("alg"),
            subject_id=need("sid"),
            dsa_pk=need("dsa_pk"),
            kem_pk=bytes(kem) if kem is not None else None,
            ed_pk=need("ed_pk"),
            era_start=era[0],
            era_end=era[1],
            signed_at=need("sat"),
            habitat=need("hab"),
            issuer_id=need("iid"),
            issuer_digest=bytes(isd) if isd is not None else None,
            is_ca=need("ca"),
            path_len=d.get("pl", None),
            ed_sig=need("ed_sig"),
            ml_sig=need("ml_sig"),
        )

    def __eq__(self, other: object) -> bool:
        return isinstance(other, BubCert) and self.encode() == other.encode()

    def __hash__(self) -> int:
        return hash(self.cert_digest())

    def __repr__(self) -> str:
        return (
            f"BubCert(subject_id={self._sid!r}, issuer_id={self._iid!r}, "
            f"era={self.era}, signed_at={self._sat}, "
            f"self_signed={self.is_self_signed})"
        )


# --- certificate authority ------------------------------------------------

class BubbleCA:
    """A hybrid (ML-DSA-65 + Ed25519) certificate authority.

    Private key objects are held, never raw secret bytes (F8).  A production
    CA requires a transparency backend at construction (F11).
    """

    def __init__(
        self,
        ca_id: str,
        ml_dsa_private_key,
        ed25519_private_key,
        habitat: bytes,
        *,
        own_cert: Optional[BubCert] = None,
        transparency: Optional[TransparencyBackend] = None,
        sandbox: bool = False,
    ) -> None:
        if not HYBRID_PQC_AVAILABLE:  # pragma: no cover - toolchain guard
            raise BubCertError(
                "ML-DSA-65 is unavailable in this toolchain; refusing to build a "
                "PKI CA rather than degrade to a classical stand-in (I10)"
            )
        ca_id = _norm_id(ca_id)
        if not isinstance(ca_id, str) or not ca_id:
            raise BubCertError("ca_id must be a non-empty str")
        if not isinstance(habitat, (bytes, bytearray)) or len(habitat) != _HABITAT_LEN:
            raise BubCertError(f"habitat must be {_HABITAT_LEN} bytes")
        software_pair = (isinstance(ml_dsa_private_key, MLDSA65PrivateKey)
                         and isinstance(ed25519_private_key, Ed25519PrivateKey))
        half_pair = (sign_binding.is_signing_half(ml_dsa_private_key)
                     and sign_binding.is_signing_half(ed25519_private_key))
        if not (software_pair or half_pair):
            raise BubCertError(
                "keys must be an MLDSA65PrivateKey/Ed25519PrivateKey pair or "
                "a SigningHalf pair (raw bytes are refused, F8)")
        if half_pair and not software_pair:
            ml_half = ml_dsa_private_key
            ed_half = ed25519_private_key
        else:
            ml_half = sign_binding.SoftwareSigningHalf(ml_dsa_private_key)
            ed_half = sign_binding.SoftwareSigningHalf(ed25519_private_key)
        try:
            ml_pub = ml_half.public_key_bytes()
            ed_pub = ed_half.public_key_bytes()
        except Exception as exc:  # noqa: BLE001 - bad half is a refusal
            raise BubCertError("signing half public key is invalid") from exc
        if not isinstance(ml_pub, (bytes, bytearray)) or len(ml_pub) != 1952:
            raise BubCertError("ML-DSA-65 signing half must expose 1952-byte public key")
        if not isinstance(ed_pub, (bytes, bytearray)) or len(ed_pub) != 32:
            raise BubCertError("Ed25519 signing half must expose 32-byte public key")
        if own_cert is not None and not isinstance(own_cert, BubCert):
            raise BubCertError("own_cert must be a BubCert or None")
        if own_cert is not None:
            try:
                own_ml = own_cert.signing_key_bytes
                own_ed = own_cert.classical_key_bytes
            except Exception as exc:  # noqa: BLE001 - malformed cert is a refusal
                raise BubCertError("own_cert public keys are invalid") from exc
            if bytes(ml_pub) != bytes(own_ml):
                raise BubCertError(
                    "ML-DSA-65 signing half does not match own_cert signing key")
            if bytes(ed_pub) != bytes(own_ed):
                raise BubCertError(
                    "Ed25519 signing half does not match own_cert classical key")
        if not sandbox and transparency is None:
            raise BubCertError(
                "a production CA requires a transparency backend; pass sandbox=True "
                "only for sandbox use"
            )
        self._id = ca_id
        self._ml = ml_dsa_private_key
        self._ed = ed25519_private_key
        self._ml_half = ml_half
        self._ed_half = ed_half
        self._hab = bytes(habitat)
        self._own_cert = own_cert
        self._transparency = transparency
        self._sandbox = bool(sandbox)
        # subject_id -> era_start of the last issuance (F15 misissuance guard)
        self._registry: dict[str, int] = {}

    # --- key objects (never raw secret bytes) ------------------------------

    @classmethod
    def from_private_keys(cls, ca_id, ml_dsa_private_key, ed25519_private_key,
                          habitat, **kwargs) -> "BubbleCA":
        """Primary constructor: takes live cryptography key objects."""
        return cls(ca_id, ml_dsa_private_key, ed25519_private_key, habitat, **kwargs)

    @classmethod
    def from_signing_halves(cls, ca_id, ml_dsa_half, ed25519_half, habitat,
                            **kwargs) -> "BubbleCA":
        """Build a CA from HSM/software SigningHalf objects (no raw bytes)."""
        return cls(ca_id, ml_dsa_half, ed25519_half, habitat, **kwargs)

    @property
    def ca_id(self) -> str:
        return self._id

    @property
    def habitat(self) -> bytes:
        return self._hab

    @property
    def own_cert(self) -> Optional[BubCert]:
        return self._own_cert

    def _dsa_pub(self) -> bytes:
        return self._ml_half.public_key_bytes()

    def _ed_pub(self) -> bytes:
        return self._ed_half.public_key_bytes()

    # --- signing -----------------------------------------------------------

    def self_sign(self, era: tuple[int, int], *, ml_kem_pk: Optional[bytes] = None,
                  max_era_span: Optional[int] = None,
                  suite_registry: Optional[Registry] = None) -> BubCert:
        """Produce a self-signed root certificate (signed_at = 0).

        F16: a root is always implicitly a CA; this cannot be overridden by
        a caller, since a root with no further chain is meaningless.
        F21: max_era_span is an optional caller-configured cap on the era
        window's width.
        G3: suite_registry is an optional crypto-agility hook. Absent (the
        default), behaviour is byte-identical to before this existed: alg
        is the bare ALG constant. When given, the in-service suite for
        era_start is negotiated and resolved (F22: refuses a shredded one)
        and ITS alg and key shapes are used instead.
        """
        era_start, era_end = self._coerce_era(era)
        self._enforce_max_era_span(era_start, era_end, max_era_span)
        if suite_registry is None:
            alg = ALG
        else:
            shape = _negotiate_suite(suite_registry, era_start)
            _check_against_shape(self._dsa_pub(), self._ed_pub(), ml_kem_pk, shape)
            alg = shape[0]
        tbs_map = _tbs_map(
            version=_SCHEMA_VERSION, alg=alg, subject_id=self._id,
            dsa_pk=self._dsa_pub(), kem_pk=ml_kem_pk, ed_pk=self._ed_pub(),
            era_start=era_start, era_end=era_end, signed_at=0,
            habitat=self._hab, issuer_id=self._id, issuer_digest=None,
            is_ca=True, path_len=None,
        )
        tbs = cbor2.dumps(tbs_map, canonical=True)
        ed_sig, ml_sig = self._sign(tbs, signed_at=0, alg=alg)
        cert = BubCert(
            version=_SCHEMA_VERSION, alg=alg, subject_id=self._id,
            dsa_pk=self._dsa_pub(), kem_pk=ml_kem_pk, ed_pk=self._ed_pub(),
            era_start=era_start, era_end=era_end, signed_at=0,
            habitat=self._hab, issuer_id=self._id, issuer_digest=None,
            is_ca=True, path_len=None,
            ed_sig=ed_sig, ml_sig=ml_sig,
        )
        self._own_cert = cert
        return cert

    def issue(
        self,
        subject_id: str,
        ml_dsa_pk: bytes,
        ed_pk: bytes,
        era: tuple[int, int],
        *,
        ml_kem_pk: Optional[bytes] = None,
        is_ca: bool = False,
        path_len: Optional[int] = None,
        max_era_span: Optional[int] = None,
        suite_registry: Optional[Registry] = None,
    ) -> BubCert:
        """Issue a certificate for `subject_id` under this CA.

        Binds the subject to its ML-DSA-65 key (and optional ML-KEM-768 key),
        in this CA's habitat, over the given era.  Records the issuance to the
        transparency backend (production) and the in-memory misissuance registry.

        `is_ca`/`path_len` are basicConstraints for the issued cert (F16); a
        subject intended to issue further certs must be issued with
        is_ca=True.  F17: this CA itself must be a CA cert to perform any
        signing operation at all, regardless of what it is about to issue.
        F21: max_era_span is an optional caller-configured cap on the era
        window's width — the primary revocation mitigation (short-lived
        certs); no cap means no restriction.
        G3: suite_registry is an optional crypto-agility hook. Absent (the
        default), behaviour is byte-identical to before this existed: alg
        is the bare ALG constant. When given, the in-service suite for
        era_start is negotiated and resolved (F22: refuses a shredded one)
        and ITS alg and key shapes are used instead.
        """
        subject_id = _norm_id(subject_id)
        if self._own_cert is None:
            raise BubCertError(
                "CA has no certificate; call self_sign() (root) or pass own_cert"
            )
        if not self._own_cert.is_ca:
            raise BubCertError(
                "CA's own certificate is not a CA cert; refusing to sign (F17 key usage)"
            )
        era_start, era_end = self._coerce_era(era)
        self._enforce_max_era_span(era_start, era_end, max_era_span)
        # F15: refuse a second issuance for the same subject in the same era.
        prev = self._registry.get(subject_id)
        if prev is not None and prev == era_start:
            raise BubCertError(
                f"duplicate issuance: {subject_id!r} already issued for era {era_start}"
            )
        if suite_registry is None:
            alg = ALG
        else:
            shape = _negotiate_suite(suite_registry, era_start)
            _check_against_shape(ml_dsa_pk, ed_pk, ml_kem_pk, shape)
            alg = shape[0]
        issuer_digest = self._own_cert.cert_digest()
        tbs_map = _tbs_map(
            version=_SCHEMA_VERSION, alg=alg, subject_id=subject_id,
            dsa_pk=ml_dsa_pk, kem_pk=ml_kem_pk, ed_pk=ed_pk,
            era_start=era_start, era_end=era_end, signed_at=era_start,
            habitat=self._hab, issuer_id=self._id, issuer_digest=issuer_digest,
            is_ca=is_ca, path_len=path_len,
        )
        tbs = cbor2.dumps(tbs_map, canonical=True)
        ed_sig, ml_sig = self._sign(tbs, signed_at=era_start, alg=alg)
        cert = BubCert(
            version=_SCHEMA_VERSION, alg=alg, subject_id=subject_id,
            dsa_pk=ml_dsa_pk, kem_pk=ml_kem_pk, ed_pk=ed_pk,
            era_start=era_start, era_end=era_end, signed_at=era_start,
            habitat=self._hab, issuer_id=self._id, issuer_digest=issuer_digest,
            is_ca=is_ca, path_len=path_len,
            ed_sig=ed_sig, ml_sig=ml_sig,
        )
        # F11: a production CA records every issuance before returning it.
        if self._transparency is not None:
            self._transparency.register(cert.cert_digest(), cert.encode())
        self._registry[subject_id] = era_start
        return cert

    # --- internals ---------------------------------------------------------

    def _sign(self, tbs: bytes, *, signed_at: int, alg: str = ALG) -> tuple[bytes, bytes]:
        bundle = sign_binding.bundle_from_halves(
            classical_half=self._ed_half, pqc_half=self._ml_half,
            suite_id=_suite_for_alg(alg), era=signed_at, payload=tbs,
        )
        return bundle.classical_sig, bundle.pqc_sig

    @staticmethod
    def _enforce_max_era_span(era_start: int, era_end: int,
                               max_era_span: Optional[int]) -> None:
        """F21: refuse an era window wider than the caller's configured cap.

        No cap (None, the default) means no restriction — this is a caller
        opt-in policy knob, not a hardcoded value: no concrete certificate
        rotation cadence for the three integrations was found in
        chain_context.py or migration_window.py (read as part of this item;
        neither module models a time/rotation cadence), so a library-wide
        default would be invented, not derived.  Short-lived certs (a tight
        max_era_span here) are the PRIMARY revocation mitigation; CRL
        (F19/F20) is secondary/defence-in-depth — see PKI-THREAT-MODEL.md
        Section 4.
        """
        if max_era_span is None:
            return
        if isinstance(max_era_span, bool) or not isinstance(max_era_span, int) or max_era_span < 0:
            raise BubCertError("max_era_span must be a non-negative int or None")
        span = era_end - era_start
        if span > max_era_span:
            raise BubCertError(
                f"era span {span} exceeds max_era_span {max_era_span} (F21 short-lived cert policy)"
            )

    @staticmethod
    def _coerce_era(era) -> tuple[int, int]:
        if not isinstance(era, (list, tuple)) or len(era) != 2:
            raise BubCertError("era must be a (start, end) pair")
        start, end = era
        for name, val in (("era start", start), ("era end", end)):
            if isinstance(val, bool) or not isinstance(val, int) or val < 0:
                raise BubCertError(f"{name} must be a non-negative int")
        if start > end:
            raise BubCertError(f"era start ({start}) must be <= era end ({end})")
        return start, end


# --- verification ---------------------------------------------------------

def _verify_cert_signature(cert: BubCert, issuer: BubCert) -> None:
    """Verify one cert's hybrid signature against the issuer's public keys."""
    try:
        ed_pub = Ed25519PublicKey.from_public_bytes(issuer._ed_pk)  # noqa: SLF001
        ml_pub = MLDSA65PublicKey.from_public_bytes(issuer._dsa_pk)  # noqa: SLF001
    except Exception as exc:  # noqa: BLE001 - invalid key bytes are a refusal
        raise BubCertError("issuer public key is invalid") from exc
    bundle = sign_binding.SignatureBundle(cert._ed_sig, cert._ml_sig)  # noqa: SLF001
    ok = bundle.verify(
        classical_public_key=ed_pub,
        pqc_public_key=ml_pub,
        suite_id=_suite_for_alg(cert.alg),
        era=cert.signed_at,
        payload=cert.tbs(),
    )
    if not ok:
        raise BubCertError(
            f"signature verification failed for subject {cert.subject_id!r}"
        )


def verify_chain(
    chain: Sequence[BubCert],
    *,
    epoch_source: EpochSource,
    trust_anchors: Sequence[BubCert],
    max_chain_depth: int = _DEFAULT_MAX_CHAIN_DEPTH,
    crl: Optional[BubCRL] = None,
) -> dict:
    """Verify a leaf-to-root certificate chain.

    `chain[0]` is the leaf, `chain[-1]` is the root.  Returns a dict describing
    the verified leaf, or raises BubCertError naming the first failed check.

    Checks, in order:
      * the epoch source is authentic (F1) and yields a non-negative int;
      * chain length is within [1, max_chain_depth] (F9);
      * no duplicate/cyclic links (F9);
      * every cert's algorithm is known (F3);
      * every cert shares the leaf's habitat (F5);
      * the chain is contiguous: chain[i].issuer_digest == chain[i+1].cert_digest();
      * the root is self-signed (F2);
      * every non-leaf position is a CA cert, within any pathLen cap (F16);
      * the leaf's era covers the current epoch (F1);
      * the root matches a trust anchor byte-for-byte, and its era covers the
        current epoch (F2);
      * every cert's hybrid signature verifies against its issuer (root: itself);
      * F20: if `crl` is supplied (explicit caller opt-in; default is no
        check at all, same as before this existed), it must validate against
        a CA cert actually present in the chain — fail-closed: an invalid or
        mismatched CRL refuses the WHOLE chain, never silently skipped — and
        no cert's digest may appear in it.
    """
    if not isinstance(epoch_source, EpochSource):
        raise BubCertError("epoch_source must implement EpochSource")
    if not epoch_source.is_authentic():
        raise BubCertError("epoch source is not authentic (F1)")
    epoch = epoch_source.current_epoch()
    if isinstance(epoch, bool) or not isinstance(epoch, int) or epoch < 0:
        raise BubCertError("epoch source returned an invalid epoch")

    if not chain:
        raise BubCertError("chain is empty")
    chain = list(chain)
    for c in chain:
        if not isinstance(c, BubCert):
            raise BubCertError("chain elements must be BubCert")
    if not isinstance(max_chain_depth, int) or max_chain_depth < 1:
        raise BubCertError("max_chain_depth must be a positive int")
    if len(chain) > max_chain_depth:
        raise BubCertError(
            f"chain too deep: {len(chain)} > {max_chain_depth}"
        )

    leaf = chain[0]
    leaf_habitat = leaf._hab  # noqa: SLF001

    # F9: reject duplicate links (a repeated cert is a cycle attempt).
    seen: set[bytes] = set()
    for c in chain:
        d = c.cert_digest()
        if d in seen:
            raise BubCertError("circular chain detected (duplicate cert in chain)")
        seen.add(d)

    # F3 + F5: algorithm and habitat uniform across the chain.
    for c in chain:
        if c._alg not in _KNOWN_ALGS:  # noqa: SLF001
            raise BubCertError(f"unknown algorithm in chain: {c._alg!r}")
        if c._hab != leaf_habitat:  # noqa: SLF001
            raise BubCertError("habitat mismatch in chain")

    # Contiguity: each cert's issuer_digest must equal the next cert's digest.
    for i in range(len(chain) - 1):
        if chain[i]._isd is None:  # noqa: SLF001
            raise BubCertError(
                "chain does not terminate: a non-root cert has no issuer digest"
            )
        if chain[i]._isd != chain[i + 1].cert_digest():  # noqa: SLF001
            raise BubCertError("chain link mismatch: issuer digest does not match")

    root = chain[-1]
    if not root.is_self_signed:
        raise BubCertError("chain does not terminate at a self-signed root")

    # F16: basicConstraints — every non-leaf position must be a CA cert, and
    # a CA's pathLen (if set) bounds the intermediate CAs allowed below it.
    for i in range(1, len(chain)):
        issuer_cert = chain[i]
        if not issuer_cert._is_ca:  # noqa: SLF001
            raise BubCertError(
                f"non-CA cert cannot sign another certificate: {issuer_cert.subject_id!r}"
            )
        if issuer_cert._path_len is not None and (i - 1) > issuer_cert._path_len:  # noqa: SLF001
            raise BubCertError(
                f"pathLen exceeded: {issuer_cert.subject_id!r} allows at most "
                f"{issuer_cert._path_len} intermediate CA(s) below it"  # noqa: SLF001
            )

    # F1: every intermediate CA's own era window must also cover the current
    # epoch (the leaf check below and the root check in F2 do not cover them).
    for i in range(1, len(chain) - 1):
        inter_cert = chain[i]
        if not (inter_cert._era_start <= epoch <= inter_cert._era_end):  # noqa: SLF001
            raise BubCertError(
                f"epoch {epoch} outside intermediate CA era "
                f"{inter_cert._era_start}..{inter_cert._era_end}"  # noqa: SLF001
            )

    # F1: leaf era freshness (epoch must fall within the presented leaf's era).
    if not (leaf._era_start <= epoch <= leaf._era_end):  # noqa: SLF001
        raise BubCertError(
            f"epoch {epoch} outside leaf era {leaf._era_start}..{leaf._era_end}"
        )

    # F2: root must be a configured trust anchor and within its own era.
    if not trust_anchors:
        raise BubCertError("no trust anchors configured")
    anchor_digests = {a.cert_digest() for a in trust_anchors if isinstance(a, BubCert)}
    if root.cert_digest() not in anchor_digests:
        raise BubCertError("untrusted issuer: root does not match a trust anchor")
    if not (root._era_start <= epoch <= root._era_end):  # noqa: SLF001
        raise BubCertError(
            f"trust anchor era {root._era_start}..{root._era_end} does not cover epoch {epoch}"
        )

    # F4 + signatures: verify each link against its issuer (root against itself).
    for i, c in enumerate(chain):
        issuer = chain[i + 1] if i + 1 < len(chain) else c
        _verify_cert_signature(c, issuer)

    # F20: CRL consultation — explicit caller opt-in only; crl=None (the
    # default) behaves exactly as if this block did not exist.
    if crl is not None:
        issuer_for_crl = None
        for c in chain:
            if c._is_ca and c.subject_id == crl.issuer_id:  # noqa: SLF001
                issuer_for_crl = c
                break
        if issuer_for_crl is None:
            raise BubCertError(
                "CRL issuer does not match any CA cert in the chain (F20)"
            )
        try:
            crl.verify_issuer(issuer_for_crl)
        except BubCRLError as exc:
            # Fail-closed: an invalid CRL refuses the whole chain, never
            # silently treated as "no CRL".
            raise BubCertError(f"CRL validation failed (fail-closed): {exc}") from exc
        # F20 freshness binding: a CRL is scoped to one era and its only
        # freshness field is crl.era (bubble_crl.py signs iid/era/hab/rev;
        # no not-before/not-after window field exists in the format or docs).
        # The strictest decidable binding is therefore crl.era == epoch: a
        # CRL issued for any other era is stale (or not yet valid) and is
        # refused rather than silently treated as current.
        if crl.era != epoch:
            raise BubCertError(
                f"CRL era {crl.era} does not match current epoch {epoch} (F20)"
            )
        for c in chain:
            if crl.is_revoked(c.cert_digest()):
                raise BubCertError(f"certificate revoked: {c.subject_id!r} (F20)")

    return {
        "subject_id": leaf.subject_id,
        "signing_key_bytes": leaf.signing_key_bytes,
        "encapsulation_key_bytes": leaf.encapsulation_key_bytes,
        "classical_key_bytes": leaf.classical_key_bytes,
        "era": leaf.era,
        "habitat": leaf.habitat,
        "issuer_id": leaf.issuer_id,
        "chain_depth": len(chain),
    }
