# SPDX-License-Identifier: Apache-2.0
"""sign_binding.py — executable model of charter v0.2 P2 sub-claims.

Two sub-claims, tested here:
(a) AND-verification: an envelope carries BOTH a classical signature and a
    PQC signature; verification requires BOTH to pass. A classical-only
    forgery (attacker breaks the classical scheme but holds no PQC key)
    fails verification even though the classical half is intact.
(b) Distinct context strings: each signature binds
    context = "bubble-sig-v1|suite_id|era=N", so a signature produced in
    one context cannot be transferred to another era or suite. When the two
    halves use different schemes, one scheme's signature cannot be replayed
    as the other half; that separation is not enforced by the context string
    alone, so a caller must pass distinct keys for the two roles.

Real asymmetric primitives: the classical half is Ed25519; the PQC half
is a genuine ML-DSA-65 key (A2 real-hybrid upgrade, 2026-12-05) via
new_pqc_key() / pqc_key_from_seed(). The frozen v2 corpus still exercises
the original structural model (Ed25519 standing in for both halves) and
keeps passing unchanged; the sub-claims under test are the verification
STRUCTURE (AND, context binding) — now backed by a real PQC scheme.

Sandbox reference model only; no live keys are handled here.
"""

from __future__ import annotations

import hashlib
import re

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

try:  # I10: a toolchain without ML-DSA-65 must reach the conform gate as
    # FAIL — never crash on import, never silently degrade to a classical
    # stand-in (charter I10; external review 2026-12-05).
    from cryptography.hazmat.primitives.asymmetric import mldsa as _mldsa
    HYBRID_PQC_AVAILABLE = True
except ImportError:
    _mldsa = None
    HYBRID_PQC_AVAILABLE = False

# \Z (absolute end) not $ — `$` would accept a trailing newline, letting a
# crafted suite_id slip past the token check (external review 2026-12-05).
_SUITE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")


def context_string(*, suite_id: str, era: int) -> str:
    """The context every signature binds: suite + era, nothing else.

    Hardened (Stage 3): suite_id must be a plain token and era must be a
    non-negative int, so the '|' and 'era=' separators can never be forged
    inside a field — two distinct (suite, era) pairs cannot produce the
    same context string, and a signature made in one context cannot be
    replayed into another by crafting field values.
    """
    if not isinstance(suite_id, str) or not _SUITE_ID_RE.match(suite_id):
        # The offending value is deliberately NOT embedded: error text can
        # reach logs, and a crafted suite_id must not be echoed back.
        raise ValueError(
            "suite_id is not a valid token (allowed: [A-Za-z0-9._-], "
            "1-64 chars; separators are not permitted inside fields)")
    if isinstance(era, bool) or not isinstance(era, int) or era < 0:
        raise ValueError("era must be a non-negative int")
    return f"bubble-sig-v1|{suite_id}|era={era}"


def _message(*, suite_id: str, era: int, payload: bytes) -> bytes:
    ctx = context_string(suite_id=suite_id, era=era).encode()
    return ctx + hashlib.sha256(payload).digest()


def new_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


def new_pqc_key():
    """A genuine ML-DSA-65 key from the library CSPRNG (A2 real hybrid).

    Refuses with RuntimeError when the toolchain lacks ML-DSA-65 — I10:
    never degrade to a classical stand-in, never skip. Production keys
    come from here; seeded keys exist only for frozen vectors.
    """
    if _mldsa is None:
        raise RuntimeError(
            "ML-DSA-65 is unavailable in this toolchain; refusing rather "
            "than degrading to a classical stand-in (I10)")
    return _mldsa.MLDSA65PrivateKey.generate()


def pqc_key_from_seed(seed: bytes):
    """Deterministic ML-DSA-65 key from a 32-byte seed.

    FOR FROZEN CONFORMANCE VECTORS ONLY (Rule 3: seed -> public-key bytes
    are deterministic and may be frozen; ML-DSA signature bytes are
    randomized and are never frozen). A wrong-length or non-bytes seed
    raises ValueError — fail closed, never truncate or pad.
    """
    if _mldsa is None:
        raise RuntimeError(
            "ML-DSA-65 is unavailable in this toolchain (I10: refuse)")
    if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
        raise ValueError("ML-DSA-65 seed must be exactly 32 bytes")
    return _mldsa.MLDSA65PrivateKey.from_seed_bytes(bytes(seed))


def sign(key: Ed25519PrivateKey, *, suite_id: str, era: int,
         payload: bytes) -> bytes:
    return key.sign(_message(suite_id=suite_id, era=era, payload=payload))


def _public_bytes(pub) -> bytes:
    """Raw public-key bytes; both Ed25519 and ML-DSA-65 expose this."""
    return pub.public_bytes_raw()


def verify(public_key, sig: bytes, *, suite_id: str, era: int,
           payload: bytes) -> bool:
    """True only for a signature over this exact context and payload."""
    try:
        public_key.verify(sig, _message(suite_id=suite_id, era=era,
                                        payload=payload))
    except Exception:
        # Fail closed: an InvalidSignature OR a wrongly typed key/argument
        # (TypeError/ValueError/AttributeError/...) is a verification
        # FAILURE — never a crash, never a pass (external review 2026-12-05).
        return False
    return True


class SignatureBundle:
    """An envelope's dual signature: classical half + PQC half.

    Verification is AND: both halves must be present and valid. A missing
    half, a tampered half, or a half signed in a different context all
    make verification fail.
    """

    def __init__(self, classical_sig: bytes | None, pqc_sig: bytes | None):
        self.classical_sig = classical_sig
        self.pqc_sig = pqc_sig

    def verify(self, *, classical_public_key, pqc_public_key,
               suite_id: str, era: int, payload: bytes) -> bool:
        if self.classical_sig is None or self.pqc_sig is None:
            return False
        try:
            same_key = (_public_bytes(classical_public_key)
                        == _public_bytes(pqc_public_key))
        except Exception:
            return False  # cannot establish the keys are distinct: fail closed
        if same_key:
            return False  # one key in both roles is not a hybrid
        return (verify(classical_public_key, self.classical_sig,
                       suite_id=suite_id, era=era, payload=payload)
                and verify(pqc_public_key, self.pqc_sig,
                           suite_id=suite_id, era=era, payload=payload))


class SoftwareSigningHalf:
    """SigningHalf backed by an in-memory cryptography private key.

    The explicit sandbox/software half.  Production custody uses
    :class:`HsmSigningHalf`; raw private-key bytes are never accepted as a
    half (F8).
    """

    def __init__(self, private_key) -> None:
        if not (isinstance(private_key, Ed25519PrivateKey)
                or (hasattr(private_key, "sign")
                    and hasattr(private_key, "public_key"))):
            raise TypeError("private_key must be a cryptography private key object")
        self._key = private_key

    def public_key_bytes(self) -> bytes:
        return self._key.public_key().public_bytes_raw()

    def sign(self, message: bytes) -> bytes:
        if not isinstance(message, (bytes, bytearray, memoryview)):
            raise TypeError("message must be bytes-like")
        return self._key.sign(bytes(message))


class HsmSigningHalf:
    """SigningHalf backed by an ``bubble_hsm.HsmKey``.

    Only the opaque key handle is held here; every signature is produced by
    the provider and the private key never crosses this boundary.
    """

    def __init__(self, hsm_key) -> None:
        if not (callable(getattr(hsm_key, "public_key_bytes", None))
                and callable(getattr(hsm_key, "sign", None))):
            raise TypeError("hsm_key must expose public_key_bytes() and sign()")
        self._key = hsm_key

    def public_key_bytes(self) -> bytes:
        return self._key.public_key_bytes()

    def sign(self, message: bytes) -> bytes:
        if not isinstance(message, (bytes, bytearray, memoryview)):
            raise TypeError("message must be bytes-like")
        return self._key.sign(bytes(message))


def is_signing_half(value) -> bool:
    """True for a HSM/software half object, never for raw bytes."""
    if isinstance(value, (bytes, bytearray, memoryview)):
        return False
    return (callable(getattr(value, "public_key_bytes", None))
            and callable(getattr(value, "sign", None)))


def _half_public_bytes(half, name: str) -> bytes:
    if not is_signing_half(half):
        raise TypeError(
            f"{name} must be a SigningHalf with public_key_bytes() and sign(); "
            "raw key bytes are refused (F8)")
    raw = half.public_key_bytes()
    if not isinstance(raw, (bytes, bytearray, memoryview)) or not raw:
        raise ValueError(f"{name}.public_key_bytes() must return non-empty bytes")
    return bytes(raw)


def bundle_from_halves(*, classical_half, pqc_half, suite_id: str, era: int,
                       payload: bytes) -> SignatureBundle:
    """Sign both halves via SigningHalf objects over the same message.

    Keeps ``sign_binding``'s exact message construction.  A SigningHalf is
    an object with ``public_key_bytes()`` and ``sign(message)``; a raw byte
    string is refused (F8).  The two halves must be distinct public keys.
    """
    classical_pub = _half_public_bytes(classical_half, "classical_half")
    pqc_pub = _half_public_bytes(pqc_half, "pqc_half")
    if classical_pub == pqc_pub:
        raise ValueError(
            "classical and PQC keys must be distinct: one key cannot occupy both roles")
    message = _message(suite_id=suite_id, era=era, payload=payload)
    return SignatureBundle(
        classical_sig=classical_half.sign(message),
        pqc_sig=pqc_half.sign(message),
    )


def bundle_for(*, classical_key: Ed25519PrivateKey, pqc_key,
               suite_id: str, era: int, payload: bytes) -> SignatureBundle:
    """Sign both halves over the same context-bound message.

    A2 (2026-12-05): pqc_key may now be a genuine ML-DSA-65 key
    (new_pqc_key()/pqc_key_from_seed()). The bundle stays scheme-agnostic:
    verify() dispatches on the key object, so passing the SAME key for both
    roles is refused here (one key cannot satisfy both halves), and genuine
    scheme separation exists only when the PQC half is a real ML-DSA key.
    The frozen v2 corpus uses Ed25519 for both halves as a structural model;
    that is key-separated, not scheme-separated.
    """
    if _public_bytes(classical_key.public_key()) == _public_bytes(pqc_key.public_key()):
        raise ValueError(
            "classical and PQC keys must be distinct: one key cannot occupy both roles")
    return bundle_from_halves(
        classical_half=SoftwareSigningHalf(classical_key),
        pqc_half=SoftwareSigningHalf(pqc_key),
        suite_id=suite_id, era=era, payload=payload,
    )
