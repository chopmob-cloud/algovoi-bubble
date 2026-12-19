# SPDX-License-Identifier: Apache-2.0
"""Encrypted share envelopes and a checked reconstruction entry point.

The vault wraps one threshold share in an Argon2id + AES-256-GCM envelope.
It is an additive layer in front of :mod:`era_custody`: it does not change the
Shamir split, the root commitment or the reconstruction algorithm. Encryption
only helps when the passphrase or unlock secret is not stored beside the
ciphertext; the declared-topology check is a policy lint, not an authenticated
placement proof.
"""

from __future__ import annotations

import json
import secrets
from dataclasses import dataclass
from typing import Iterable, Sequence

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

import era_custody as EC
from era_custody_topology import (
    Custodian, TopologyError, assert_separation, canonical_domain,
)

ENVELOPE_VERSION = 1
SUITE_DEFAULT = "bubble-share-vault-v1"
KDF_NAME = "argon2id"
SALT_LEN = 16
NONCE_LEN = 12
KEY_LEN = 32
MAX_PASSPHRASE = 1024
MAX_SHARE_BYTES = 1024 * 1024
MAX_CIPHERTEXT_HEX = 2 * (MAX_SHARE_BYTES + 64)
MAX_FIELD_CHARS = 256

# Floors are requirements; ceilings bound attacker-supplied parameters before
# the KDF runs. The default uses the floor.
KDF_FLOOR = {"memory_cost": 65536, "iterations": 3, "lanes": 2}
KDF_CEILING = {"memory_cost": 262144, "iterations": 4, "lanes": 4}
# memory_cost is in KiB. Aggregate budget across all k envelopes, enforced
# before any KDF runs.
MAX_KDF_TOTAL_MEMORY_KIB = 1024 * 1024
MAX_KDF_TOTAL_ITERATIONS = 96

_ENVELOPE_FIELDS = frozenset({
    "version", "suite", "domain", "lineage", "share_index", "k", "n",
    "root_commitment", "kdf", "salt", "nonce", "ciphertext",
})
_KDF_FIELDS = frozenset({"name", "memory_cost", "iterations", "lanes"})
_HEX = frozenset("0123456789abcdef")


class ShareVaultError(ValueError):
    """Raised when an envelope, passphrase, binding or share is refused."""


@dataclass(frozen=True)
class ShareBinding:
    """Authenticated context that binds a share envelope to its purpose."""

    suite: str
    domain: str
    lineage: str
    share_index: int
    k: int
    n: int
    root_commitment: str


def _text(value: object, name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ShareVaultError(f"{name} must be a non-empty string")
    if len(value) > MAX_FIELD_CHARS:
        raise ShareVaultError(f"{name} is too long")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        raise ShareVaultError(f"{name} contains control characters")
    return value


def _small_int(value: object, name: str, low: int, high: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ShareVaultError(f"{name} must be an integer")
    if not (low <= value <= high):
        raise ShareVaultError(f"{name} out of range {low}..{high}")
    return value


def _hex(value: object, name: str, *, length: int | None = None,
         max_length: int | None = None) -> str:
    if not isinstance(value, str):
        raise ShareVaultError(f"{name} must be lowercase hex")
    if len(value) % 2:
        raise ShareVaultError(f"{name} must have an even number of hex characters")
    if length is not None and len(value) != length:
        raise ShareVaultError(f"{name} must be {length} hex characters")
    if max_length is not None and len(value) > max_length:
        raise ShareVaultError(f"{name} is too long")
    if not value or any(ch not in _HEX for ch in value):
        raise ShareVaultError(f"{name} must be lowercase hex")
    return value


def _root_commitment(value: object) -> str:
    if not isinstance(value, str):
        raise ShareVaultError("root_commitment must be lowercase hex")
    lowered = value.lower()
    if len(lowered) != 64 or any(ch not in _HEX for ch in lowered):
        raise ShareVaultError("root_commitment must be 64 lowercase hex characters")
    return lowered


def _validate_binding(binding: ShareBinding) -> ShareBinding:
    if not isinstance(binding, ShareBinding):
        raise ShareVaultError("binding must be a ShareBinding")
    suite = _text(binding.suite, "suite")
    domain = _text(binding.domain, "domain")
    lineage = _text(binding.lineage, "lineage")
    k = _small_int(binding.k, "k", 1, 255)
    n = _small_int(binding.n, "n", 1, 255)
    if k > n:
        raise ShareVaultError("k must not exceed n")
    index = _small_int(binding.share_index, "share_index", 1, n)
    return ShareBinding(
        suite=suite, domain=domain, lineage=lineage, share_index=index,
        k=k, n=n, root_commitment=_root_commitment(binding.root_commitment),
    )


def _validate_kdf(kdf: object) -> dict:
    if type(kdf) is not dict or set(kdf) != _KDF_FIELDS:
        raise ShareVaultError("kdf parameters must be exactly name/memory_cost/iterations/lanes")
    if kdf.get("name") != KDF_NAME:
        raise ShareVaultError("unsupported kdf")
    out = {"name": KDF_NAME}
    for key in ("memory_cost", "iterations", "lanes"):
        value = _small_int(kdf.get(key), f"kdf.{key}", 0, 2**31 - 1)
        if value < KDF_FLOOR[key]:
            raise ShareVaultError(f"kdf.{key} below the required floor")
        if value > KDF_CEILING[key]:
            raise ShareVaultError(f"kdf.{key} exceeds the allowed ceiling")
        out[key] = value
    return out


def _canonical_aad(
    *, version: int, suite: str, domain: str, lineage: str, share_index: int,
    k: int, n: int, root_commitment: str, kdf: dict, salt: str, nonce: str,
) -> bytes:
    document = {
        "format": "bubble-share-envelope-v1",
        "version": version,
        "suite": suite,
        "domain": domain,
        "lineage": lineage,
        "share_index": share_index,
        "k": k,
        "n": n,
        "root_commitment": root_commitment,
        "kdf": kdf,
        "salt": salt,
        "nonce": nonce,
    }
    return b"bubble-share-envelope-aad-v1|" + json.dumps(
        document, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("utf-8")


def _passphrase_bytes(passphrase: bytes | bytearray) -> bytes:
    if not isinstance(passphrase, (bytes, bytearray)):
        raise ShareVaultError("passphrase must be bytes or bytearray")
    if not passphrase or len(passphrase) > MAX_PASSPHRASE:
        raise ShareVaultError("passphrase length out of range")
    return bytes(passphrase)


def _derive_key(passphrase: bytes, salt: bytes, kdf: dict, aad: bytes) -> bytes:
    kdf_obj = Argon2id(
        salt=salt,
        length=KEY_LEN,
        iterations=kdf["iterations"],
        lanes=kdf["lanes"],
        memory_cost=kdf["memory_cost"],
        ad=b"bubble-share-kdf-v1|" + aad,
    )
    return kdf_obj.derive(passphrase)


def _validate_envelope(envelope: object) -> tuple[dict, ShareBinding, bytes, bytes]:
    if type(envelope) is not dict:
        raise ShareVaultError("envelope must be a dict")
    if set(envelope) != _ENVELOPE_FIELDS:
        raise ShareVaultError("envelope fields missing or unexpected")
    if type(envelope.get("version")) is not int or envelope.get("version") != ENVELOPE_VERSION:
        raise ShareVaultError("unsupported envelope version")
    k = _small_int(envelope.get("k"), "k", 1, 255)
    n = _small_int(envelope.get("n"), "n", 1, 255)
    if k > n:
        raise ShareVaultError("k must not exceed n")
    index = _small_int(envelope.get("share_index"), "share_index", 1, n)
    root_commitment = _root_commitment(envelope.get("root_commitment"))
    kdf = _validate_kdf(envelope.get("kdf"))
    salt_hex = _hex(envelope.get("salt"), "salt", length=2 * SALT_LEN)
    nonce_hex = _hex(envelope.get("nonce"), "nonce", length=2 * NONCE_LEN)
    ciphertext_hex = _hex(envelope.get("ciphertext"), "ciphertext",
                          max_length=MAX_CIPHERTEXT_HEX)
    if len(ciphertext_hex) < 2 * (16 + 1):
        raise ShareVaultError("ciphertext is too short")
    binding = ShareBinding(
        suite=_text(envelope.get("suite"), "suite"),
        domain=_text(envelope.get("domain"), "domain"),
        lineage=_text(envelope.get("lineage"), "lineage"),
        share_index=index, k=k, n=n, root_commitment=root_commitment,
    )
    return envelope, binding, bytes.fromhex(salt_hex), bytes.fromhex(nonce_hex)


def _check_expected_binding(actual: ShareBinding, expected: ShareBinding) -> ShareBinding:
    expected = _validate_binding(expected)
    for field in ("suite", "domain", "lineage", "share_index", "k", "n", "root_commitment"):
        if getattr(actual, field) != getattr(expected, field):
            raise ShareVaultError(f"envelope binding mismatch on {field}")
    return expected


def seal_share(
    share: bytes | bytearray,
    passphrase: bytes | bytearray,
    binding: ShareBinding,
    *,
    kdf: dict | None = None,
) -> dict:
    """Encrypt one share under an Argon2id-derived key and sealed-binding AAD."""
    if not isinstance(share, (bytes, bytearray)):
        raise ShareVaultError("share must be bytes or bytearray")
    if not share or len(share) > MAX_SHARE_BYTES:
        raise ShareVaultError("share length out of range")
    bound = _validate_binding(binding)
    params = _validate_kdf(dict(KDF_FLOOR, name=KDF_NAME) if kdf is None else kdf)
    pw = _passphrase_bytes(passphrase)
    salt = secrets.token_bytes(SALT_LEN)
    nonce = secrets.token_bytes(NONCE_LEN)
    if len(salt) != SALT_LEN or len(nonce) != NONCE_LEN:
        raise ShareVaultError("random source returned wrong length")
    salt_hex = salt.hex()
    nonce_hex = nonce.hex()
    aad = _canonical_aad(
        version=ENVELOPE_VERSION, suite=bound.suite, domain=bound.domain,
        lineage=bound.lineage, share_index=bound.share_index, k=bound.k,
        n=bound.n, root_commitment=bound.root_commitment, kdf=params,
        salt=salt_hex, nonce=nonce_hex,
    )
    key = _derive_key(pw, salt, params, aad)
    ciphertext = AESGCM(key).encrypt(nonce, bytes(share), aad)
    envelope = {
        "version": ENVELOPE_VERSION,
        "suite": bound.suite,
        "domain": bound.domain,
        "lineage": bound.lineage,
        "share_index": bound.share_index,
        "k": bound.k,
        "n": bound.n,
        "root_commitment": bound.root_commitment,
        "kdf": params,
        "salt": salt_hex,
        "nonce": nonce_hex,
        "ciphertext": ciphertext.hex(),
    }
    # Re-validate the produced object before returning it.
    _validate_envelope(envelope)
    return envelope


def open_share(
    envelope: dict,
    passphrase: bytes | bytearray,
    expected_binding: ShareBinding,
) -> bytearray:
    """Authenticate and decrypt one envelope, returning a wipeable bytearray."""
    _, actual, salt, nonce = _validate_envelope(envelope)
    bound = _check_expected_binding(actual, expected_binding)
    pw = _passphrase_bytes(passphrase)
    kdf = _validate_kdf(envelope["kdf"])
    aad = _canonical_aad(
        version=envelope["version"], suite=bound.suite, domain=bound.domain,
        lineage=bound.lineage, share_index=bound.share_index, k=bound.k,
        n=bound.n, root_commitment=bound.root_commitment, kdf=kdf,
        salt=envelope["salt"], nonce=envelope["nonce"],
    )
    key = _derive_key(pw, salt, kdf, aad)
    try:
        plaintext = AESGCM(key).decrypt(nonce, bytes.fromhex(envelope["ciphertext"]), aad)
    except InvalidTag as exc:
        raise ShareVaultError("share envelope authentication failed") from exc
    finally:
        # Derived key bytes cannot be wiped in Python; dropping the reference
        # is best effort. The returned plaintext is a mutable bytearray.
        key = b""
    return bytearray(plaintext)


def reconstruct_checked(
    envelopes: Sequence[dict],
    passphrases: Sequence[bytes | bytearray],
    custodians: Sequence[Custodian],
    metadata: dict,
    *,
    min_domains: int | None = None,
    suite: str = SUITE_DEFAULT,
) -> bytearray:
    """Validate declared topology and envelopes, then reconstruct the root.

    Topology is checked before any KDF work or share decryption. The returned
    root is a mutable ``bytearray``; the caller must wipe it (for example with
    ``era_custody.RootCustody`` or by zeroing it) as soon as it is no longer
    needed. The expected envelope suite is pinned by ``suite``.
    """
    expected_suite = _text(suite, "suite")
    if not isinstance(metadata, dict):
        raise ShareVaultError("metadata must be the era_custody metadata dict")
    try:
        k = _small_int(metadata.get("k"), "metadata.k", 1, 255)
        n = _small_int(metadata.get("n"), "metadata.n", 1, 255)
    except ShareVaultError:
        raise
    if k > n:
        raise ShareVaultError("metadata k must not exceed n")
    root_commitment = _root_commitment(metadata.get("root_commitment"))
    if not isinstance(envelopes, (list, tuple)) or not isinstance(passphrases, (list, tuple)):
        raise ShareVaultError("envelopes and passphrases must be lists or tuples")
    if not isinstance(custodians, (list, tuple)):
        raise ShareVaultError("custodians must be a list or tuple")
    if len(envelopes) != k or len(passphrases) != k or len(custodians) != k:
        raise ShareVaultError("exactly k envelopes, passphrases and custodians are required")
    minimum = k if min_domains is None else min_domains
    try:
        checked_custodians = assert_separation(custodians, minimum, k=k)
    except TopologyError as exc:
        raise ShareVaultError(f"topology refused: {exc}") from exc

    seen_salts: set[str] = set()
    seen_nonces: set[str] = set()
    seen_indices: set[int] = set()
    plans = []
    for envelope, custodian in zip(envelopes, checked_custodians):
        validated, binding, _, _ = _validate_envelope(envelope)
        if custodian.share_index != binding.share_index:
            raise ShareVaultError("custodian share_index does not match envelope")
        if binding.k != k or binding.n != n or binding.root_commitment != root_commitment:
            raise ShareVaultError("envelope does not match metadata threshold or commitment")
        if custodian.domain != canonical_domain(binding.domain):
            raise ShareVaultError("custodian domain does not match the envelope")
        if custodian.lineage != binding.lineage:
            raise ShareVaultError("custodian lineage does not match envelope")
        if binding.suite != expected_suite:
            raise ShareVaultError("envelope suite does not match expected suite")
        if binding.share_index in seen_indices:
            raise ShareVaultError("duplicate share index")
        if validated["salt"] in seen_salts or validated["nonce"] in seen_nonces:
            raise ShareVaultError("reused salt or nonce across envelopes")
        seen_indices.add(binding.share_index)
        seen_salts.add(validated["salt"])
        seen_nonces.add(validated["nonce"])
        plans.append((validated, binding))

    # Bound total pre-authentication KDF work independently of k.
    total_memory = sum(plan[0]["kdf"]["memory_cost"] for plan in plans)
    total_iterations = sum(
        plan[0]["kdf"]["iterations"] * plan[0]["kdf"]["lanes"] for plan in plans
    )
    if total_memory > MAX_KDF_TOTAL_MEMORY_KIB or total_iterations > MAX_KDF_TOTAL_ITERATIONS:
        raise ShareVaultError("aggregate KDF budget exceeded for this envelope set")

    opened: list[bytearray] = []
    try:
        for (envelope, binding), passphrase in zip(plans, passphrases):
            opened.append(open_share(envelope, passphrase, binding))
        shards = [bytes(item) for item in opened]
        root = EC.reconstruct_root(shards, metadata=metadata)
        if not isinstance(root, bytearray):
            raise ShareVaultError("reconstructed root is not a wipeable bytearray")
    finally:
        for item in opened:
            for index in range(len(item)):
                item[index] = 0
    return root
