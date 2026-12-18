# SPDX-License-Identifier: Apache-2.0
"""bubble_hsm_kms.py — AWS KMS implementation of ``bubble_hsm.HsmProvider``.

AWS KMS is the cloud-managed rung of the Bubble custody ladder.  Keys and
signing operations stay inside AWS KMS FIPS 140-3 Level 3 HSM-backed
infrastructure; this provider only passes the exact message to ``kms:Sign``
and returns the signature.  It is not PKCS#11 and not portable to another
vendor.

Supported Bubble algorithms:

``ed25519``
    KMS key spec ``ECC_NIST_EDWARDS25519``, signing algorithm
    ``ED25519_SHA_512`` with ``MessageType="RAW"``.  This is pure RFC 8032
    Ed25519, not Ed25519ph; the KMS documentation requires RAW for
    ``ED25519_SHA_512``.  Signature: 64 raw bytes.

``ml-dsa-65``
    KMS key spec ``ML_DSA_65``, signing algorithm ``ML_DSA_SHAKE_256`` with
    ``MessageType="RAW"``.  RAW is pure FIPS 204 ML-DSA (not HashML-DSA or
    pre-hash) and KMS accepts messages up to 4096 bytes; a longer message is
    refused here because the external-mu path is not admitted without a
    separate equivalence proof.  Signature: 3309 raw bytes, public key: 1952
    raw bytes.

The provider never falls back to software keys.  ``create_key`` is used only
for ``generate_key``; keys supplied in ``keys`` must already exist in KMS.
``destroy_key`` schedules KMS deletion with the minimum seven-day window:
KMS makes the key unusable immediately but deletion is delayed and can be
cancelled, so it is not a cryptographic-shredding operation.

AWS credentials come from the standard boto3 provider chain (environment,
profile, instance/task role).  The provider does not read or store secrets.
"""
from __future__ import annotations

import warnings
from typing import Mapping

from bubble_hsm import (
    ED25519,
    ML_DSA_65,
    HsmError,
    HsmProvider,
    HsmUnavailable,
    KeyExists,
    KeyInfo,
    KeyNotFound,
    KeySpec,
    UnsupportedAlgorithm,
    check_key_id,
    verify_with_public_key,
)

__all__ = ["AwsKmsHsm", "KMS_MAX_RAW_MESSAGE", "KMS_KEY_SPECS"]

KMS_MAX_RAW_MESSAGE = 4096
_KMS_PENDING_WINDOW_DAYS = 7

# Bubble algorithm -> (KMS KeySpec, KMS SigningAlgorithm, signature length).
KMS_KEY_SPECS = {
    ML_DSA_65: ("ML_DSA_65", "ML_DSA_SHAKE_256", 3309),
    ED25519: ("ECC_NIST_EDWARDS25519", "ED25519_SHA_512", 64),
}
_KMS_SPEC_TO_ALGORITHM = {
    "ML_DSA_65": (ML_DSA_65, "ML_DSA_SHAKE_256"),
    "ECC_NIST_EDWARDS25519": (ED25519, "ED25519_SHA_512"),
}
_PUBLIC_KEY_LENGTHS = {ED25519: 32, ML_DSA_65: 1952}


def _public_bytes_from_der(der: bytes, algorithm: str) -> bytes:
    """Decode a KMS GetPublicKey DER SPKI blob to Bubble's raw encoding."""
    if not isinstance(der, (bytes, bytearray, memoryview)):
        raise HsmError("AWS KMS returned a non-bytes public key")
    try:
        from cryptography.hazmat.primitives.serialization import load_der_public_key
        public_key = load_der_public_key(bytes(der))
        raw = public_key.public_bytes_raw()
    except Exception as exc:  # noqa: BLE001 - malformed KMS public key is a refusal
        raise HsmError(
            f"AWS KMS public key could not be decoded: {type(exc).__name__}: {exc}"
        ) from exc
    expected = _PUBLIC_KEY_LENGTHS.get(algorithm)
    if expected is not None and len(raw) != expected:
        raise HsmError(
            f"AWS KMS {algorithm} public key must be {expected} raw bytes, "
            f"got {len(raw)}"
        )
    return bytes(raw)


class AwsKmsHsm(HsmProvider):
    """HsmProvider backed by AWS KMS asymmetric keys.

    Parameters
    ----------
    region_name:
        AWS region used when constructing the default boto3 KMS client.
    client:
        Injectable boto3-shaped KMS client (for tests or a preconfigured
        session).  When supplied, boto3 is not imported and no credentials
        are read by this module.
    keys:
        Optional mapping of opaque Bubble key_id/label -> KMS key id or ARN.
        A key_id passed to ``public_key``/``sign`` may also be a KMS key id
        or ARN directly.
    """

    def __init__(self, *, region_name: str | None = None, client=None,
                 keys: Mapping[str, str] | None = None) -> None:
        if region_name is not None and (
                not isinstance(region_name, str) or not region_name):
            raise ValueError("region_name must be a non-empty string or None")
        if keys is None:
            keys = {}
        if not isinstance(keys, Mapping):
            raise TypeError("keys must be a mapping of key_id to KMS key id/ARN")
        self._keys: dict[str, str] = {}
        for label, key_id in keys.items():
            label = check_key_id(label)
            if not isinstance(key_id, str) or not key_id:
                raise ValueError(f"KMS key id for {label!r} must be a non-empty string")
            self._keys[label] = key_id
        if client is None:
            try:
                import boto3  # type: ignore[import-not-found]
            except ImportError as exc:
                raise HsmUnavailable(
                    "boto3 is required for the AWS KMS custody backend; "
                    "install the algovoi-bubble[kms] extra"
                ) from exc
            client = boto3.client("kms", region_name=region_name)
        self._client = client
        self._metadata: dict[str, dict] = {}
        self._closed = False

    # -- internals ----------------------------------------------------------

    def _require_open(self) -> None:
        if self._closed or self._client is None:
            raise HsmError("AWS KMS provider is closed")

    def _resolve_key_id(self, key_id: str) -> tuple[str, str | None]:
        key_id = check_key_id(key_id)
        if key_id in self._keys:
            return self._keys[key_id], key_id
        return key_id, None

    def _describe(self, key_id: str) -> dict:
        resolved, _ = self._resolve_key_id(key_id)
        cached = self._metadata.get(resolved)
        if cached is not None:
            return cached
        try:
            response = self._client.describe_key(KeyId=resolved)
            metadata = response["KeyMetadata"]
        except Exception as exc:  # noqa: BLE001 - AWS refusal is fail-closed
            raise HsmError(
                f"AWS KMS DescribeKey failed for {key_id!r}: "
                f"{type(exc).__name__}: {exc}"
            ) from exc
        if not isinstance(metadata, dict):
            raise HsmError("AWS KMS DescribeKey returned malformed metadata")
        self._metadata[resolved] = metadata
        return metadata

    def _algorithm_for(self, key_id: str) -> tuple[str, str]:
        metadata = self._describe(key_id)
        if metadata.get("KeyUsage") != "SIGN_VERIFY":
            raise UnsupportedAlgorithm(
                f"AWS KMS key {key_id!r} is not a SIGN_VERIFY key"
            )
        spec = metadata.get("KeySpec")
        mapped = _KMS_SPEC_TO_ALGORITHM.get(spec)
        if mapped is None:
            raise UnsupportedAlgorithm(
                f"AWS KMS key spec {spec!r} is not supported by Bubble"
            )
        algorithm, signing_algorithm = mapped
        advertised = metadata.get("SigningAlgorithms")
        if advertised is not None and signing_algorithm not in advertised:
            raise UnsupportedAlgorithm(
                f"AWS KMS key {key_id!r} does not advertise {signing_algorithm}"
            )
        return algorithm, signing_algorithm

    # -- HsmProvider surface -------------------------------------------------

    def capabilities(self) -> frozenset[str]:
        self._require_open()
        supported: set[str] = set()
        for label in self._keys:
            try:
                algorithm, _ = self._algorithm_for(label)
            except UnsupportedAlgorithm:
                continue
            supported.add(algorithm)
        return frozenset(supported)

    def public_key(self, key_id: str) -> KeyInfo:
        self._require_open()
        key_id = check_key_id(key_id)
        resolved, label = self._resolve_key_id(key_id)
        algorithm, _ = self._algorithm_for(key_id)
        try:
            response = self._client.get_public_key(KeyId=resolved)
            der = response["PublicKey"]
        except Exception as exc:  # noqa: BLE001
            raise HsmError(
                f"AWS KMS GetPublicKey failed for {key_id!r}: "
                f"{type(exc).__name__}: {exc}"
            ) from exc
        raw = _public_bytes_from_der(der, algorithm)
        return KeyInfo(key_id=key_id, algorithm=algorithm, public_key=raw,
                       label=label)

    def generate_key(self, spec: KeySpec) -> KeyInfo:
        self._require_open()
        if not isinstance(spec, KeySpec):
            raise TypeError("spec must be a KeySpec")
        if spec.label in self._keys:
            raise KeyExists(f"key label already exists: {spec.label!r}")
        kms_spec = KMS_KEY_SPECS.get(spec.algorithm)
        if kms_spec is None:
            raise UnsupportedAlgorithm(
                f"AWS KMS cannot create Bubble algorithm {spec.algorithm!r}"
            )
        kms_key_spec, signing_algorithm, _ = kms_spec
        try:
            response = self._client.create_key(
                KeySpec=kms_key_spec,
                KeyUsage="SIGN_VERIFY",
                Description=f"bubble:{spec.label}",
            )
            metadata = response["KeyMetadata"]
            resolved = metadata["KeyId"]
        except Exception as exc:  # noqa: BLE001
            raise HsmError(
                f"AWS KMS CreateKey failed for {spec.label!r}: "
                f"{type(exc).__name__}: {exc}"
            ) from exc
        metadata = dict(metadata)
        metadata.setdefault("KeySpec", kms_key_spec)
        metadata.setdefault("KeyUsage", "SIGN_VERIFY")
        metadata.setdefault("SigningAlgorithms", [signing_algorithm])
        self._metadata[resolved] = metadata
        self._keys[spec.label] = resolved
        try:
            return self.public_key(spec.label)
        except HsmError as exc:
            self._keys.pop(spec.label, None)
            self._metadata.pop(resolved, None)
            try:
                self._client.schedule_key_deletion(
                    KeyId=resolved,
                    PendingWindowInDays=_KMS_PENDING_WINDOW_DAYS,
                )
            except Exception as cleanup_exc:  # noqa: BLE001 - report the orphan
                message = (
                    f"AWS KMS CreateKey created {resolved!r} for {spec.label!r} "
                    f"but read-back failed: {exc}; ScheduleKeyDeletion failed: "
                    f"{type(cleanup_exc).__name__}: {cleanup_exc}; the key is "
                    "orphaned and must be deleted with ScheduleKeyDeletion"
                )
                warnings.warn(message, RuntimeWarning, stacklevel=2)
                raise HsmError(message) from exc
            message = (
                f"AWS KMS CreateKey created {resolved!r} for {spec.label!r} but "
                f"read-back failed: {exc}; the key is scheduled for deletion "
                f"with a {_KMS_PENDING_WINDOW_DAYS}-day pending window"
            )
            warnings.warn(message, RuntimeWarning, stacklevel=2)
            raise HsmError(message) from exc

    def sign(self, key_id: str, message: bytes) -> bytes:
        self._require_open()
        key_id = check_key_id(key_id)
        if not isinstance(message, (bytes, bytearray, memoryview)):
            raise TypeError("message must be bytes-like")
        message = bytes(message)
        if len(message) > KMS_MAX_RAW_MESSAGE:
            raise HsmError(
                f"AWS KMS RAW signing accepts at most {KMS_MAX_RAW_MESSAGE} "
                f"bytes; got {len(message)} (external-mu is not admitted)"
            )
        resolved, _ = self._resolve_key_id(key_id)
        algorithm, signing_algorithm = self._algorithm_for(key_id)
        try:
            response = self._client.sign(
                KeyId=resolved,
                Message=message,
                MessageType="RAW",
                SigningAlgorithm=signing_algorithm,
            )
            signature = response["Signature"]
        except Exception as exc:  # noqa: BLE001
            raise HsmError(
                f"AWS KMS Sign failed for {key_id!r}: "
                f"{type(exc).__name__}: {exc}"
            ) from exc
        if not isinstance(signature, (bytes, bytearray, memoryview)):
            raise HsmError("AWS KMS Sign returned a non-bytes signature")
        signature = bytes(signature)
        expected_len = KMS_KEY_SPECS[algorithm][2]
        if len(signature) != expected_len:
            raise HsmError(
                f"AWS KMS {algorithm} signature must be {expected_len} bytes, "
                f"got {len(signature)}"
            )
        info = self.public_key(key_id)
        if not verify_with_public_key(info.algorithm, info.public_key,
                                      message, signature):
            raise HsmError(
                f"AWS KMS signature for {key_id!r} failed local verification"
            )
        return signature

    def destroy_key(self, key_id: str) -> None:
        self._require_open()
        key_id = check_key_id(key_id)
        resolved, _ = self._resolve_key_id(key_id)
        try:
            self._client.schedule_key_deletion(
                KeyId=resolved, PendingWindowInDays=_KMS_PENDING_WINDOW_DAYS
            )
        except Exception as exc:  # noqa: BLE001
            raise HsmError(
                f"AWS KMS ScheduleKeyDeletion failed for {key_id!r}: "
                f"{type(exc).__name__}: {exc}"
            ) from exc
        if key_id in self._keys:
            del self._keys[key_id]
        self._metadata.pop(resolved, None)

    def close(self) -> None:
        self._closed = True
        self._client = None
