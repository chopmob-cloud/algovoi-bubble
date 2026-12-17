# SPDX-License-Identifier: Apache-2.0
"""Tests for the provider-agnostic interface and the HsmKey facade."""

from __future__ import annotations

import pytest

from bubble_hsm import (
    ECDSA_P256_SHA256,
    ED25519,
    ML_DSA_65,
    HsmError,
    HsmKey,
    HsmProvider,
    HsmPublicKey,
    KeyExists,
    KeyInfo,
    KeyNotFound,
    KeySpec,
    UnsupportedAlgorithm,
    UnsupportedOperation,
    load_public_key,
    verify_with_public_key,
)
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

try:  # ML-DSA is optional; cryptography >= 50 in Bubble's toolchain.
    from cryptography.hazmat.primitives.asymmetric import mldsa
except ImportError:  # pragma: no cover - older cryptography
    mldsa = None

HAVE_MLDSA = mldsa is not None
PARAM_ALGORITHMS = [ED25519, ECDSA_P256_SHA256] + (
    [ML_DSA_65] if HAVE_MLDSA else [])


class MemoryHsm(HsmProvider):
    """Test double implementing the provider contract with in-memory keys."""

    def __init__(self, algorithms: frozenset[str]):
        self._algorithms = algorithms
        self._keys: dict[str, tuple[str, object, bytes]] = {}

    def capabilities(self) -> frozenset[str]:
        return self._algorithms

    def public_key(self, key_id: str) -> KeyInfo:
        if key_id not in self._keys:
            raise KeyNotFound(key_id)
        algorithm, _private, public = self._keys[key_id]
        return KeyInfo(key_id=key_id, algorithm=algorithm, public_key=public,
                       label=key_id)

    def sign(self, key_id: str, message: bytes) -> bytes:
        if key_id not in self._keys:
            raise KeyNotFound(key_id)
        algorithm, private, _public = self._keys[key_id]
        if algorithm == ED25519:
            return private.sign(message)
        if algorithm == ECDSA_P256_SHA256:
            return private.sign(message, ec.ECDSA(hashes.SHA256()))
        if algorithm == ML_DSA_65:
            return private.sign(message)
        raise UnsupportedAlgorithm(algorithm)

    def generate_key(self, spec: KeySpec) -> KeyInfo:
        if spec.algorithm not in self._algorithms:
            raise UnsupportedAlgorithm(spec.algorithm)
        if spec.label in self._keys:
            raise KeyExists(spec.label)
        if spec.algorithm == ED25519:
            private = Ed25519PrivateKey.generate()
            public = private.public_key().public_bytes_raw()
        elif spec.algorithm == ECDSA_P256_SHA256:
            private = ec.generate_private_key(ec.SECP256R1())
            public = private.public_key().public_bytes(
                serialization.Encoding.X962,
                serialization.PublicFormat.UncompressedPoint)
        elif spec.algorithm == ML_DSA_65:
            if mldsa is None:
                raise UnsupportedAlgorithm(
                    "ml-dsa-65 unavailable in this cryptography build")
            private = mldsa.MLDSA65PrivateKey.generate()
            public = private.public_key().public_bytes_raw()
        else:
            raise UnsupportedAlgorithm(spec.algorithm)
        self._keys[spec.label] = (spec.algorithm, private, public)
        return self.public_key(spec.label)

    def destroy_key(self, key_id: str) -> None:
        if key_id not in self._keys:
            raise KeyNotFound(key_id)
        del self._keys[key_id]


@pytest.mark.parametrize("algorithm", PARAM_ALGORITHMS)
def test_contract_roundtrip_and_fail_closed(algorithm):
    hsm = MemoryHsm(frozenset({algorithm}))
    assert hsm.capabilities() == frozenset({algorithm})
    assert hsm.supports(algorithm)

    info = hsm.generate_key(KeySpec(algorithm=algorithm, label="k1"))
    assert info.key_id == "k1"
    assert info.algorithm == algorithm
    assert hsm.public_key("k1") == info

    message = b"bubble-hsm contract message"
    signature = hsm.sign("k1", message)
    assert hsm.verify("k1", message, signature) is True
    assert hsm.verify("k1", message + b"!", signature) is False
    assert hsm.verify("k1", message, signature[:-1] + bytes([signature[-1] ^ 1])) is False
    assert hsm.verify("k1", message, b"") is False
    assert hsm.verify("k1", b"", signature) is False
    assert hsm.verify("k1", message, "not-bytes") is False  # fail closed

    # Verification with the raw public key agrees with provider.verify.
    assert verify_with_public_key(
        algorithm, info.public_key, message, signature) is True
    assert verify_with_public_key(
        algorithm, info.public_key, b"other", signature) is False

    hsm.destroy_key("k1")
    with pytest.raises(KeyNotFound):
        hsm.public_key("k1")
    with pytest.raises(KeyNotFound):
        hsm.sign("k1", message)
    with pytest.raises(KeyNotFound):
        hsm.verify("k1", message, signature)


def test_unsupported_algorithm_is_named_refusal():
    hsm = MemoryHsm(frozenset({ED25519}))
    assert not hsm.supports(ML_DSA_65)
    with pytest.raises(UnsupportedAlgorithm):
        hsm.generate_key(KeySpec(algorithm=ML_DSA_65, label="pqc"))
    with pytest.raises(ValueError):
        hsm.supports("not a token!")


def test_optional_operations_default_to_refusal():
    class SignOnly(HsmProvider):
        def capabilities(self):
            return frozenset({ED25519})

        def public_key(self, key_id):
            raise KeyNotFound(key_id)

        def sign(self, key_id, message):
            raise KeyNotFound(key_id)

    hsm = SignOnly()
    with pytest.raises(UnsupportedOperation):
        hsm.generate_key(KeySpec(algorithm=ED25519, label="x"))
    with pytest.raises(UnsupportedOperation):
        hsm.destroy_key("x")
    with hsm:                       # context manager closes cleanly
        pass


def test_keyspec_and_keyinfo_validation():
    with pytest.raises(ValueError):
        KeySpec(algorithm="bad algorithm", label="x")
    with pytest.raises(ValueError):
        KeySpec(algorithm=ED25519, label="")
    with pytest.raises(ValueError):
        KeySpec(algorithm=ED25519, label="a\x00b")

    with pytest.raises(ValueError):
        KeyInfo(key_id="", algorithm=ED25519, public_key=b"\x01" * 32)
    with pytest.raises(ValueError):
        KeyInfo(key_id="k", algorithm=ED25519, public_key=b"\x01" * 31)
    with pytest.raises(ValueError):
        KeyInfo(key_id="k", algorithm=ECDSA_P256_SHA256,
                public_key=b"\x02" + b"\x01" * 64)
    with pytest.raises(TypeError):
        KeyInfo(key_id="k", algorithm=ED25519, public_key="not-bytes")
    # Unknown vendor algorithm is allowed as an opaque token, no length rule.
    info = KeyInfo(key_id="k", algorithm="vendor-scheme-1", public_key=b"abc")
    assert info.public_key == b"abc"


def test_load_public_key_refuses_unknown_algorithm():
    with pytest.raises(UnsupportedAlgorithm):
        load_public_key("vendor-scheme-1", b"abc")


def test_hsm_key_facade_ed25519():
    hsm = MemoryHsm(frozenset({ED25519}))
    hsm.generate_key(KeySpec(algorithm=ED25519, label="ed"))
    key = HsmKey(hsm, "ed")
    assert key.algorithm == ED25519
    pub = key.public_key()
    assert isinstance(pub, HsmPublicKey)
    assert len(pub.public_bytes_raw()) == 32
    assert key.public_key_bytes() == pub.public_bytes_raw()

    message = b"facade"
    signature = key.sign(message)
    pub.verify(signature, message)             # raises on failure
    assert key.verify(signature, message) is True
    assert key.verify(signature, message + b"x") is False
    with pytest.raises(InvalidSignature):
        pub.verify(signature, message + b"x")


def test_ecdsa_signature_is_der_and_matches_cryptography():
    hsm = MemoryHsm(frozenset({ECDSA_P256_SHA256}))
    info = hsm.generate_key(KeySpec(algorithm=ECDSA_P256_SHA256, label="ec"))
    signature = hsm.sign("ec", b"der check")
    # DER SEQUENCE, not raw r||s.
    assert signature[0] == 0x30
    public = ec.EllipticCurvePublicKey.from_encoded_point(
        ec.SECP256R1(), info.public_key)
    public.verify(signature, b"der check", ec.ECDSA(hashes.SHA256()))
    with pytest.raises(InvalidSignature):
        public.verify(signature, b"different", ec.ECDSA(hashes.SHA256()))
