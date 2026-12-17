# SPDX-License-Identifier: Apache-2.0
"""Tests for the PKCS#11 reference provider.

Unit tests (DER conversion, EC point unwrapping, constructor validation) run
without hardware.  Integration tests run against a real PKCS#11 token when
``BUBBLE_HSM_PKCS11_MODULE`` is set (e.g. SoftHSM2); they are skipped
otherwise.
"""

from __future__ import annotations

import contextlib
import os
import uuid

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
)

from bubble_hsm import (
    ECDSA_P256_SHA256,
    ED25519,
    ML_DSA_65,
    HsmError,
    HsmUnavailable,
    KeyExists,
    KeyNotFound,
    KeySpec,
    UnsupportedAlgorithm,
)
from bubble_hsm_pkcs11 import Pkcs11Hsm, _unwrap_ec_point, ecdsa_p1363_to_der

PKCS11_MODULE = os.environ.get("BUBBLE_HSM_PKCS11_MODULE")
TOKEN_LABEL = os.environ.get("BUBBLE_HSM_TOKEN_LABEL", "bubble-hsm-test")
USER_PIN = os.environ.get("BUBBLE_HSM_USER_PIN", "1234")

requires_token = pytest.mark.skipif(
    not PKCS11_MODULE,
    reason="BUBBLE_HSM_PKCS11_MODULE not set (no live PKCS#11 token)")


# -- unit tests --------------------------------------------------------------

def test_ecdsa_p1363_to_der_roundtrip_with_leading_zero_and_high_bit():
    r = 0x00FF_0000_0000_0000_0000_0000_0000_0000_0000_0000_0000_0000_0000_0000_0000_0001
    s = 0x8000_0000_0000_0000_0000_0000_0000_0000_0000_0000_0000_0000_0000_0000_0000_0000
    raw = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    der = ecdsa_p1363_to_der(raw)
    assert decode_dss_signature(der) == (r, s)
    assert der[0] == 0x30


def test_ecdsa_p1363_to_der_rejects_wrong_length():
    with pytest.raises(HsmError):
        ecdsa_p1363_to_der(b"\x01" * 63)
    with pytest.raises(HsmError):
        ecdsa_p1363_to_der(b"\x01" * 65)
    with pytest.raises(TypeError):
        ecdsa_p1363_to_der("not bytes")


def test_unwrap_ec_point_accepts_raw_and_octet_string_wrapper():
    point = b"\x04" + b"\x11" * 64
    assert _unwrap_ec_point(point, 65) == point
    assert _unwrap_ec_point(b"\x04\x41" + point, 65) == point
    with pytest.raises(HsmError):
        _unwrap_ec_point(b"\x04\x41" + point[:-1], 65)
    with pytest.raises(HsmError):
        _unwrap_ec_point(b"\x03" + b"\x11" * 64, 65)


def test_constructor_rejects_bad_arguments():
    with pytest.raises(ValueError):
        Pkcs11Hsm("")
    with pytest.raises(ValueError):
        Pkcs11Hsm("x", token_label="")
    with pytest.raises(ValueError):
        Pkcs11Hsm("x", slot_id=True)
    with pytest.raises(HsmUnavailable):
        Pkcs11Hsm("C:/definitely/not/a/pkcs11/library.dll")


# -- live-token integration tests -------------------------------------------

@pytest.fixture
def hsm():
    provider = Pkcs11Hsm(
        PKCS11_MODULE, token_label=TOKEN_LABEL, user_pin=USER_PIN)
    try:
        yield provider
    finally:
        provider.close()


def _unique_label(tag: str) -> str:
    return f"bubble-hsm-{tag}-{os.getpid()}-{uuid.uuid4().hex[:10]}"


@contextlib.contextmanager
def _generated(hsm: Pkcs11Hsm, algorithm: str, tag: str):
    label = _unique_label(tag)
    info = hsm.generate_key(KeySpec(algorithm=algorithm, label=label))
    try:
        yield info
    finally:
        try:
            hsm.destroy_key(label)
        except KeyNotFound:
            pass


@requires_token
def test_live_capabilities_and_unsupported_algorithm(hsm):
    caps = hsm.capabilities()
    assert ECDSA_P256_SHA256 in caps  # SoftHSM 2.5.0 supports CKM_ECDSA
    assert caps <= {ECDSA_P256_SHA256, ED25519}
    assert not hsm.supports(ML_DSA_65)
    with pytest.raises(UnsupportedAlgorithm):
        hsm.generate_key(KeySpec(algorithm=ML_DSA_65, label=_unique_label("pqc")))
    with pytest.raises(KeyNotFound):
        hsm.public_key(_unique_label("missing"))
    with pytest.raises(KeyNotFound):
        hsm.sign(_unique_label("missing"), b"x")


@requires_token
def test_live_generate_sign_verify_roundtrip_and_der(hsm):
    with _generated(hsm, ECDSA_P256_SHA256, "ec") as info:
        assert info.algorithm == ECDSA_P256_SHA256
        assert len(info.public_key) == 65
        assert info.public_key[0] == 0x04
        assert hsm.public_key(info.key_id) == info

        message = b"bubble-hsm live message"
        signature = hsm.sign(info.key_id, message)
        assert signature[0] == 0x30  # DER SEQUENCE, not raw r||s
        assert hsm.verify(info.key_id, message, signature) is True
        assert hsm.verify(info.key_id, message + b"!", signature) is False
        assert hsm.verify(info.key_id, message, b"") is False
        tampered = signature[:-1] + bytes([signature[-1] ^ 1])
        assert hsm.verify(info.key_id, message, tampered) is False

        # Independent verification through cryptography with the HSM pubkey.
        public = ec.EllipticCurvePublicKey.from_encoded_point(
            ec.SECP256R1(), info.public_key)
        public.verify(signature, message, ec.ECDSA(hashes.SHA256()))
        with pytest.raises(InvalidSignature):
            public.verify(signature, b"other message", ec.ECDSA(hashes.SHA256()))

        # Duplicate label is refused instead of shadowing the key.
        with pytest.raises(KeyExists):
            hsm.generate_key(KeySpec(ECDSA_P256_SHA256, info.key_id))


@requires_token
def test_live_private_key_is_non_extractable(hsm):
    pkcs11 = pytest.importorskip("pkcs11")
    with _generated(hsm, ECDSA_P256_SHA256, "attrs") as info:
        lib = pkcs11.lib(PKCS11_MODULE)
        token = next(lib.get_tokens(token_label=TOKEN_LABEL))
        # The provider's session already logged this user in; PKCS#11 login
        # state is per-token, and C_Login a second time raises
        # UserAlreadyLoggedIn.  Open a read-only session without re-login.
        with token.open(rw=False) as session:
            private = session.get_key(
                object_class=pkcs11.ObjectClass.PRIVATE_KEY, label=info.key_id)
            attrs = private.get_attributes([
                pkcs11.Attribute.SENSITIVE,
                pkcs11.Attribute.EXTRACTABLE,
                pkcs11.Attribute.SIGN,
            ])
            assert attrs[pkcs11.Attribute.SENSITIVE] is True
            assert attrs[pkcs11.Attribute.EXTRACTABLE] is False
            assert attrs[pkcs11.Attribute.SIGN] is True
            with pytest.raises(pkcs11.AttributeSensitive):
                private[pkcs11.Attribute.VALUE]
            with pytest.raises(pkcs11.PKCS11Error):
                private.get_attributes([pkcs11.Attribute.VALUE])


@requires_token
def test_live_destroy_removes_key_pair(hsm):
    label = _unique_label("destroy")
    hsm.generate_key(KeySpec(algorithm=ECDSA_P256_SHA256, label=label))
    assert hsm.public_key(label).key_id == label
    hsm.destroy_key(label)
    with pytest.raises(KeyNotFound):
        hsm.public_key(label)
    with pytest.raises(KeyNotFound):
        hsm.sign(label, b"x")
    with pytest.raises(KeyNotFound):
        hsm.destroy_key(label)


@requires_token
def test_live_ed25519_when_token_supports_it(hsm):
    """Test Ed25519 signing when the token supports CKM_EDDSA.
    
    Note: SoftHSM 2.5.0 does not implement CKM_EDDSA, so this test only
    exercises the refusal path (lines 203-204). The full Ed25519 signing
    path (lines 206-215) requires a token with CKM_EDDSA support, such as
    certain commercial HSMs or SoftHSM with custom builds. Until such a
    token is available in the test environment, the Ed25519 code path in
    bubble_hsm_pkcs11.py remains untested against real hardware.
    """
    if ED25519 not in hsm.capabilities():
        # SoftHSM 2.5.0 has no CKM_EDDSA: must refuse, not silently fall back.
        with pytest.raises(UnsupportedAlgorithm):
            hsm.generate_key(KeySpec(ED25519, _unique_label("ed")))
        return
    with _generated(hsm, ED25519, "ed") as info:
        assert len(info.public_key) == 32
        signature = hsm.sign(info.key_id, b"ed25519 live")
        assert len(signature) == 64
        assert hsm.verify(info.key_id, b"ed25519 live", signature) is True
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PublicKey,
        )
        Ed25519PublicKey.from_public_bytes(info.public_key).verify(
            signature, b"ed25519 live")


@requires_token
def test_live_two_providers_share_token_login(hsm):
    second = Pkcs11Hsm(
        PKCS11_MODULE, token_label=TOKEN_LABEL, user_pin=USER_PIN)
    try:
        with _generated(hsm, ECDSA_P256_SHA256, "shared") as info:
            message = b"second session signs too"
            signature = second.sign(info.key_id, message)
            assert second.verify(info.key_id, message, signature) is True
            assert hsm.verify(info.key_id, message, signature) is True
    finally:
        second.close()


@requires_token
def test_live_bad_inputs_and_closed_provider(hsm):
    with pytest.raises(TypeError):
        hsm.sign(_unique_label("x"), "not bytes")
    with pytest.raises(ValueError):
        hsm.public_key("")
    with pytest.raises(ValueError):
        hsm.sign("bad\x00id", b"x")

    hsm.close()
    hsm.close()  # idempotent
    with pytest.raises(HsmError):
        hsm.capabilities()
    with pytest.raises(HsmError):
        hsm.sign("anything", b"x")
