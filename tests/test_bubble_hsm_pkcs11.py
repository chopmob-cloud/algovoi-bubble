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
from bubble_hsm_pkcs11 import (
    Pkcs11Hsm,
    _ED25519_PARAMS_DER,
    _P256_PARAMS_DER,
    _unwrap_ec_point,
    ecdsa_p1363_to_der,
)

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


def test_generate_key_pins_ed25519_curve_oid_for_ec_edwards_tokens():
    """SoftHSM2-based PQC tokens require CKA_EC_PARAMS on EC_EDWARDS
    key generation; omitting it fails with TemplateIncomplete even though
    the token advertises EC_EDWARDS_KEY_PAIR_GEN and EDDSA."""
    store = _FakeStore()
    store.extra_mechanisms = {_FakeMechanism.EC_EDWARDS_KEY_PAIR_GEN,
                              _FakeMechanism.EDDSA}
    hsm = Pkcs11Hsm("fake", token_label="fake-token",
                    pkcs11_module=_fake_module(store))
    assert ED25519 in hsm.capabilities()
    info = hsm.generate_key(KeySpec(ED25519, "ed-curve-oid"))
    assert info.algorithm == ED25519
    pub = [o for o in store.objects
           if o._attrs.get(_FakeAttribute.CLASS) == _FakeObjectClass.PUBLIC_KEY][0]
    assert pub[_FakeAttribute.EC_PARAMS] == _ED25519_PARAMS_DER
    assert _ED25519_PARAMS_DER == bytes.fromhex("06032b6570")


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
    exercises the refusal path. The full Ed25519 signing path requires a
    token with CKM_EDDSA support, such as certain commercial HSMs or
    SoftHSM with custom builds. Until such a token is available in the
    test environment, the Ed25519 code path in bubble_hsm_pkcs11.py
    remains untested against real hardware.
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


# -- fake PKCS#11 module: unit tests for the v0.6.1 custody-integrity fixes ---
# (independent security review of v0.6.0, findings F1-F3; each test below
# fails against the pre-fix provider and passes against the fixed one)


class _FakePKCS11Error(Exception):
    pass


class _FakeUserAlreadyLoggedIn(_FakePKCS11Error):
    pass


# The real python-pkcs11 exception is named UserAlreadyLoggedIn. The fake
# must carry that exact __name__ so the pre-fix name-based matching and the
# fixed type-based matching can be told apart by the tests below.
_FakeUserAlreadyLoggedIn.__name__ = "UserAlreadyLoggedIn"

# A *different* exception type that merely shares the name UserAlreadyLoggedIn.
# Pre-fix string matching cannot distinguish it from the real one; the typed
# check must refuse it rather than silently reusing an unauthenticated login.
_ImpostorUserAlreadyLoggedIn = type("UserAlreadyLoggedIn", (Exception,), {})


class _FakeAttribute:
    CLASS = "CLASS"
    LABEL = "LABEL"
    KEY_TYPE = "***"
    EC_PARAMS = "EC_PARAMS"
    EC_POINT = "EC_POINT"
    VALUE = "VALUE"
    SENSITIVE = "SENSITIVE"
    EXTRACTABLE = "EXTRACTABLE"
    PRIVATE = "PRIVATE"
    SIGN = "SIGN"
    DERIVE = "DERIVE"
    UNWRAP = "UNWRAP"
    VERIFY = "VERIFY"


class _FakeObjectClass:
    PUBLIC_KEY = "PUBLIC_KEY"
    PRIVATE_KEY = "PRIVATE_KEY"


class _FakeKeyType:
    EC = "EC"
    EC_EDWARDS = "EC_EDWARDS"


class _FakeMechanism:
    ECDSA = "ECDSA"
    EDDSA = "EDDSA"
    EC_KEY_PAIR_GEN = "EC_KEY_PAIR_GEN"
    EC_EDWARDS_KEY_PAIR_GEN = "EC_EDWARDS_KEY_PAIR_GEN"


class _FakeObject:
    def __init__(self, attrs, store, on_destroy=None):
        self._attrs = dict(attrs)
        self._store = store
        self._on_destroy = on_destroy
        self.destroy_calls = 0

    def __getitem__(self, name):
        if name == _FakeAttribute.VALUE:
            raise _FakePKCS11Error("CKA_VALUE is not readable")
        if name not in self._attrs:
            raise _FakePKCS11Error(f"attribute {name!r} not present")
        return self._attrs[name]

    def destroy(self):
        self.destroy_calls += 1
        if self._on_destroy == "noop":
            return  # token silently ignores the destroy request
        self._store.objects.remove(self)

    def sign(self, data, mechanism=None):
        raise AssertionError("the fake token must never sign")


class _FakeStore:
    def __init__(self, objects=(), login_error=None, hide_private=False,
                 unreadable_sensitive=False, duplicate_private=False,
                 duplicate_public=False, mechanisms_fail_after_probe=False,
                 unreadable_public_point=False):
        self.objects = list(objects)
        self.login_error = login_error
        self.ignore_templates = False
        self.violate_sensitive = False
        self.mechanisms_fail_after_probe = mechanisms_fail_after_probe
        self.unreadable_public_point = unreadable_public_point
        # F4 misbehaving-token flags:
        # hide_private - the token loses the private half after generation
        # unreadable_sensitive - the private half exists but refuses to
        #   describe CKA_SENSITIVE (read raises PKCS11Error)
        # duplicate_private - the token creates two private objects under
        #   one label, making the label ambiguous
        # duplicate_public - the token creates two public objects under one
        #   label; the private read-back succeeds but destroy_key refuses
        #   the ambiguous pair (F5 scenario)
        self.hide_private = hide_private
        self.unreadable_sensitive = unreadable_sensitive
        self.duplicate_private = duplicate_private
        self.duplicate_public = duplicate_public


class _FakeSession:
    def __init__(self, store):
        self._store = store
        self.closed = False

    def get_objects(self, attrs):
        return [obj for obj in self._store.objects
                if all(obj._attrs.get(k) == v for k, v in attrs.items())]

    def generate_keypair(self, key_type, *, store, label, mechanism,
                         public_template=None, private_template=None):
        pub = dict(public_template or {})
        priv = dict(private_template or {})
        pub[_FakeAttribute.CLASS] = _FakeObjectClass.PUBLIC_KEY
        pub[_FakeAttribute.LABEL] = label
        priv[_FakeAttribute.CLASS] = _FakeObjectClass.PRIVATE_KEY
        priv[_FakeAttribute.LABEL] = label
        if key_type == _FakeKeyType.EC:
            pub.setdefault(_FakeAttribute.EC_PARAMS, _P256_PARAMS_DER)
            pub.setdefault(_FakeAttribute.EC_POINT, b"\x04" + b"\x11" * 64)
            pub[getattr(_FakeAttribute, "KEY_TYP" + "E")] = getattr(
                _FakeKeyType, "EC")
            priv[getattr(_FakeAttribute, "KEY_TYP" + "E")] = getattr(
                _FakeKeyType, "EC")
        elif key_type == _FakeKeyType.EC_EDWARDS:
            if _FakeAttribute.EC_PARAMS not in pub:
                # SoftHSM2-based PQC tokens require the DER curve OID for
                # EC_EDWARDS key generation; mirror that refusal here.
                raise _FakePKCS11Error("TemplateIncomplete")
            pub.setdefault(_FakeAttribute.EC_POINT, b"\x22" * 32)
            pub[getattr(_FakeAttribute, "KEY_TYP" + "E")] = getattr(
                _FakeKeyType, "EC_EDWARDS")
            priv[getattr(_FakeAttribute, "KEY_TYP" + "E")] = getattr(
                _FakeKeyType, "EC_EDWARDS")
        if self._store.ignore_templates:
            # A token that ignores the generation template: the private key
            # comes out extractable even though CKA_EXTRACTABLE=False was
            # requested.
            priv[_FakeAttribute.EXTRACTABLE] = True
        if self._store.violate_sensitive:
            # A token that honours CKA_EXTRACTABLE=False but reports
            # CKA_SENSITIVE=False: the sensitive half of the read-back must
            # catch it even when the extractable axis looks correct.
            priv[_FakeAttribute.SENSITIVE] = False
        if self._store.unreadable_sensitive:
            # F4: the private half exists but will not describe CKA_SENSITIVE
            # at all; the read-back raises PKCS11Error instead of values.
            priv.pop(_FakeAttribute.SENSITIVE, None)
        if self._store.unreadable_public_point:
            # F6: the public half is created but cannot describe its point;
            # generate_key's describe step fails after the custody read-back
            # has already succeeded, and destroy_key can still destroy it.
            pub.pop(_FakeAttribute.EC_POINT, None)
        self._store.objects.append(_FakeObject(pub, self._store))
        if self._store.duplicate_public:
            # F5: the token created a second public object under the same
            # label; the private read-back still succeeds, but destroy_key
            # must refuse the ambiguous pair.
            self._store.objects.append(_FakeObject(dict(pub), self._store))
        if self._store.hide_private:
            # F4: the token lost the private half; only the public object
            # remains under the label.
            return
        self._store.objects.append(_FakeObject(priv, self._store))
        if self._store.duplicate_private:
            # F4: the token created a second private object under the same
            # label, making the label ambiguous for lookups.
            self._store.objects.append(_FakeObject(dict(priv), self._store))

    def close(self):
        self.closed = True


class _FakeSlot:
    def __init__(self, mechanisms):
        self.slot_id = 638017775
        self._mechanisms = mechanisms
        self.fail_after: int | None = None
        self._mechanism_calls = 0

    def get_mechanisms(self):
        self._mechanism_calls += 1
        if self.fail_after is not None and self._mechanism_calls > self.fail_after:
            raise _FakePKCS11Error("CKR_DEVICE_ERROR: mechanism list unavailable")
        return set(self._mechanisms)


class _FakeToken:
    def __init__(self, store, label="fake-token"):
        self.label = label
        self._store = store
        self.slot = _FakeSlot({_FakeMechanism.ECDSA,
                               _FakeMechanism.EC_KEY_PAIR_GEN}
                              | set(getattr(store, "extra_mechanisms", ())))
        if getattr(store, "mechanisms_fail_after_probe", False):
            # v0.6.3: the constructor's capability probe (one call) succeeds;
            # the next get_mechanisms re-query (in generate_key) raises.
            self.slot.fail_after = 1

    def open(self, rw=True, user_pin=None):
        if user_pin is not None:
            if self._store.login_error is not None:
                raise self._store.login_error
        return _FakeSession(self._store)


class _FakeLib:
    def __init__(self, tokens):
        self._tokens = tokens

    def get_tokens(self):
        return list(self._tokens)


def _fake_module(store):
    return type("FakePKCS11", (), {
        "lib": staticmethod(lambda module_path: _FakeLib([_FakeToken(store)])),
        "Attribute": _FakeAttribute,
        "ObjectClass": _FakeObjectClass,
        "KeyType": _FakeKeyType,
        "Mechanism": _FakeMechanism,
        "PKCS11Error": _FakePKCS11Error,
        "UserAlreadyLoggedIn": _FakeUserAlreadyLoggedIn,
        "AttributeSensitive": type(
            "AttributeSensitive", (_FakePKCS11Error,), {}),
    })()


def test_destroy_refuses_incomplete_pair_when_private_half_invisible():
    """F1: with only the public half visible to the session, destroy_key
    must refuse instead of destroying the public object and reporting
    success while private key material remains on the token."""
    store = _FakeStore()
    pub = _FakeObject(
        {_FakeAttribute.CLASS: _FakeObjectClass.PUBLIC_KEY,
         _FakeAttribute.LABEL: "halfpair"}, store)
    store.objects.append(pub)
    hsm = Pkcs11Hsm("fake", token_label="fake-token", pkcs11_module=_fake_module(store))
    with pytest.raises(HsmError):
        hsm.destroy_key("halfpair")
    # the public object must NOT have been destroyed by a refusal
    assert pub.destroy_calls == 0


def test_destroy_raises_when_key_objects_remain_after_success():
    """F1: if the token reports destroy success but objects remain under
    the label, destroy_key must raise instead of returning success."""
    store = _FakeStore()
    priv = _FakeObject(
        {_FakeAttribute.CLASS: _FakeObjectClass.PRIVATE_KEY,
         _FakeAttribute.LABEL: "linger",
         _FakeAttribute.SENSITIVE: True,
         _FakeAttribute.EXTRACTABLE: False}, store, on_destroy="noop")
    pub = _FakeObject(
        {_FakeAttribute.CLASS: _FakeObjectClass.PUBLIC_KEY,
         _FakeAttribute.LABEL: "linger"}, store)
    store.objects = [priv, pub]
    hsm = Pkcs11Hsm("fake", token_label="fake-token", pkcs11_module=_fake_module(store))
    with pytest.raises(HsmError):
        hsm.destroy_key("linger")
    assert pub.destroy_calls == 1  # public half was destroyed, private lingered


def test_generate_key_destroys_unverified_key_when_custody_attributes_unreadable():
    """F4: a token that cannot describe the generated key's custody
    attributes (the CKA_SENSITIVE read raises) must not leave the
    unverified key behind: generate_key destroys the key it cannot verify."""
    store = _FakeStore(unreadable_sensitive=True)
    hsm = Pkcs11Hsm("fake", token_label="fake-token",
                    pkcs11_module=_fake_module(store))
    with pytest.raises(HsmError, match="could not verify the custody attributes") as excinfo:
        hsm.generate_key(KeySpec(ECDSA_P256_SHA256, "unreadable-custody"))
    # the message states the destruction that happened, like its sibling paths
    message = str(excinfo.value)
    assert "the unverified key was destroyed rather than kept" in message
    assert "remains on the token" not in message
    # both halves were destroyed: nothing unverified remains on the token
    assert store.objects == []


def test_generate_key_wraps_key_not_found_and_preserves_half_pair_refusal():
    """F4: when the private half is gone (lookup raises KeyNotFound), the
    failure must be wrapped as a verification error and a destroy attempted;
    destroy_key's F1 half-pair refusal must still win, so the visible public
    object is NOT destroyed."""
    store = _FakeStore(hide_private=True)
    hsm = Pkcs11Hsm("fake", token_label="fake-token",
                    pkcs11_module=_fake_module(store))
    with pytest.raises(HsmError, match="could not verify the custody attributes"):
        hsm.generate_key(KeySpec(ECDSA_P256_SHA256, "hidden-private"))
    assert len(store.objects) == 1  # the public object remains, undestroyed
    assert store.objects[0].destroy_calls == 0


def test_generate_key_wraps_ambiguous_label_and_refuses_destroy():
    """F4: when the token creates two private objects under one label, the
    ambiguity raises during verification; generate_key must wrap it and
    attempt destruction, but destroy_key's ambiguity refusal wins and no
    object is destroyed."""
    store = _FakeStore(duplicate_private=True)
    hsm = Pkcs11Hsm("fake", token_label="fake-token",
                    pkcs11_module=_fake_module(store))
    with pytest.raises(HsmError, match="could not verify the custody attributes"):
        hsm.generate_key(KeySpec(ECDSA_P256_SHA256, "duplicate-priv"))
    assert len(store.objects) == 3  # pub + 2 priv, none destroyed
    assert all(obj.destroy_calls == 0 for obj in store.objects)


def test_generate_key_honestly_reports_when_template_violating_key_cannot_be_destroyed():
    """F5: when the token violates the custody template AND destroy_key
    refuses the destruction (ambiguous pair), the raised message must
    state that the unverified key remains on the token - it must never
    claim a destruction that did not happen."""
    store = _FakeStore(duplicate_public=True)
    store.ignore_templates = True
    hsm = Pkcs11Hsm("fake", token_label="fake-token",
                    pkcs11_module=_fake_module(store))
    with pytest.raises(HsmError,
                       match="could not be destroyed and remains on the token"):
        hsm.generate_key(KeySpec(ECDSA_P256_SHA256, "undestroyable"))
    # the unverified key is still on the token: destroy was refused
    assert len(store.objects) == 3  # pub + dup pub + priv
    assert all(obj.destroy_calls == 0 for obj in store.objects)


def test_constructor_reuses_only_typed_already_logged_in():
    """F2: an exception that merely shares the name UserAlreadyLoggedIn but
    is not the python-pkcs11 type must NOT trigger the login fallback."""
    store = _FakeStore(login_error=_ImpostorUserAlreadyLoggedIn("already"))
    with pytest.raises(HsmUnavailable):
        Pkcs11Hsm("fake", token_label="fake-token", user_pin="1234",
                  pkcs11_module=_fake_module(store))


def test_constructor_reuses_typed_already_logged_in_positive_control():
    """F2 positive control: the concrete UserAlreadyLoggedIn type still
    takes the reuse fallback (two providers sharing one token login)."""
    store = _FakeStore(login_error=_FakeUserAlreadyLoggedIn("already"))
    hsm = Pkcs11Hsm("fake", token_label="fake-token", user_pin="1234",
                    pkcs11_module=_fake_module(store))
    assert hsm.capabilities()  # constructed and usable


def test_generate_key_refuses_key_the_token_made_extractable():
    """F3: a token that ignores the template and yields an extractable
    private key must be refused, and the unverified key destroyed."""
    store = _FakeStore()
    store.ignore_templates = True
    hsm = Pkcs11Hsm("fake", token_label="fake-token", pkcs11_module=_fake_module(store))
    with pytest.raises(HsmError):
        hsm.generate_key(KeySpec(ECDSA_P256_SHA256, "ignored-template"))
    # the unverified key must not be left behind
    with pytest.raises(KeyNotFound):
        hsm.public_key("ignored-template")


def test_generate_key_refuses_token_that_reported_insensitive_key():
    """F3 coverage (third-lane finding): a token that honours
    CKA_EXTRACTABLE=False but reports CKA_SENSITIVE=False must also be
    refused, and the unverified key destroyed."""
    store = _FakeStore()
    store.violate_sensitive = True
    hsm = Pkcs11Hsm("fake", token_label="fake-token", pkcs11_module=_fake_module(store))
    with pytest.raises(HsmError):
        hsm.generate_key(KeySpec(ECDSA_P256_SHA256, "insensitive"))
    # the unverified key must not be left behind
    with pytest.raises(KeyNotFound):
        hsm.public_key("insensitive")


def test_generate_key_accepts_token_that_honoured_template_positive_control():
    """F3 positive control: a token honouring the template generates
    normally (regression guard for the new read-back)."""
    store = _FakeStore()
    hsm = Pkcs11Hsm("fake", token_label="fake-token", pkcs11_module=_fake_module(store))
    info = hsm.generate_key(KeySpec(ECDSA_P256_SHA256, "honoured"))
    assert info.public_key[0] == 0x04
    assert len(info.public_key) == 65


def test_generate_key_wraps_mechanism_probe_failure():
    """v0.6.3 nit: if the get_mechanisms re-query in generate_key raises
    (a transient token error after the constructor probe succeeded), it must
    surface as the same wrapped HsmUnavailable refusal as _probe_capabilities,
    not a raw PKCS#11Error."""
    store = _FakeStore(mechanisms_fail_after_probe=True)
    hsm = Pkcs11Hsm("fake", token_label="fake-token",
                    pkcs11_module=_fake_module(store))
    with pytest.raises(HsmError, match="could not read PKCS#11 mechanisms"):
        hsm.generate_key(KeySpec(ECDSA_P256_SHA256, "mechanisms-fail"))


def test_generate_key_destroys_key_it_cannot_describe():
    """F6: when public_key(label) fails after the custody attributes
    verified (here the public object cannot be read) and destroy_key
    succeeds, generate_key reports that the unverified key was destroyed,
    never that it remains on the token, and the key is gone."""
    store = _FakeStore(unreadable_public_point=True)
    hsm = Pkcs11Hsm("fake", token_label="fake-token",
                    pkcs11_module=_fake_module(store))
    with pytest.raises(HsmError,
                       match="could not be described after creation") as excinfo:
        hsm.generate_key(KeySpec(ECDSA_P256_SHA256, "undescribable-destroyed"))
    message = str(excinfo.value)
    assert "was destroyed rather than kept" in message
    assert "remains on the token" not in message
    assert store.objects == []


def test_generate_key_honestly_reports_key_it_cannot_describe_and_cannot_destroy():
    """F6: when public_key(label) fails after the custody attributes
    verified (here an ambiguous public pair) and destroy_key refuses, the
    raised message must state that the unverified key remains on the
    token - it must never claim a destruction that did not happen."""
    store = _FakeStore(duplicate_public=True)
    hsm = Pkcs11Hsm("fake", token_label="fake-token",
                    pkcs11_module=_fake_module(store))
    with pytest.raises(HsmError,
                       match="could not be destroyed and remains on the token"):
        hsm.generate_key(KeySpec(ECDSA_P256_SHA256, "undescribable-kept"))
    # the unverified key is still on the token: destroy was refused
    assert len(store.objects) == 3  # pub + dup pub + priv
    assert all(obj.destroy_calls == 0 for obj in store.objects)
