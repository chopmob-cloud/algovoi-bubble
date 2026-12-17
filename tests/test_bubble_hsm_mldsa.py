# SPDX-License-Identifier: Apache-2.0
"""Tests for the ML-DSA-65 PKCS#11 provider.

Unit tests run against a fake PKCS#11 module mirroring the fakes in
``tests/test_bubble_hsm_pkcs11.py``; the fake token performs real ML-DSA-65
operations with ``cryptography`` so the provider's sign/verify path is
exercised end to end.  Live-token tests run only when
``BUBBLE_HSM_PKCS11_MODULE`` is set and are skipped otherwise.
"""

from __future__ import annotations

import os
from enum import IntEnum

import pytest
from cryptography.hazmat.primitives.asymmetric import mldsa

from bubble_hsm import (
    ED25519,
    ML_DSA_65,
    HsmError,
    HsmUnavailable,
    KeyExists,
    KeyNotFound,
    KeySpec,
    UnsupportedAlgorithm,
    UnsupportedOperation,
    verify_with_public_key,
)
from bubble_hsm_mldsa import (
    CKA_PARAMETER_SET,
    CKK_ML_DSA,
    CKP_ML_DSA_65,
    CKP_ML_DSA_87,
    CKM_ML_DSA,
    CKM_ML_DSA_KEY_PAIR_GEN,
    ML_DSA_65_PUBLIC_KEY_LEN,
    ML_DSA_65_SIGNATURE_LEN,
    MlDsa65Pkcs11Hsm,
    MlDsaProfile,
    STANDARD_ML_DSA_PROFILE,
    aws_cloudhsm_profile,
)

PKCS11_MODULE = os.environ.get("BUBBLE_HSM_PKCS11_MODULE")
TOKEN_LABEL = os.environ.get("BUBBLE_HSM_TOKEN_LABEL", "bubble-hsm-test")
USER_PIN = os.environ.get("BUBBLE_HSM_USER_PIN", "1234")

requires_token = pytest.mark.skipif(
    not PKCS11_MODULE,
    reason="BUBBLE_HSM_PKCS11_MODULE not set (no live PKCS#11 token)")


# -- fake PKCS#11 module ------------------------------------------------------

class _FakePKCS11Error(Exception):
    pass


class _FakeUserAlreadyLoggedIn(_FakePKCS11Error):
    pass


_FakeUserAlreadyLoggedIn.__name__ = "UserAlreadyLoggedIn"


class _FakeAttribute:
    CLASS = "CLASS"
    LABEL = "LABEL"
    KEY_TYPE = "KEY_TYPE"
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


class _FakeMechanism:
    ML_DSA_KEY_PAIR_GEN = CKM_ML_DSA_KEY_PAIR_GEN
    ML_DSA = CKM_ML_DSA


class _ClosedMechanism(IntEnum):
    """A closed binding enum shaped like python-pkcs11 0.9.4: no ML-DSA."""

    ECDSA = 0x00001041


class _FakeVendorMechanism:
    CLOUDHSM_ML_DSA_KEY_PAIR_GEN = 0x80000201
    CLOUDHSM_ML_DSA = 0x80000202


class _FakeObject:
    def __init__(self, attrs, store, private_key=None, on_destroy=None):
        self._attrs = dict(attrs)
        self._store = store
        self._private_key = private_key
        self._on_destroy = on_destroy
        self.destroy_calls = 0

    def __getitem__(self, name):
        if name == _FakeAttribute.VALUE and self._private_key is not None:
            raise _FakePKCS11Error("CKA_VALUE is sensitive and not readable")
        if name not in self._attrs:
            raise _FakePKCS11Error(f"attribute {name!r} not present")
        return self._attrs[name]

    def destroy(self):
        self.destroy_calls += 1
        if self._on_destroy == "noop":
            return
        self._store.objects.remove(self)

    def sign(self, data, mechanism=None):
        if self._private_key is None:
            raise AssertionError("a public object must never sign")
        if int(mechanism) != int(self._store.expected_sign_mechanism):
            raise _FakePKCS11Error(
                f"unexpected signing mechanism {mechanism!r}")
        self._store.sign_calls.append({
            "label": self._attrs.get(_FakeAttribute.LABEL),
            "message": bytes(data),
            "mechanism": mechanism,
        })
        if self._store.short_signature:
            return b"\x01" * 64
        if self._store.bad_signature:
            return b"\x00" * ML_DSA_65_SIGNATURE_LEN
        return self._private_key.sign(bytes(data))


class _FakeStore:
    def __init__(self, objects=(), login_error=None, hide_private=False,
                 unreadable_sensitive=False, duplicate_private=False,
                 duplicate_public=False, wrong_parameter_set=False,
                 parameter_set=None, hide_public=False,
                 bad_public_key_length=False):
        self.objects = list(objects)
        self.login_error = login_error
        self.hide_private = hide_private
        self.unreadable_sensitive = unreadable_sensitive
        self.duplicate_private = duplicate_private
        self.duplicate_public = duplicate_public
        self.hide_public = hide_public
        self.bad_public_key_length = bad_public_key_length
        self.wrong_parameter_set = wrong_parameter_set
        self.parameter_set = (
            CKP_ML_DSA_65 if parameter_set is None else parameter_set)
        self.ignore_templates = False
        self.violate_sensitive = False
        self.bad_signature = False
        self.short_signature = False
        self.generate_calls = []
        self.sign_calls = []
        self.expected_sign_mechanism = CKM_ML_DSA


class _FakeSession:
    def __init__(self, store):
        self._store = store
        self.closed = False

    def get_objects(self, attrs):
        return [obj for obj in self._store.objects
                if all(obj._attrs.get(k) == v for k, v in attrs.items())]

    def generate_keypair(self, key_type, *, store, label, mechanism,
                         public_template=None, private_template=None):
        self._store.generate_calls.append({
            "key_type": key_type,
            "label": label,
            "store": store,
            "mechanism": mechanism,
            "public_template": dict(public_template or {}),
            "private_template": dict(private_template or {}),
        })
        public = dict(public_template or {})
        private = dict(private_template or {})
        public[_FakeAttribute.CLASS] = _FakeObjectClass.PUBLIC_KEY
        public[_FakeAttribute.LABEL] = label
        private[_FakeAttribute.CLASS] = _FakeObjectClass.PRIVATE_KEY
        private[_FakeAttribute.LABEL] = label
        private_key = mldsa.MLDSA65PrivateKey.generate()
        public[_FakeAttribute.KEY_TYPE] = CKK_ML_DSA
        private[_FakeAttribute.KEY_TYPE] = CKK_ML_DSA
        public[_FakeAttribute.VALUE] = (
            private_key.public_key().public_bytes_raw())
        if self._store.bad_public_key_length:
            public[_FakeAttribute.VALUE] = public[_FakeAttribute.VALUE][:-1]
        parameter_set = self._store.parameter_set
        if self._store.wrong_parameter_set:
            parameter_set = CKP_ML_DSA_87
        parameter_set_attribute = next(
            (key for key in public if isinstance(key, int)),
            CKA_PARAMETER_SET)
        public[parameter_set_attribute] = parameter_set
        private[parameter_set_attribute] = parameter_set
        if self._store.ignore_templates:
            private[_FakeAttribute.EXTRACTABLE] = True
        if self._store.violate_sensitive:
            private[_FakeAttribute.SENSITIVE] = False
        if self._store.unreadable_sensitive:
            private.pop(_FakeAttribute.SENSITIVE, None)
        if not self._store.hide_public:
            self._store.objects.append(_FakeObject(public, self._store))
            if self._store.duplicate_public:
                self._store.objects.append(_FakeObject(dict(public), self._store))
        if self._store.hide_private:
            return
        self._store.objects.append(
            _FakeObject(private, self._store, private_key=private_key))
        if self._store.duplicate_private:
            self._store.objects.append(
                _FakeObject(dict(private), self._store,
                            private_key=private_key))

    def close(self):
        self.closed = True


class _FakeSlot:
    def __init__(self, mechanisms):
        self.slot_id = 638017775
        self._mechanisms = mechanisms
        self.calls = 0
        self.fail_on_call = None

    def get_mechanisms(self):
        self.calls += 1
        if self.fail_on_call is not None and self.calls >= self.fail_on_call:
            raise _FakePKCS11Error(
                "CKR_DEVICE_ERROR: mechanism list unavailable")
        return set(self._mechanisms)


class _FakeToken:
    def __init__(self, store, mechanisms, label="fake-token"):
        self.label = label
        self._store = store
        self.slot = _FakeSlot(mechanisms)

    def open(self, rw=True, user_pin=None):
        if user_pin is not None and self._store.login_error is not None:
            raise self._store.login_error
        return _FakeSession(self._store)


class _FakeLib:
    def __init__(self, tokens):
        self._tokens = tokens

    def get_tokens(self):
        return list(self._tokens)


def _fake_module(store, mechanisms=None, mechanism_enum=_FakeMechanism):
    if mechanisms is None:
        mechanisms = {CKM_ML_DSA_KEY_PAIR_GEN, CKM_ML_DSA}
    return type("FakePKCS11", (), {
        "lib": staticmethod(
            lambda module_path: _FakeLib([_FakeToken(store, mechanisms)])),
        "Attribute": _FakeAttribute,
        "ObjectClass": _FakeObjectClass,
        "KeyType": _FakeKeyType,
        "Mechanism": mechanism_enum,
        "PKCS11Error": _FakePKCS11Error,
        "UserAlreadyLoggedIn": _FakeUserAlreadyLoggedIn,
    })()


def _make_hsm(store=None, *, mechanisms=None, mechanism_enum=_FakeMechanism,
              profile=STANDARD_ML_DSA_PROFILE, user_pin=None):
    store = store if store is not None else _FakeStore()
    module = _fake_module(
        store, mechanisms=mechanisms, mechanism_enum=mechanism_enum)
    hsm = MlDsa65Pkcs11Hsm(
        "fake", token_label="fake-token", user_pin=user_pin,
        pkcs11_module=module, profile=profile)
    return hsm, store


def _unique_label(tag: str) -> str:
    return f"bubble-mldsa-{tag}-{os.getpid()}-{os.urandom(5).hex()}"


# -- constants / environment evidence ----------------------------------------

def test_pkcs11_3_2_constants():
    assert CKM_ML_DSA_KEY_PAIR_GEN == 0x0000001C
    assert CKM_ML_DSA == 0x0000001D
    assert CKK_ML_DSA == 0x0000004A
    assert CKA_PARAMETER_SET == 0x0000061D
    assert CKP_ML_DSA_65 == 0x00000002
    assert ML_DSA_65_PUBLIC_KEY_LEN == 1952
    assert ML_DSA_65_SIGNATURE_LEN == 3309
    assert STANDARD_ML_DSA_PROFILE.parameter_set_65 == CKP_ML_DSA_65


def test_installed_python_pkcs11_ml_dsa_expressiveness():
    """Record what the installed python-pkcs11 binding can express.

    python-pkcs11 0.10.1 adds typed ML-DSA support (Mechanism.ML_DSA,
    Mechanism.ML_DSA_KEY_PAIR_GEN, KeyType.ML_DSA, Attribute.PARAMETER_SET),
    which lets the provider's capability probe advertise ml-dsa-65 without a
    code change.  python-pkcs11 0.9.4 has closed enums and the provider fails
    closed there.
    """
    pkcs11 = pytest.importorskip("pkcs11")
    if hasattr(pkcs11.Mechanism, "ML_DSA"):
        assert pkcs11.Mechanism(CKM_ML_DSA) == pkcs11.Mechanism.ML_DSA
        assert (pkcs11.Mechanism(CKM_ML_DSA_KEY_PAIR_GEN)
                == pkcs11.Mechanism.ML_DSA_KEY_PAIR_GEN)
        assert pkcs11.KeyType(CKK_ML_DSA) == pkcs11.KeyType.ML_DSA
        assert (pkcs11.Attribute(CKA_PARAMETER_SET)
                == pkcs11.Attribute.PARAMETER_SET)
        return
    from pkcs11.attributes import AttributeMapper
    assert not hasattr(pkcs11.Mechanism, "ML_DSA_KEY_PAIR_GEN")
    with pytest.raises(ValueError, match="is not a valid Mechanism"):
        pkcs11.Mechanism(CKM_ML_DSA_KEY_PAIR_GEN)
    assert not hasattr(pkcs11.Attribute, "PARAMETER_SET")
    with pytest.raises(ValueError, match="is not a valid Attribute"):
        pkcs11.Attribute(CKA_PARAMETER_SET)
    with pytest.raises(ValueError, match="is not a valid KeyType"):
        pkcs11.KeyType(CKK_ML_DSA)
    with pytest.raises(NotImplementedError, match="0x61d"):
        AttributeMapper().pack_attribute(CKA_PARAMETER_SET, CKP_ML_DSA_65)
    # Unknown mechanism constants do survive get_mechanisms() as raw ints,
    # so token capability probing is still possible.
    assert pkcs11.types._CK_MECHANISM_TYPE_to_enum(CKM_ML_DSA) == CKM_ML_DSA


def test_profile_validation():
    with pytest.raises(ValueError):
        MlDsaProfile("", 0x1c, 0x1d, 0x61d, 2)
    with pytest.raises(ValueError):
        MlDsaProfile("dup", 0x1c, 0x1c, 0x61d, 2)
    with pytest.raises(ValueError):
        MlDsaProfile("bool", True, 0x1d, 0x61d, 2)
    vendor = aws_cloudhsm_profile(
        keypair_gen_mechanism=0x80000201,
        sign_mechanism=0x80000202,
        parameter_set_attribute=0x80000203,
        parameter_set_65=0x41)
    assert vendor.name == "aws-cloudhsm"
    assert vendor.keypair_gen_enum_name == "CLOUDHSM_ML_DSA_KEY_PAIR_GEN"
    assert vendor.sign_enum_name == "CLOUDHSM_ML_DSA"


# -- provider unit tests: generation / sign / capability ----------------------

def test_generate_template_and_sign_verify_roundtrip():
    hsm, store = _make_hsm()
    assert hsm.capabilities() == frozenset({ML_DSA_65})
    label = _unique_label("roundtrip")
    info = hsm.generate_key(KeySpec(ML_DSA_65, label))
    assert info.algorithm == ML_DSA_65
    assert info.label == label
    assert len(info.public_key) == ML_DSA_65_PUBLIC_KEY_LEN
    assert hsm.public_key(label) == info

    # Generation call used the v3.2 ML-DSA mechanism, CKK_ML_DSA and the
    # ML-DSA-65 parameter-set attribute in the public template only.
    call = store.generate_calls[0]
    assert int(call["mechanism"]) == CKM_ML_DSA_KEY_PAIR_GEN
    assert int(call["key_type"]) == CKK_ML_DSA
    assert call["store"] is True
    assert call["label"] == label
    assert call["public_template"][CKA_PARAMETER_SET] == CKP_ML_DSA_65
    assert call["public_template"][_FakeAttribute.VERIFY] is True
    assert set(call["public_template"]) == {
        CKA_PARAMETER_SET, _FakeAttribute.VERIFY}
    assert call["private_template"] == {
        _FakeAttribute.SENSITIVE: True,
        _FakeAttribute.EXTRACTABLE: False,
        _FakeAttribute.PRIVATE: True,
        _FakeAttribute.SIGN: True,
        _FakeAttribute.DERIVE: False,
        _FakeAttribute.UNWRAP: False,
    }

    message = b"bubble ml-dsa-65 message"
    signature = hsm.sign(label, message)
    assert len(signature) == ML_DSA_65_SIGNATURE_LEN
    assert hsm.verify(label, message, signature) is True
    assert hsm.verify(label, message + b"!", signature) is False
    assert verify_with_public_key(
        ML_DSA_65, info.public_key, message, signature) is True
    tampered = signature[:-1] + bytes([signature[-1] ^ 1])
    assert hsm.verify(label, message, tampered) is False

    assert len(store.sign_calls) == 1
    assert int(store.sign_calls[0]["mechanism"]) == CKM_ML_DSA
    assert store.sign_calls[0]["message"] == message

    with pytest.raises(KeyExists):
        hsm.generate_key(KeySpec(ML_DSA_65, label))


@pytest.mark.parametrize("missing", [
    CKM_ML_DSA_KEY_PAIR_GEN, CKM_ML_DSA])
def test_capability_refused_when_mechanisms_missing(missing):
    mechanisms = {CKM_ML_DSA_KEY_PAIR_GEN, CKM_ML_DSA} - {missing}
    hsm, _store = _make_hsm(mechanisms=mechanisms)
    assert hsm.capabilities() == frozenset()
    with pytest.raises(UnsupportedAlgorithm):
        hsm.generate_key(KeySpec(ML_DSA_65, _unique_label("missing")))


def test_capability_refused_when_binding_cannot_express_mechanism():
    """A token exposing ML-DSA mechanisms on a binding with a closed enum
    (python-pkcs11 0.9.4 shape) must not advertise ml-dsa-65."""
    hsm, _store = _make_hsm(mechanism_enum=_ClosedMechanism)
    assert hsm.capabilities() == frozenset()
    with pytest.raises(UnsupportedAlgorithm):
        hsm.generate_key(KeySpec(ML_DSA_65, _unique_label("closed")))


def test_generate_refuses_unsupported_algorithm():
    hsm, _store = _make_hsm()
    with pytest.raises(UnsupportedAlgorithm):
        hsm.generate_key(KeySpec(ED25519, _unique_label("ed")))


def test_vendor_profile_capability_and_roundtrip():
    profile = aws_cloudhsm_profile(
        keypair_gen_mechanism=_FakeVendorMechanism.CLOUDHSM_ML_DSA_KEY_PAIR_GEN,
        sign_mechanism=_FakeVendorMechanism.CLOUDHSM_ML_DSA,
        parameter_set_attribute=0x80000203,
        parameter_set_65=0x80000210)
    mechanisms = {
        _FakeVendorMechanism.CLOUDHSM_ML_DSA_KEY_PAIR_GEN,
        _FakeVendorMechanism.CLOUDHSM_ML_DSA,
    }
    store = _FakeStore(parameter_set=0x80000210)
    store.expected_sign_mechanism = _FakeVendorMechanism.CLOUDHSM_ML_DSA
    hsm, store = _make_hsm(
        store, mechanisms=mechanisms, mechanism_enum=_FakeVendorMechanism,
        profile=profile)
    assert hsm.capabilities() == frozenset({ML_DSA_65})
    label = _unique_label("vendor")
    info = hsm.generate_key(KeySpec(ML_DSA_65, label))
    call = store.generate_calls[0]
    assert int(call["mechanism"]) == \
        _FakeVendorMechanism.CLOUDHSM_ML_DSA_KEY_PAIR_GEN
    assert call["public_template"][0x80000203] == 0x80000210
    signature = hsm.sign(label, b"vendor profile message")
    assert verify_with_public_key(
        ML_DSA_65, info.public_key, b"vendor profile message", signature)
    assert len(store.sign_calls) == 1
    assert int(store.sign_calls[0]["mechanism"]) == \
        _FakeVendorMechanism.CLOUDHSM_ML_DSA


def test_sign_refuses_bad_token_signature_and_short_signature():
    hsm, store = _make_hsm()
    label = _unique_label("badsig")
    hsm.generate_key(KeySpec(ML_DSA_65, label))

    store.bad_signature = True
    with pytest.raises(HsmError, match="does not verify"):
        hsm.sign(label, b"message")
    store.bad_signature = False

    store.short_signature = True
    with pytest.raises(HsmError, match="byte ML-DSA-65 signature"):
        hsm.sign(label, b"message")


def test_constructor_and_closed_provider_behaviour():
    with pytest.raises(ValueError):
        MlDsa65Pkcs11Hsm("")
    with pytest.raises(ValueError):
        MlDsa65Pkcs11Hsm("x", token_label="")
    with pytest.raises(ValueError):
        MlDsa65Pkcs11Hsm("x", slot_id=True)
    with pytest.raises(TypeError):
        MlDsa65Pkcs11Hsm("x", profile={"not": "a profile"})

    hsm, _store = _make_hsm()
    with pytest.raises(TypeError):
        hsm.sign("k", "not bytes")
    with pytest.raises(ValueError):
        hsm.public_key("")
    with pytest.raises(ValueError):
        hsm.sign("bad\x00id", b"x")
    hsm.close()
    hsm.close()
    with pytest.raises(HsmError):
        hsm.capabilities()
    with pytest.raises(HsmError):
        hsm.sign("anything", b"x")


def test_constructor_reuses_typed_already_logged_in_only():
    store = _FakeStore(login_error=_FakeUserAlreadyLoggedIn("already"))
    hsm, _store = _make_hsm(store, user_pin="1234")
    assert hsm.capabilities() == frozenset({ML_DSA_65})

    impostor = type("UserAlreadyLoggedIn", (Exception,), {})
    store = _FakeStore(login_error=impostor("already"))
    with pytest.raises(HsmUnavailable):
        _make_hsm(store, user_pin="1234")


# -- custody guards (F1/F3/F4/F5 pattern) ------------------------------------

def test_destroy_refuses_incomplete_pair_when_private_half_invisible():
    store = _FakeStore()
    pub = _FakeObject(
        {_FakeAttribute.CLASS: _FakeObjectClass.PUBLIC_KEY,
         _FakeAttribute.LABEL: "halfpair"}, store)
    store.objects.append(pub)
    hsm, _store = _make_hsm(store)
    with pytest.raises(HsmError, match="incomplete key pair"):
        hsm.destroy_key("halfpair")
    assert pub.destroy_calls == 0


def test_destroy_raises_when_key_objects_remain_after_success():
    store = _FakeStore()
    priv = _FakeObject(
        {_FakeAttribute.CLASS: _FakeObjectClass.PRIVATE_KEY,
         _FakeAttribute.LABEL: "linger",
         _FakeAttribute.KEY_TYPE: CKK_ML_DSA,
         CKA_PARAMETER_SET: CKP_ML_DSA_65}, store, on_destroy="noop")
    pub = _FakeObject(
        {_FakeAttribute.CLASS: _FakeObjectClass.PUBLIC_KEY,
         _FakeAttribute.LABEL: "linger"}, store)
    store.objects = [priv, pub]
    hsm, _store = _make_hsm(store)
    with pytest.raises(HsmError, match="remain on the token"):
        hsm.destroy_key("linger")
    assert pub.destroy_calls == 1


def test_destroy_refuses_ambiguous_label():
    store = _FakeStore()
    pub = _FakeObject(
        {_FakeAttribute.CLASS: _FakeObjectClass.PUBLIC_KEY,
         _FakeAttribute.LABEL: "dup"}, store)
    priv1 = _FakeObject(
        {_FakeAttribute.CLASS: _FakeObjectClass.PRIVATE_KEY,
         _FakeAttribute.LABEL: "dup"}, store)
    priv2 = _FakeObject(
        {_FakeAttribute.CLASS: _FakeObjectClass.PRIVATE_KEY,
         _FakeAttribute.LABEL: "dup"}, store)
    store.objects = [pub, priv1, priv2]
    hsm, _store = _make_hsm(store)
    with pytest.raises(HsmError, match="ambiguous key objects"):
        hsm.destroy_key("dup")
    assert all(obj.destroy_calls == 0 for obj in store.objects)


def test_generate_key_destroys_unverified_key_when_custody_attributes_unreadable():
    store = _FakeStore(unreadable_sensitive=True)
    hsm, _store = _make_hsm(store)
    with pytest.raises(HsmError,
                       match="could not verify the custody attributes") as excinfo:
        hsm.generate_key(KeySpec(ML_DSA_65, "unreadable-custody"))
    message = str(excinfo.value)
    assert "the unverified key was destroyed rather than kept" in message
    assert "remains on the token" not in message
    assert store.objects == []


def test_generate_key_reports_destroyed_when_public_key_cannot_be_described():
    store = _FakeStore(bad_public_key_length=True)
    hsm, _store = _make_hsm(store)
    with pytest.raises(HsmError,
                       match="could not be described after creation") as excinfo:
        hsm.generate_key(KeySpec(ML_DSA_65, "undescribable"))
    message = str(excinfo.value)
    assert "the unverified key was destroyed rather than kept" in message
    assert "remains on the token" not in message
    assert store.objects == []


def test_generate_key_reports_undestroyed_half_pair_when_public_key_is_hidden():
    store = _FakeStore(hide_public=True)
    hsm, _store = _make_hsm(store)
    with pytest.raises(HsmError,
                       match="could not be described after creation") as excinfo:
        hsm.generate_key(KeySpec(ML_DSA_65, "half-pair"))
    message = str(excinfo.value)
    assert "could not be destroyed and remains on the token" in message
    assert len(store.objects) == 1


def test_generate_key_wraps_key_not_found_and_preserves_half_pair_refusal():
    store = _FakeStore(hide_private=True)
    hsm, _store = _make_hsm(store)
    with pytest.raises(HsmError,
                       match="could not verify the custody attributes"):
        hsm.generate_key(KeySpec(ML_DSA_65, "hidden-private"))
    assert len(store.objects) == 1
    assert store.objects[0].destroy_calls == 0


def test_generate_key_wraps_ambiguous_label_and_refuses_destroy():
    store = _FakeStore(duplicate_private=True)
    hsm, _store = _make_hsm(store)
    with pytest.raises(HsmError,
                       match="could not verify the custody attributes"):
        hsm.generate_key(KeySpec(ML_DSA_65, "duplicate-priv"))
    assert len(store.objects) == 3
    assert all(obj.destroy_calls == 0 for obj in store.objects)


def test_generate_key_honestly_reports_when_template_violating_key_cannot_be_destroyed():
    store = _FakeStore(duplicate_public=True)
    store.ignore_templates = True
    hsm, _store = _make_hsm(store)
    with pytest.raises(HsmError,
                       match="could not be destroyed and remains on the token"):
        hsm.generate_key(KeySpec(ML_DSA_65, "undestroyable"))
    assert len(store.objects) == 3
    assert all(obj.destroy_calls == 0 for obj in store.objects)


def test_generate_key_refuses_key_the_token_made_extractable():
    store = _FakeStore()
    store.ignore_templates = True
    hsm, _store = _make_hsm(store)
    with pytest.raises(HsmError, match="custody template"):
        hsm.generate_key(KeySpec(ML_DSA_65, "ignored-template"))
    with pytest.raises(KeyNotFound):
        hsm.public_key("ignored-template")


def test_generate_key_refuses_token_that_reported_insensitive_key():
    store = _FakeStore()
    store.violate_sensitive = True
    hsm, _store = _make_hsm(store)
    with pytest.raises(HsmError, match="CKA_SENSITIVE=False"):
        hsm.generate_key(KeySpec(ML_DSA_65, "insensitive"))
    with pytest.raises(KeyNotFound):
        hsm.public_key("insensitive")


def test_generate_key_refuses_wrong_parameter_set_and_destroys():
    store = _FakeStore(wrong_parameter_set=True)
    hsm, _store = _make_hsm(store)
    with pytest.raises(HsmError, match="parameter set"):
        hsm.generate_key(KeySpec(ML_DSA_65, "wrong-param"))
    # The read-back refused the wrong parameter set and destroyed the key.
    assert store.objects == []
    with pytest.raises(KeyNotFound):
        hsm.public_key("wrong-param")


def test_generate_key_wraps_mechanism_listing_failure():
    store = _FakeStore()
    hsm, _store = _make_hsm(store)
    slot = hsm._token.slot
    slot.fail_on_call = slot.calls + 1
    with pytest.raises(HsmUnavailable,
                       match="could not read PKCS#11 mechanisms"):
        hsm.generate_key(KeySpec(ML_DSA_65, "mechanisms-fail"))
    assert store.generate_calls == []


def test_generate_key_accepts_token_that_honoured_template_positive_control():
    store = _FakeStore()
    hsm, _store = _make_hsm(store)
    info = hsm.generate_key(KeySpec(ML_DSA_65, "honoured"))
    assert info.algorithm == ML_DSA_65
    assert len(info.public_key) == ML_DSA_65_PUBLIC_KEY_LEN
    hsm.destroy_key("honoured")
    with pytest.raises(KeyNotFound):
        hsm.public_key("honoured")


# -- live-token integration test ---------------------------------------------

@requires_token
def test_live_token_ml_dsa_if_supported():
    hsm = MlDsa65Pkcs11Hsm(
        PKCS11_MODULE, token_label=TOKEN_LABEL, user_pin=USER_PIN)
    try:
        if ML_DSA_65 not in hsm.capabilities():
            # Missing token mechanism or a binding that cannot express
            # ML-DSA (python-pkcs11 0.9.4): must refuse, never fall back.
            with pytest.raises((UnsupportedAlgorithm, UnsupportedOperation)):
                hsm.generate_key(KeySpec(
                    ML_DSA_65, _unique_label("live-refused")))
            return
        label = _unique_label("live")
        info = hsm.generate_key(KeySpec(ML_DSA_65, label))
        try:
            message = b"bubble ml-dsa-65 live"
            signature = hsm.sign(label, message)
            assert len(signature) == ML_DSA_65_SIGNATURE_LEN
            assert hsm.verify(label, message, signature) is True
            assert verify_with_public_key(
                ML_DSA_65, info.public_key, message, signature) is True
        finally:
            try:
                hsm.destroy_key(label)
            except KeyNotFound:
                pass
    finally:
        hsm.close()
