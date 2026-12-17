# SPDX-License-Identifier: Apache-2.0
"""bubble_hsm_mldsa.py — PKCS#11 ML-DSA-65 provider for ``bubble_hsm``.

This is a separate provider from ``bubble_hsm_pkcs11.Pkcs11Hsm`` because
ML-DSA needs PKCS#11 v3.2 (or vendor) mechanism and key-type constants that
python-pkcs11 0.9.4 does not define:

* ``CKM_ML_DSA_KEY_PAIR_GEN`` = 0x0000001C
* ``CKM_ML_DSA`` = 0x0000001D (pure ML-DSA, optional
  ``CK_SIGN_ADDITIONAL_CONTEXT``; no parameter means hedged, empty context)
* ``CKK_ML_DSA`` = 0x0000004A
* ``CKA_PARAMETER_SET`` = 0x0000061D
* ``CKP_ML_DSA_65`` = 0x00000002

Constants are from the OASIS PKCS#11 v3.2 ``pkcs11t.h``.  Vendor-defined
mechanisms (for example AWS CloudHSM's ``CKM_CLOUDHSM_ML_DSA_KEY_PAIR_GEN``,
``CKM_CLOUDHSM_ML_DSA`` and ``CKA_CLOUDHSM_PARAMETER_SET``) are supported by
passing an :class:`MlDsaProfile`; their numeric values must come from the
vendor header and are deliberately not guessed here.  The external-mu vendor
mechanism is not admitted by any profile.

Binding requirement
-------------------

python-pkcs11 0.9.4's ``Mechanism`` and ``KeyType`` are closed ``IntEnum``
classes without ML-DSA members, ``Attribute`` has no ``PARAMETER_SET``, and
``pkcs11._pkcs11.MechanismWithParam`` rejects anything that is not a
``pkcs11.Mechanism`` instance (``ArgumentsBad("`mechanism` must be a
Mechanism.")``).  This provider therefore advertises ``ml-dsa-65`` only when
*the token exposes both mechanisms* and *the injected binding can express
them* (a typed mechanism member of the configured name/value, or a
``Mechanism(value)`` constructor that accepts the constant).  On python-pkcs11
0.9.4 that check fails closed: ``capabilities()`` is empty and every operation
refuses with ``UnsupportedAlgorithm``; there is no software fallback.

python-pkcs11 0.10.1 adds the typed ML-DSA members (``Mechanism.ML_DSA``,
``Mechanism.ML_DSA_KEY_PAIR_GEN``, ``KeyType.ML_DSA``,
``Attribute.PARAMETER_SET``), so on that version the same capability probe
advertises ``ml-dsa-65`` against a token that exposes the mechanisms.  The
``hsm`` extra therefore requires ``python-pkcs11>=0.10.1`` for ML-DSA.

Everything unexpected (wrong key type, wrong parameter set, token ignoring the
custody template) is refused; private material is never read back.
"""

from __future__ import annotations

import importlib
from dataclasses import dataclass

from bubble_hsm import (
    ML_DSA_65,
    HsmError,
    HsmProvider,
    HsmUnavailable,
    KeyExists,
    KeyInfo,
    KeyNotFound,
    KeySpec,
    UnsupportedAlgorithm,
    UnsupportedOperation,
    check_key_id,
    verify_with_public_key,
)

__all__ = [
    "CKM_ML_DSA_KEY_PAIR_GEN",
    "CKM_ML_DSA",
    "CKK_ML_DSA",
    "CKA_PARAMETER_SET",
    "CKP_ML_DSA_44",
    "CKP_ML_DSA_65",
    "CKP_ML_DSA_87",
    "ML_DSA_65_PUBLIC_KEY_LEN",
    "ML_DSA_65_SIGNATURE_LEN",
    "MlDsaProfile",
    "STANDARD_ML_DSA_PROFILE",
    "aws_cloudhsm_profile",
    "MlDsa65Pkcs11Hsm",
]

# PKCS#11 v3.2 constants (OASIS pkcs11t.h).
CKM_ML_DSA_KEY_PAIR_GEN = 0x0000001C
CKM_ML_DSA = 0x0000001D
CKK_ML_DSA = 0x0000004A
CKA_PARAMETER_SET = 0x0000061D
CKP_ML_DSA_44 = 0x00000001
CKP_ML_DSA_65 = 0x00000002
CKP_ML_DSA_87 = 0x00000003

ML_DSA_65_PUBLIC_KEY_LEN = 1952
ML_DSA_65_SIGNATURE_LEN = 3309


def _check_int(name: str, value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{name} must be a non-negative int")
    return value


@dataclass(frozen=True)
class MlDsaProfile:
    """Mechanism and attribute numbers for one ML-DSA PKCS#11 dialect.

    ``keypair_gen_enum_name`` and ``sign_enum_name`` are the attribute names
    on the binding's ``Mechanism`` enum to look for; a binding that instead
    constructs mechanisms from integers via ``Mechanism(value)`` also works.
    """

    name: str
    keypair_gen_mechanism: int
    sign_mechanism: int
    parameter_set_attribute: int
    parameter_set_65: int
    key_type: int = CKK_ML_DSA
    keypair_gen_enum_name: str = "ML_DSA_KEY_PAIR_GEN"
    sign_enum_name: str = "ML_DSA"

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not self.name:
            raise ValueError("profile name must be a non-empty string")
        _check_int("keypair_gen_mechanism", self.keypair_gen_mechanism)
        _check_int("sign_mechanism", self.sign_mechanism)
        _check_int("parameter_set_attribute", self.parameter_set_attribute)
        _check_int("parameter_set_65", self.parameter_set_65)
        _check_int("key_type", self.key_type)
        if self.keypair_gen_mechanism == self.sign_mechanism:
            raise ValueError(
                "keypair generation and signing mechanisms must differ")
        if (not isinstance(self.keypair_gen_enum_name, str)
                or not self.keypair_gen_enum_name):
            raise ValueError("keypair_gen_enum_name must be non-empty")
        if not isinstance(self.sign_enum_name, str) or not self.sign_enum_name:
            raise ValueError("sign_enum_name must be non-empty")


STANDARD_ML_DSA_PROFILE = MlDsaProfile(
    name="pkcs11-3.2",
    keypair_gen_mechanism=CKM_ML_DSA_KEY_PAIR_GEN,
    sign_mechanism=CKM_ML_DSA,
    parameter_set_attribute=CKA_PARAMETER_SET,
    parameter_set_65=CKP_ML_DSA_65,
)


def aws_cloudhsm_profile(
    *,
    keypair_gen_mechanism: int,
    sign_mechanism: int,
    parameter_set_attribute: int,
    parameter_set_65: int,
) -> MlDsaProfile:
    """Build an AWS CloudHSM vendor profile from the vendor header values.

    The numeric constants in ``cloudhsm_pkcs11_vendor_defs.h`` are not
    published as fixed PKCS#11 numbers; the caller must supply them rather
    than trust a guessed value.  ``CKM_CLOUDHSM_EXT_MU_ML_DSA`` is not
    accepted: external-mu stays disabled until equivalence is proven.
    """
    return MlDsaProfile(
        name="aws-cloudhsm",
        keypair_gen_mechanism=keypair_gen_mechanism,
        sign_mechanism=sign_mechanism,
        parameter_set_attribute=parameter_set_attribute,
        parameter_set_65=parameter_set_65,
        keypair_gen_enum_name="CLOUDHSM_ML_DSA_KEY_PAIR_GEN",
        sign_enum_name="CLOUDHSM_ML_DSA",
    )


class MlDsa65Pkcs11Hsm(HsmProvider):
    """PKCS#11 provider for ML-DSA-65 keys (pure FIPS 204, empty context).

    Parameters mirror :class:`bubble_hsm_pkcs11.Pkcs11Hsm`; ``profile``
    selects the PKCS#11 3.2 or a vendor mechanism dialect.
    """

    def __init__(self, module_path: str, *, token_label: str | None = None,
                 slot_id: int | None = None, user_pin: str | bytes | None = None,
                 pkcs11_module=None,
                 profile: MlDsaProfile = STANDARD_ML_DSA_PROFILE) -> None:
        if not isinstance(module_path, str) or not module_path:
            raise ValueError("module_path must be a non-empty string")
        if token_label is not None and (
                not isinstance(token_label, str) or not token_label):
            raise ValueError("token_label must be a non-empty string")
        if slot_id is not None and (
                isinstance(slot_id, bool) or not isinstance(slot_id, int)):
            raise ValueError("slot_id must be an int")
        if not isinstance(profile, MlDsaProfile):
            raise TypeError("profile must be an MlDsaProfile")
        try:
            self._pkcs11 = pkcs11_module or importlib.import_module("pkcs11")
        except ImportError as exc:
            raise HsmUnavailable(
                "python-pkcs11 is required for MlDsa65Pkcs11Hsm; install "
                "bubble-hsm[pkcs11]") from exc
        self._profile = profile

        self._closed = True
        self._session = None
        self._token = None
        self._parameter_set_attribute = profile.parameter_set_attribute
        self._key_type = profile.key_type
        self._keypair_gen_mechanism = None
        self._sign_mechanism = None
        try:
            self._lib = self._pkcs11.lib(module_path)
            self._token = self._select_token(token_label, slot_id)
            try:
                self._session = self._token.open(rw=True, user_pin=user_pin)
            except Exception as exc:
                already = getattr(self._pkcs11, "UserAlreadyLoggedIn", None)
                if (user_pin is not None and already is not None
                        and isinstance(exc, already)):
                    self._session = self._token.open(rw=True)
                else:
                    raise
            self._capabilities = self._probe_capabilities()
            self._closed = False
        except HsmError:
            self._force_close_session()
            raise
        except Exception as exc:
            self._force_close_session()
            raise HsmUnavailable(
                f"could not open PKCS#11 token: {type(exc).__name__}: {exc}"
            ) from exc

    # -- construction helpers -------------------------------------------------

    def _select_token(self, token_label: str | None, slot_id: int | None):
        tokens = list(self._lib.get_tokens())
        if slot_id is not None:
            tokens = [t for t in tokens if t.slot.slot_id == slot_id]
        if token_label is not None:
            tokens = [t for t in tokens if t.label == token_label]
        else:
            tokens = [t for t in tokens if t.label]
        if not tokens:
            raise HsmUnavailable(
                "no initialised PKCS#11 token matched the request "
                f"(token_label={token_label!r}, slot_id={slot_id!r})")
        if len(tokens) > 1:
            raise HsmUnavailable(
                "multiple PKCS#11 tokens matched; pass token_label or slot_id")
        return tokens[0]

    def _binding_attribute(self, value: int, enum_name: str):
        attribute = self._pkcs11.Attribute
        member = getattr(attribute, enum_name, None)
        if member is not None and int(member) == int(value):
            return member
        return value

    def _binding_key_type(self, value: int):
        key_type_enum = self._pkcs11.KeyType
        member = getattr(key_type_enum, "ML_DSA", None)
        if member is not None and int(member) == int(value):
            return member
        return value

    def _resolve_mechanism(self, value: int, enum_name: str):
        """Return a mechanism object the binding accepts, or ``None``.

        A typed enum member of the configured name/value is used when one
        exists; otherwise the binding's ``Mechanism(value)`` constructor is
        tried.  A binding that can do neither is not capable of ML-DSA, so
        ``None`` is returned and the capability is withheld.
        """
        mechanism_enum = self._pkcs11.Mechanism
        member = getattr(mechanism_enum, enum_name, None)
        if member is not None and int(member) == int(value):
            return member
        try:
            return mechanism_enum(value)
        except (ValueError, TypeError):
            return None

    def _probe_capabilities(self) -> frozenset[str]:
        self._parameter_set_attribute = self._binding_attribute(
            self._profile.parameter_set_attribute, "PARAMETER_SET")
        self._key_type = self._binding_key_type(self._profile.key_type)
        self._keypair_gen_mechanism = self._resolve_mechanism(
            self._profile.keypair_gen_mechanism,
            self._profile.keypair_gen_enum_name)
        self._sign_mechanism = self._resolve_mechanism(
            self._profile.sign_mechanism, self._profile.sign_enum_name)
        try:
            mechanisms = {
                int(mechanism)
                for mechanism in self._token.slot.get_mechanisms()
            }
        except Exception as exc:
            raise HsmUnavailable(
                f"could not read PKCS#11 mechanisms: {type(exc).__name__}: "
                f"{exc}") from exc
        required = {
            int(self._profile.keypair_gen_mechanism),
            int(self._profile.sign_mechanism),
        }
        if (required <= mechanisms
                and self._keypair_gen_mechanism is not None
                and self._sign_mechanism is not None):
            return frozenset({ML_DSA_65})
        return frozenset()

    # -- lifecycle ------------------------------------------------------------

    def _force_close_session(self) -> None:
        session = getattr(self, "_session", None)
        if session is not None:
            try:
                session.close()
            except Exception:
                pass
        self._session = None
        self._closed = True

    def close(self) -> None:
        self._force_close_session()

    def _require_open(self) -> None:
        if self._closed or self._session is None:
            raise HsmError("PKCS#11 provider is closed")

    # -- object lookup --------------------------------------------------------

    def _get_objects(self, attrs: dict) -> list:
        try:
            return list(self._session.get_objects(attrs))
        except self._pkcs11.PKCS11Error as exc:
            raise HsmError(
                f"PKCS#11 object lookup failed: {type(exc).__name__}: {exc}"
            ) from exc

    def _get_key_object(self, key_id: str, object_class, what: str):
        attribute = self._pkcs11.Attribute
        objects = self._get_objects({
            attribute.CLASS: object_class,
            attribute.LABEL: key_id,
        })
        if not objects:
            raise KeyNotFound(f"no {what} with key_id {key_id!r}")
        if len(objects) > 1:
            raise HsmError(
                f"ambiguous PKCS#11 {what}: multiple objects labelled "
                f"{key_id!r}")
        return objects[0]

    # -- HsmProvider: capabilities / public key / sign -----------------------

    def capabilities(self) -> frozenset[str]:
        self._require_open()
        return self._capabilities

    def public_key(self, key_id: str) -> KeyInfo:
        key_id = check_key_id(key_id)
        self._require_open()
        pkcs11 = self._pkcs11
        attribute = pkcs11.Attribute
        try:
            obj = self._get_key_object(
                key_id, pkcs11.ObjectClass.PUBLIC_KEY, "public key")
            key_type = obj[attribute.KEY_TYPE]
            if int(key_type) != int(self._profile.key_type):
                raise UnsupportedAlgorithm(
                    f"PKCS#11 key type {key_type!r} is not ML-DSA")
            parameter_set = obj[self._parameter_set_attribute]
            if int(parameter_set) != int(self._profile.parameter_set_65):
                raise UnsupportedAlgorithm(
                    "ML-DSA key on token is not ML-DSA-65 "
                    f"(CKA_PARAMETER_SET={parameter_set!r})")
            value = bytes(obj[attribute.VALUE])
            if len(value) != ML_DSA_65_PUBLIC_KEY_LEN:
                raise HsmError(
                    f"ML-DSA-65 public key must be "
                    f"{ML_DSA_65_PUBLIC_KEY_LEN} bytes, got {len(value)}")
            return KeyInfo(
                key_id=key_id, algorithm=ML_DSA_65,
                public_key=value, label=key_id)
        except HsmError:
            raise
        except pkcs11.PKCS11Error as exc:
            raise HsmError(
                f"could not read public key {key_id!r}: "
                f"{type(exc).__name__}: {exc}") from exc
        except (KeyError, NotImplementedError, TypeError, ValueError) as exc:
            raise HsmError(
                f"could not read public key {key_id!r}: "
                f"{type(exc).__name__}: {exc}") from exc

    def sign(self, key_id: str, message: bytes) -> bytes:
        key_id = check_key_id(key_id)
        if not isinstance(message, (bytes, bytearray, memoryview)):
            raise TypeError("message must be bytes-like")
        message = bytes(message)
        self._require_open()
        pkcs11 = self._pkcs11
        info = self.public_key(key_id)
        if info.algorithm != ML_DSA_65:
            raise UnsupportedAlgorithm(
                f"{info.algorithm!r} is not supported by this provider")
        if self._sign_mechanism is None:
            raise UnsupportedAlgorithm(
                "token/binding cannot express CKM_ML_DSA; ML-DSA-65 is not "
                "available")
        private = self._get_key_object(
            key_id, pkcs11.ObjectClass.PRIVATE_KEY, "private key")
        try:
            private_type = private[pkcs11.Attribute.KEY_TYPE]
            if int(private_type) != int(self._profile.key_type):
                raise HsmError(
                    "public and private key types disagree for "
                    f"{key_id!r}")
            # Pure ML-DSA with an empty FIPS 204 context: CKM_ML_DSA with no
            # parameter is hedged with context len 0 / pContext NULL.  Never
            # pass a prehash/HashML-DSA mechanism or a context string here.
            signature = bytes(private.sign(
                message, mechanism=self._sign_mechanism))
        except HsmError:
            raise
        except pkcs11.PKCS11Error as exc:
            raise HsmError(
                f"PKCS#11 signing failed for {key_id!r}: "
                f"{type(exc).__name__}: {exc}") from exc
        except (KeyError, NotImplementedError, TypeError, ValueError) as exc:
            raise HsmError(
                f"PKCS#11 signing failed for {key_id!r}: "
                f"{type(exc).__name__}: {exc}") from exc
        if len(signature) != ML_DSA_65_SIGNATURE_LEN:
            raise HsmError(
                f"token returned a {len(signature)}-byte ML-DSA-65 "
                "signature")
        if not verify_with_public_key(
                ML_DSA_65, info.public_key, message, signature):
            raise HsmError(
                "token returned an ML-DSA-65 signature that does not verify "
                f"under the key's public key for {key_id!r}")
        return signature

    # -- optional key lifecycle ----------------------------------------------

    def generate_key(self, spec: KeySpec) -> KeyInfo:
        if not isinstance(spec, KeySpec):
            raise TypeError("spec must be a KeySpec")
        self._require_open()
        if spec.algorithm not in self._capabilities:
            raise UnsupportedAlgorithm(
                f"token cannot generate/sign {spec.algorithm!r}; supported: "
                f"{sorted(self._capabilities)}")
        pkcs11 = self._pkcs11
        attribute = pkcs11.Attribute
        label = spec.label

        existing = self._get_objects({attribute.LABEL: label})
        if existing:
            raise KeyExists(f"a PKCS#11 object already has label {label!r}")

        try:
            mechanisms = {
                int(mechanism)
                for mechanism in self._token.slot.get_mechanisms()
            }
        except Exception as exc:
            raise HsmUnavailable(
                f"could not read PKCS#11 mechanisms: "
                f"{type(exc).__name__}: {exc}") from exc
        try:
            if int(self._profile.keypair_gen_mechanism) not in mechanisms:
                raise UnsupportedOperation(
                    f"token has no {self._profile.keypair_gen_enum_name} "
                    "mechanism; provision the key externally")
            if self._keypair_gen_mechanism is None:
                raise UnsupportedAlgorithm(
                    "token/binding cannot express "
                    f"{self._profile.keypair_gen_enum_name}; ML-DSA-65 is not "
                    "available")
            self._session.generate_keypair(
                self._key_type,
                store=True,
                label=label,
                mechanism=self._keypair_gen_mechanism,
                public_template={
                    self._parameter_set_attribute:
                        self._profile.parameter_set_65,
                    attribute.VERIFY: True,
                },
                private_template={
                    attribute.SENSITIVE: True,
                    attribute.EXTRACTABLE: False,
                    attribute.PRIVATE: True,
                    attribute.SIGN: True,
                    attribute.DERIVE: False,
                    attribute.UNWRAP: False,
                },
            )
        except HsmError:
            raise
        except pkcs11.PKCS11Error as exc:
            raise HsmError(
                f"PKCS#11 key generation failed for {label!r}: "
                f"{type(exc).__name__}: {exc}") from exc
        except (KeyError, NotImplementedError, TypeError, ValueError) as exc:
            raise HsmError(
                f"PKCS#11 key generation failed for {label!r}: "
                f"{type(exc).__name__}: {exc}") from exc

        self._verify_custody_attributes(label)

        try:
            return self.public_key(label)
        except Exception as exc:
            destroyed = False
            try:
                self.destroy_key(label)
                destroyed = True
            except Exception:
                pass
            outcome = ("the unverified key was destroyed rather than kept"
                       if destroyed else
                       "the unverified key could not be destroyed and "
                       "remains on the token")
            raise HsmError(
                f"generated key {label!r} could not be described after "
                f"creation: {type(exc).__name__}: {exc}; {outcome}") from exc

    def _verify_custody_attributes(self, label: str) -> None:
        """Read the generated key back; refuse a token that ignored the
        custody template or parameter set instead of trusting it."""
        pkcs11 = self._pkcs11
        attribute = pkcs11.Attribute
        try:
            private = self._get_key_object(
                label, pkcs11.ObjectClass.PRIVATE_KEY, "private key")
            sensitive = private[attribute.SENSITIVE]
            extractable = private[attribute.EXTRACTABLE]
            parameter_set = int(private[self._parameter_set_attribute])
        except (pkcs11.PKCS11Error, HsmError, KeyError, NotImplementedError,
                TypeError, ValueError) as exc:
            destroyed = True
            try:
                self.destroy_key(label)
            except Exception:
                destroyed = False
            suffix = ("; the unverified key was destroyed rather than kept"
                      if destroyed else
                      "; the unverified key could not be destroyed and "
                      "remains on the token")
            raise HsmError(
                f"could not verify the custody attributes of generated key "
                f"{label!r}: {type(exc).__name__}: {exc}{suffix}") from exc
        if sensitive is not True or extractable is not False:
            destroyed = False
            try:
                self.destroy_key(label)
                destroyed = True
            except Exception:
                pass
            outcome = ("the unverified key was destroyed rather than kept"
                       if destroyed else
                       "the unverified key could not be destroyed and "
                       "remains on the token")
            raise HsmError(
                f"token did not honour the custody template for {label!r} "
                f"(CKA_SENSITIVE={sensitive!r}, "
                f"CKA_EXTRACTABLE={extractable!r}); {outcome}")
        if parameter_set != int(self._profile.parameter_set_65):
            destroyed = False
            try:
                self.destroy_key(label)
                destroyed = True
            except Exception:
                pass
            outcome = ("the wrong-parameter-set key was destroyed rather "
                       "than kept" if destroyed else
                       "the wrong-parameter-set key could not be destroyed "
                       "and remains on the token")
            raise HsmError(
                f"token did not honour the ML-DSA-65 parameter set for "
                f"{label!r} (CKA_PARAMETER_SET={parameter_set!r}, expected "
                f"{int(self._profile.parameter_set_65)}); {outcome}")

    def destroy_key(self, key_id: str) -> None:
        key_id = check_key_id(key_id)
        self._require_open()
        pkcs11 = self._pkcs11
        attribute = pkcs11.Attribute
        objects = self._get_objects({attribute.LABEL: key_id})
        classes = (pkcs11.ObjectClass.PUBLIC_KEY,
                   pkcs11.ObjectClass.PRIVATE_KEY)
        key_objects = []
        for obj in objects:
            try:
                if obj[attribute.CLASS] in classes:
                    key_objects.append((obj[attribute.CLASS], obj))
            except pkcs11.PKCS11Error as exc:
                raise HsmError(
                    "could not read PKCS#11 object class during destroy: "
                    f"{type(exc).__name__}: {exc}") from exc
        if not key_objects:
            raise KeyNotFound(f"no key with key_id {key_id!r}")
        private = [o for cls, o in key_objects
                   if cls == pkcs11.ObjectClass.PRIVATE_KEY]
        public = [o for cls, o in key_objects
                  if cls == pkcs11.ObjectClass.PUBLIC_KEY]
        if len(private) > 1 or len(public) > 1:
            raise HsmError(
                f"ambiguous key objects for label {key_id!r}; refusing to "
                "destroy")
        if not private or not public:
            raise HsmError(
                f"label {key_id!r} resolves to an incomplete key pair "
                f"({len(private)} private, {len(public)} public object "
                "visible to this session); refusing to destroy a half pair")
        try:
            for obj in private + public:
                obj.destroy()
        except pkcs11.PKCS11Error as exc:
            raise HsmError(
                f"PKCS#11 key destruction failed for {key_id!r}: "
                f"{type(exc).__name__}: {exc}") from exc
        remaining = []
        for obj in self._get_objects({attribute.LABEL: key_id}):
            try:
                if obj[attribute.CLASS] in classes:
                    remaining.append(obj)
            except pkcs11.PKCS11Error as exc:
                raise HsmError(
                    "could not re-query PKCS#11 objects after destroy: "
                    f"{type(exc).__name__}: {exc}") from exc
        if remaining:
            raise HsmError(
                f"PKCS#11 destroy reported success for {key_id!r} but "
                f"{len(remaining)} key object(s) remain on the token")
