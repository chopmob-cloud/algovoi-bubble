# SPDX-License-Identifier: Apache-2.0
"""bubble_hsm_pkcs11.py — PKCS#11 reference implementation of ``bubble_hsm``.

Backed by ``python-pkcs11`` (imported lazily, so the interface package does
not require a PKCS#11 backend until this provider is constructed).  Keys
live on the token and are addressed by their PKCS#11 ``CKA_LABEL``; the
private key is generated/held with ``CKA_SENSITIVE=true``,
``CKA_EXTRACTABLE=false``, and ``CKA_PRIVATE=true`` (login required for use).
Key material is never read back; after generation ``CKA_SENSITIVE`` and
``CKA_EXTRACTABLE`` are read back to verify the token honoured the template,
and a key that did not is destroyed where the label is unambiguous — the
raised message states whether destruction happened or the key remains on
the token.

Supported algorithms (advertised only when the token exposes the required
mechanism):

``ecdsa-p256-sha256``
    ``CKM_ECDSA`` over a NIST P-256 key.  The adapter hashes the message
    with SHA-256 and converts the token's raw ``r || s`` output to DER.

``ed25519``
    ``CKM_EDDSA`` over a ``CKK_EC_EDWARDS`` key, when the token advertises
    ``CKM_EDDSA`` (SoftHSM 2.5.0 does not).  The curve is whatever the
    token's ``CKK_EC_EDWARDS`` support means — RFC 8032 edwards25519 on
    every known token.  ``CKA_EC_PARAMS`` is pinned to the DER-encoded
    id-Ed25519 OID (1.3.101.112, ``06 03 2b 65 70``): SoftHSM2-based PQC
    tokens reject the bare template with ``TemplateIncomplete``, as
    observed live against ``effectivesecurity/softhsm2pqc:0.1.6``.  The
    read path still refuses a point that is not 32 bytes.

``ml-dsa-65`` is **not** implemented here: PKCS#11 3.2 added ML-DSA
mechanisms, but python-pkcs11 0.9.4 has no typed support for them and
SoftHSM 2.5.0 has no such mechanisms.  A PQC-capable token requires a
separate provider that implements ``ml-dsa-65``; this reference refuses it
with ``UnsupportedAlgorithm`` rather than guessing.

Anything unexpected is refused; no operation falls back to software keys.
"""

from __future__ import annotations

import hashlib
import importlib

from bubble_hsm import (
    ECDSA_P256_SHA256,
    ED25519,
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
)

__all__ = ["Pkcs11Hsm", "ecdsa_p1363_to_der"]

# DER encoding of the namedCurve OID for secp256r1 / prime256v1 (1.2.840.10045.3.1.7).
_P256_PARAMS_DER = bytes.fromhex("06082a8648ce3d030107")
# DER-encoded id-Ed25519 OID (1.3.101.112); SoftHSM2 EC_EDWARDS generation
# requires CKA_EC_PARAMS rather than defaulting the curve.
_ED25519_PARAMS_DER = bytes.fromhex("06032b6570")
_P256_POINT_LEN = 65
_ED25519_KEY_LEN = 32
_ECDSA_RAW_SIG_LEN = 64
_EDDSA_SIG_LEN = 64

def _der_integer(value: bytes) -> bytes:
    """DER INTEGER for a big-endian unsigned value, minimal two's-complement."""
    number = int.from_bytes(value, "big")
    body = number.to_bytes(max(1, (number.bit_length() + 7) // 8), "big")
    if body[0] & 0x80:
        body = b"\x00" + body
    return b"\x02" + bytes([len(body)]) + body


def ecdsa_p1363_to_der(raw: bytes) -> bytes:
    """Convert a 64-byte ``r || s`` ECDSA signature to DER ECDSA-Sig-Value.

    PKCS#11 returns the two 32-byte big-endian integers concatenated; DER
    needs each as a minimal signed INTEGER inside a SEQUENCE.
    """
    if not isinstance(raw, (bytes, bytearray, memoryview)):
        raise TypeError("raw ECDSA signature must be bytes-like")
    raw = bytes(raw)
    if len(raw) != _ECDSA_RAW_SIG_LEN:
        raise HsmError(
            f"raw ECDSA signature must be {_ECDSA_RAW_SIG_LEN} bytes, "
            f"got {len(raw)}")
    body = _der_integer(raw[:_ECDSA_RAW_SIG_LEN // 2]) + _der_integer(
        raw[_ECDSA_RAW_SIG_LEN // 2:])
    return b"\x30" + bytes([len(body)]) + body


def _unwrap_ec_point(raw: bytes, expected_len: int) -> bytes:
    """Accept the raw point or the DER OCTET STRING wrapper some tokens use.

    PKCS#11 v2.40 says ``CKA_EC_POINT`` is DER-encoded (OCTET STRING);
    v2.40+ implementations such as SoftHSM return ``04 41 || point`` while
    others return the bare point.  Both are handled explicitly; anything
    else is refused.
    """
    raw = bytes(raw)
    result = None
    if len(raw) == expected_len:
        result = raw
    elif len(raw) == expected_len + 2 and raw[0] == 0x04 and raw[1] == expected_len:
        result = raw[2:]
    if result is None:
        raise HsmError(
            f"unexpected EC point encoding (length {len(raw)}, expected "
            f"{expected_len} raw or {expected_len + 2} wrapped)")
    if expected_len == _P256_POINT_LEN and result[0] != 0x04:
        raise HsmError(
            "P-256 public key is not an uncompressed SEC1 point")
    return result


class Pkcs11Hsm(HsmProvider):
    """PKCS#11 HSM provider using python-pkcs11.

    Parameters
    ----------
    module_path:
        Path to the PKCS#11 shared library (e.g. SoftHSM's ``softhsm2-x64.dll``
        or ``/usr/lib/softhsm/libsofthsm2.so``).
    token_label:
        Label of the token to open.  Required when more than one initialised
        token is visible.
    slot_id:
        Optional slot id filter (alternative to ``token_label``).
    user_pin:
        User PIN for ``C_Login`` (str/bytes), or ``None`` for tokens that do
        not require login.
    pkcs11_module:
        Injectable module for tests; defaults to importing ``pkcs11``.
    """

    def __init__(self, module_path: str, *, token_label: str | None = None,
                 slot_id: int | None = None, user_pin: str | bytes | None = None,
                 pkcs11_module=None) -> None:
        if not isinstance(module_path, str) or not module_path:
            raise ValueError("module_path must be a non-empty string")
        if token_label is not None and (
                not isinstance(token_label, str) or not token_label):
            raise ValueError("token_label must be a non-empty string")
        if slot_id is not None and (
                isinstance(slot_id, bool) or not isinstance(slot_id, int)):
            raise ValueError("slot_id must be an int")
        try:
            self._pkcs11 = pkcs11_module or importlib.import_module("pkcs11")
        except ImportError as exc:
            raise HsmUnavailable(
                "python-pkcs11 is required for Pkcs11Hsm; install "
                "bubble-hsm[pkcs11]") from exc

        self._closed = True
        self._session = None
        self._token = None
        try:
            self._lib = self._pkcs11.lib(module_path)
            self._token = self._select_token(token_label, slot_id)
            try:
                self._session = self._token.open(rw=True, user_pin=user_pin)
            except Exception as exc:
                # Login state is per-token, not per-session: if this process
                # already opened another provider on the same token, a second
                # C_Login returns CKR_USER_ALREADY_LOGGED_IN.  Reuse the
                # existing login with a plain session; if that login was a
                # different user, later operations fail closed on the token.
                # Match the concrete python-pkcs11 exception type, never a
                # class-name string: a differently sourced exception that
                # merely shares the name must not ride an unvalidated login.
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
            # Ignore uninitialised slots, which report an empty label.
            tokens = [t for t in tokens if t.label]
        if not tokens:
            raise HsmUnavailable(
                "no initialised PKCS#11 token matched the request "
                f"(token_label={token_label!r}, slot_id={slot_id!r})")
        if len(tokens) > 1:
            raise HsmUnavailable(
                "multiple PKCS#11 tokens matched; pass token_label or slot_id")
        return tokens[0]

    def _probe_capabilities(self) -> frozenset[str]:
        try:
            mechanisms = set(self._token.slot.get_mechanisms())
        except Exception as exc:
            raise HsmUnavailable(
                f"could not read PKCS#11 mechanisms: {type(exc).__name__}: {exc}"
            ) from exc
        mechanisms_enum = self._pkcs11.Mechanism
        capabilities = set()
        if mechanisms_enum.ECDSA in mechanisms:
            capabilities.add(ECDSA_P256_SHA256)
        eddsa = getattr(mechanisms_enum, "EDDSA", None)
        if eddsa is not None and eddsa in mechanisms:
            capabilities.add(ED25519)
        return frozenset(capabilities)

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
        key_type_enum = pkcs11.KeyType
        try:
            obj = self._get_key_object(
                key_id, pkcs11.ObjectClass.PUBLIC_KEY, "public key")
            key_type = obj[attribute.KEY_TYPE]
            if key_type == key_type_enum.EC:
                params = bytes(obj[attribute.EC_PARAMS])
                if params != _P256_PARAMS_DER:
                    raise UnsupportedAlgorithm(
                        "EC key on token is not NIST P-256 (secp256r1)")
                point = _unwrap_ec_point(
                    bytes(obj[attribute.EC_POINT]), _P256_POINT_LEN)
                if point[0] != 0x04:
                    raise HsmError(
                        "P-256 public key is not an uncompressed SEC1 point")
                return KeyInfo(
                    key_id=key_id, algorithm=ECDSA_P256_SHA256,
                    public_key=point, label=key_id)
            ed_key_type = getattr(key_type_enum, "EC_EDWARDS", None)
            if ed_key_type is not None and key_type == ed_key_type:
                point = _unwrap_ec_point(
                    bytes(obj[attribute.EC_POINT]), _ED25519_KEY_LEN)
                return KeyInfo(
                    key_id=key_id, algorithm=ED25519,
                    public_key=point, label=key_id)
            raise UnsupportedAlgorithm(
                f"PKCS#11 key type {key_type!r} is not supported")
        except HsmError:
            raise
        except pkcs11.PKCS11Error as exc:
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
        private = self._get_key_object(
            key_id, pkcs11.ObjectClass.PRIVATE_KEY, "private key")
        try:
            private_type = private[pkcs11.Attribute.KEY_TYPE]
            if info.algorithm == ECDSA_P256_SHA256:
                if private_type != pkcs11.KeyType.EC:
                    raise HsmError(
                        "public and private key types disagree for "
                        f"{key_id!r}")
                digest = hashlib.sha256(message).digest()
                raw = private.sign(digest, mechanism=pkcs11.Mechanism.ECDSA)
                if len(raw) != _ECDSA_RAW_SIG_LEN:
                    raise HsmError(
                        f"token returned a {len(raw)}-byte ECDSA signature")
                return ecdsa_p1363_to_der(raw)
            if info.algorithm == ED25519:
                if private_type != pkcs11.KeyType.EC_EDWARDS:
                    raise HsmError(
                        "public and private key types disagree for "
                        f"{key_id!r}")
                signature = private.sign(
                    message, mechanism=pkcs11.Mechanism.EDDSA)
                if len(signature) != _EDDSA_SIG_LEN:
                    raise HsmError(
                        f"token returned a {len(signature)}-byte EdDSA "
                        "signature")
                return signature
            raise UnsupportedAlgorithm(
                f"{info.algorithm!r} is not supported by this provider")
        except HsmError:
            raise
        except pkcs11.PKCS11Error as exc:
            raise HsmError(
                f"PKCS#11 signing failed for {key_id!r}: "
                f"{type(exc).__name__}: {exc}") from exc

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

        # Refuse to shadow an existing key: silently creating a duplicate
        # label would make later lookups ambiguous.
        existing = self._get_objects({attribute.LABEL: label})
        if existing:
            raise KeyExists(f"a PKCS#11 object already has label {label!r}")

        try:
            mechanisms = set(self._token.slot.get_mechanisms())
        except Exception as exc:
            raise HsmUnavailable(
                f"could not read PKCS#11 mechanisms: {type(exc).__name__}: {exc}"
            ) from exc
        try:
            if spec.algorithm == ECDSA_P256_SHA256:
                if pkcs11.Mechanism.EC_KEY_PAIR_GEN not in mechanisms:
                    raise UnsupportedOperation(
                        "token has no EC_KEY_PAIR_GEN mechanism; provision "
                        "the key externally")
                self._session.generate_keypair(
                    pkcs11.KeyType.EC,
                    store=True,
                    label=label,
                    mechanism=pkcs11.Mechanism.EC_KEY_PAIR_GEN,
                    public_template={
                        attribute.EC_PARAMS: _P256_PARAMS_DER,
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
            elif spec.algorithm == ED25519:
                if pkcs11.Mechanism.EC_EDWARDS_KEY_PAIR_GEN not in mechanisms:
                    raise UnsupportedOperation(
                        "token has no EC_EDWARDS_KEY_PAIR_GEN mechanism; "
                        "provision the key externally")
                self._session.generate_keypair(
                    pkcs11.KeyType.EC_EDWARDS,
                    store=True,
                    label=label,
                    mechanism=pkcs11.Mechanism.EC_EDWARDS_KEY_PAIR_GEN,
                    public_template={
                        attribute.EC_PARAMS: _ED25519_PARAMS_DER,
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
            else:  # capability set is built from the two branches above
                raise UnsupportedAlgorithm(
                    f"{spec.algorithm!r} is not supported by this provider")
        except HsmError:
            raise
        except pkcs11.PKCS11Error as exc:
            raise HsmError(
                f"PKCS#11 key generation failed for {label!r}: "
                f"{type(exc).__name__}: {exc}") from exc

        # A template only states intent; verify the token honoured it.  A
        # token that ignored CKA_SENSITIVE/CKA_EXTRACTABLE would leave an
        # extractable private key behind while generate_key reported success.
        self._verify_custody_attributes(label)

        try:
            return self.public_key(label)
        except Exception as exc:
            # Never leave a half-usable key behind if we cannot describe it,
            # and report honestly whether that destruction happened:
            # destroy_key refuses ambiguous or half-visible labels, and a
            # refusal must not be dressed up as a completed destruction.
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
        custody template instead of trusting it."""
        pkcs11 = self._pkcs11
        attribute = pkcs11.Attribute
        try:
            private = self._get_key_object(
                label, pkcs11.ObjectClass.PRIVATE_KEY, "private key")
            sensitive = private[attribute.SENSITIVE]
            extractable = private[attribute.EXTRACTABLE]
        except (pkcs11.PKCS11Error, HsmError) as exc:
            # The token will not describe the key in a verifiable form:
            # the read-back raised PKCS11Error, or the lookup failed
            # (KeyNotFound / ambiguous label raises HsmError).  Never keep
            # an unverified key: attempt destruction - destroy_key itself
            # refuses ambiguous or half-visible labels, so that refusal
            # wins - then report honestly whether the key was destroyed.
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
            # The key does not meet the custody contract: destroy it rather
            # than keep an extractable key and report success. Report
            # honestly whether the destruction actually happened: destroy_key
            # may refuse (ambiguous pair, half-visible key), and a refusal
            # must not be dressed up as a completed destruction.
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
        # Never destroy on an ambiguous label: a mis-targeted destroy would
        # remove an unrelated key with no recovery.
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
        # Never destroy a half-visible pair: if one half is not visible to
        # this session (e.g. no user login, so private objects are hidden),
        # destroying the visible half would report success while live key
        # material remains on the token.  Name the missing half.
        if not private or not public:
            raise HsmError(
                f"label {key_id!r} resolves to an incomplete key pair "
                f"({len(private)} private, {len(public)} public object "
                "visible to this session); refusing to destroy a half pair")
        try:
            # Private first: once it is gone the pair is unusable even if
            # the public-object delete fails afterwards.
            for obj in private + public:
                obj.destroy()
        except pkcs11.PKCS11Error as exc:
            raise HsmError(
                f"PKCS#11 key destruction failed for {key_id!r}: "
                f"{type(exc).__name__}: {exc}") from exc
        # Success means the label is gone, not merely that destroy()
        # returned: re-query and refuse to report success over leftovers.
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
