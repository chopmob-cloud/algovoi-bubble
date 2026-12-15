# SPDX-License-Identifier: Apache-2.0
"""suite_providers.py — executable model of charter v0.2 P3 (crypto-agility).

suite_registry.py models WHEN a suite is in service (negotiation, shred
permanence, measured ratchet cost). This module models WHAT a suite
resolves to. A Provider bound to a suite_id resolves the suite's declared
primitives against the deployed toolchain and REFUSES (I10) when a
required primitive is absent — never degrades to a classical stand-in,
never substitutes a "close enough" algorithm.

The agility mechanism: call sites ask the provider for operations
(sign/verify/encapsulate/decapsulate/digest) and never name an algorithm.
The family is decided solely by the suite_id the provider was bound to,
so swapping the suite swaps the family with zero call-site edits. Key
creation follows P6: generated keys come from the library CSPRNG; seeded
keys exist only for frozen vectors (Rule 3) and enforce exact seed
lengths — a wrong-length seed is a ValueError, never a truncate/pad.

Sandbox reference model only; no live keys are handled here.
"""

from __future__ import annotations

from cryptography.hazmat.primitives import hashes

from suite_registry import ResurrectionRefused


class UnknownSuite(Exception):
    """The suite_id names no provider spec (or no registry entry)."""


class PrimitiveUnavailable(Exception):
    """I10: a primitive the suite requires is absent from this toolchain."""


class OperationUnavailable(Exception):
    """The suite declares no primitive for the requested operation."""


_DISPLAY = {"ed25519": "Ed25519", "mldsa65": "ML-DSA-65",
            "mlkem768": "ML-KEM-768", "sha256": "SHA-256",
            "secp256k1": "secp256k1/ECDSA"}

# Seed lengths per family (Rule 3: seeded keys are for frozen vectors only).
_SEED_LEN = {"ed25519": 32, "mldsa65": 32, "mlkem768": 64, "secp256k1": 32}

_SEED_FACTORY = {
    "ed25519": lambda cls, seed: cls.from_private_bytes(seed),
    "mldsa65": lambda cls, seed: cls.from_seed_bytes(seed),
    "mlkem768": lambda cls, seed: cls.from_seed_bytes(seed),
    "secp256k1": lambda cls, seed: cls.from_seed_bytes(seed),
}

# suite_id -> required primitives, by role. Suite IDs here are model
# fixtures; the frozen corpus names ("bubble-hybrid-2026", ...) remain
# governed by sign_binding.py / bubble_conform.py.
SPECS = {
    "bubble-agility-classical-v1": {"sig": "ed25519", "hash": "sha256"},
    "bubble-agility-pqc-v1": {"sig": "mldsa65", "hash": "sha256"},
    "bubble-agility-kem-v1": {"kem": "mlkem768", "hash": "sha256"},
    "bubble-agility-hybrid-v1": {"sig": "mldsa65", "kem": "mlkem768",
                                 "hash": "sha256"},
    # AVM-native suite identifiers for Algorand and VOI deployments.
    # Same primitive combinations as the agility suites above; the AVM
    # identifiers are first-class names, not aliases -- a suite_id is
    # part of the era-key binding, so bubble-avm-pqc-v1 and
    # bubble-agility-pqc-v1 derive DIFFERENT era keys from the same
    # secret.  Use chain_context.ALGORAND_MAINNET_HABITAT or
    # chain_context.VOI_MAINNET_HABITAT as the habitat_digest.
    "bubble-avm-classical-v1": {"sig": "ed25519", "hash": "sha256"},
    "bubble-avm-pqc-v1":       {"sig": "mldsa65", "hash": "sha256"},
    "bubble-avm-kem-v1":       {"kem": "mlkem768", "hash": "sha256"},
    "bubble-avm-hybrid-v1":    {"sig": "mldsa65", "kem": "mlkem768",
                                "hash": "sha256"},
    # EVM-native suite identifiers (Ethereum, ARC chain 5042).
    # Classical signing uses secp256k1/ECDSA, the EVM-native algorithm.
    # Use chain_context.ETHEREUM_MAINNET_HABITAT or ARC_MAINNET_HABITAT
    # as the habitat_digest.
    "bubble-evm-classical-v1": {"sig": "secp256k1", "hash": "sha256"},
    "bubble-evm-pqc-v1":       {"sig": "mldsa65",   "hash": "sha256"},
    "bubble-evm-kem-v1":       {"kem": "mlkem768",   "hash": "sha256"},
    "bubble-evm-hybrid-v1":    {"sig": "mldsa65", "kem": "mlkem768",
                                "hash": "sha256"},
    # Bitcoin suite identifiers (UTXO; secp256k1 native signing).
    # Use chain_context.BTC_MAINNET_HABITAT as the habitat_digest.
    "bubble-btc-classical-v1": {"sig": "secp256k1", "hash": "sha256"},
    "bubble-btc-pqc-v1":       {"sig": "mldsa65",   "hash": "sha256"},
    "bubble-btc-kem-v1":       {"kem": "mlkem768",   "hash": "sha256"},
    "bubble-btc-hybrid-v1":    {"sig": "mldsa65", "kem": "mlkem768",
                                "hash": "sha256"},
}


# ---------------------------------------------------------------------------
# secp256k1 adapter: wraps ECDSA to present the same interface as Ed25519
# ---------------------------------------------------------------------------

class _SECP256K1Adapter:
    """Adapts cryptography's secp256k1/ECDSA to the Ed25519-compatible interface.

    Provider.sign(msg) and verify(sig, msg) work without knowing whether the
    underlying key is Ed25519 or secp256k1.  Signatures use ECDSA with SHA-256
    (DER-encoded) — the standard EVM transaction signing digest algorithm.
    """

    def __init__(self, private_key):
        self._priv = private_key

    @classmethod
    def generate(cls) -> "_SECP256K1Adapter":
        from cryptography.hazmat.primitives.asymmetric.ec import (
            generate_private_key, SECP256K1,
        )
        return cls(generate_private_key(SECP256K1()))

    @classmethod
    def from_seed_bytes(cls, seed: bytes) -> "_SECP256K1Adapter":
        """Deterministic key from a 32-byte seed (frozen-vector use only)."""
        from cryptography.hazmat.primitives.asymmetric.ec import (
            derive_private_key, SECP256K1,
        )
        return cls(derive_private_key(int.from_bytes(seed, "big"), SECP256K1()))

    def sign(self, msg: bytes) -> bytes:
        from cryptography.hazmat.primitives.asymmetric.ec import ECDSA
        from cryptography.hazmat.primitives.hashes import SHA256
        return self._priv.sign(msg, ECDSA(SHA256()))

    def public_key(self) -> "_SECP256K1PublicKey":
        return _SECP256K1PublicKey(self._priv.public_key())


class _SECP256K1PublicKey:
    def __init__(self, pub):
        self._pub = pub

    def verify(self, sig: bytes, msg: bytes) -> None:
        """Raise InvalidSignature on failure (same contract as Ed25519)."""
        from cryptography.hazmat.primitives.asymmetric.ec import ECDSA
        from cryptography.hazmat.primitives.hashes import SHA256
        self._pub.verify(sig, msg, ECDSA(SHA256()))

    def public_bytes_raw(self) -> bytes:
        from cryptography.hazmat.primitives.serialization import (
            Encoding, PublicFormat,
        )
        return self._pub.public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)


def detect_toolchain() -> dict:
    """Probe what the DEPLOYED cryptography actually exposes.

    Primitives are probed by importing the native submodule (never by
    package name); a family that is absent is simply not in the mapping,
    so binding a suite that requires it refuses instead of degrading.
    """
    tc: dict = {}
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey as _ed,
        )
        tc["ed25519"] = _ed
    except (ImportError, AttributeError):
        pass
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa as _m
        tc["mldsa65"] = _m.MLDSA65PrivateKey
    except (ImportError, AttributeError):
        pass
    try:
        from cryptography.hazmat.primitives.asymmetric import mlkem as _k
        tc["mlkem768"] = _k.MLKEM768PrivateKey
    except (ImportError, AttributeError):
        pass
    try:
        from cryptography.hazmat.primitives.asymmetric.ec import (
            generate_private_key as _ec_gen,
            SECP256K1 as _SECP256K1_curve,
            ECDSA as _ECDSA,
        )
        from cryptography.hazmat.primitives.asymmetric.ec import (
            EllipticCurvePrivateKey as _ECPriv,
        )
        tc["secp256k1"] = _SECP256K1Adapter
    except (ImportError, AttributeError):
        pass
    tc["sha256"] = hashes.SHA256
    return tc


def pqc_available() -> bool:
    return "mldsa65" in detect_toolchain()


def kem_available() -> bool:
    return "mlkem768" in detect_toolchain()


class Provider:
    """The algorithm family behind an operation set, bound to a suite_id.

    Binding resolves every primitive the suite declares against the
    toolchain BEFORE the provider exists: a missing primitive is an I10
    refusal at bind time, so a provider that cannot serve its suite is
    never constructed. Operations then dispatch on the resolved family;
    an operation the suite does not declare is itself a refusal.
    """

    def __init__(self, suite_id: str, *, toolchain: dict | None = None,
                 specs: dict | None = None, registry=None,
                 seed: bytes | None = None):
        specs = SPECS if specs is None else specs
        if suite_id not in specs:
            raise UnknownSuite(f"suite {suite_id!r} has no provider spec")
        if registry is not None:
            suite = registry.get(suite_id)  # UnknownSuite if unregistered
            if suite.status == "shredded":
                raise ResurrectionRefused(
                    f"suite {suite_id!r} is shredded and cannot be "
                    "resolved to a provider")
        tc = detect_toolchain() if toolchain is None else toolchain
        self.suite_id = suite_id
        self._spec = dict(specs[suite_id])
        missing = sorted({p for p in self._spec.values() if p not in tc})
        if missing:
            names = ", ".join(_DISPLAY.get(p, p) for p in missing)
            raise PrimitiveUnavailable(
                f"{names} unavailable in this toolchain; refusing rather "
                "than degrading to a classical stand-in (I10)")
        self._prim = {role: tc[name] for role, name in self._spec.items()}
        self._keys = self._make_keys(seed)

    # -- key creation (P6: CSPRNG path; seeded path is vector-only) --

    def _make_keys(self, seed) -> dict:
        """Generate one key per key-bearing role.

        A suite with more than one key primitive (e.g. hybrid sig+kem)
        cannot be seeded with a single seed: the two families require
        different seed lengths and the roles are independent.  A seed on
        a multi-key suite is refused rather than silently applied to only
        one role (Rule 3).
        """
        key_roles = [r for r in ("sig", "kem") if r in self._prim]
        if not key_roles:
            if seed is not None:
                raise ValueError(
                    "suite declares no key primitive; a seed is refused "
                    "rather than ignored")
            return {}
        if seed is not None and len(key_roles) > 1:
            raise ValueError(
                f"suite {self.suite_id!r} has {len(key_roles)} key primitives "
                f"({', '.join(key_roles)}); a single seed cannot seed both — "
                "refused rather than silently applied to one role (Rule 3)")
        keys: dict = {}
        for role in key_roles:
            prim = self._spec[role]
            cls = self._prim[role]
            if seed is None:
                keys[role] = cls.generate()
            else:
                want = _SEED_LEN.get(prim)
                if not isinstance(seed, (bytes, bytearray)) or len(seed) != want:
                    raise ValueError(
                        f"seed for {_DISPLAY.get(prim, prim)} must be exactly "
                        f"{want} bytes")
                keys[role] = _SEED_FACTORY[prim](cls, bytes(seed))
        return keys

    # -- operations (call sites never name an algorithm) --

    def _require(self, role: str):
        if role not in self._prim:
            raise OperationUnavailable(
                f"suite {self.suite_id!r} declares no {role} primitive; "
                "refusing rather than substituting (I10)")
        key = self._keys.get(role)
        if key is None:
            raise OperationUnavailable(
                f"suite {self.suite_id!r} holds no key for role {role!r}; "
                "refusing rather than substituting (I10)")
        return key

    def sign(self, msg: bytes) -> bytes:
        return self._require("sig").sign(msg)

    def verify(self, sig: bytes, msg: bytes) -> bool:
        key = self._require("sig")
        # Verification lives on the PUBLIC key in every deployed family
        # (ed25519/mldsa private keys expose sign only — probed live,
        # AttributeError on priv.verify). Resolve the verifier, fail
        # closed: InvalidSignature OR a wrongly typed argument is a
        # verification FAILURE — never a crash, never a pass.
        verifier = getattr(key, "verify", None)
        if verifier is None:
            verifier = key.public_key().verify
        try:
            verifier(sig, msg)
        except Exception:
            return False
        return True

    def public_key(self):
        # Return the sig key's public key; fall back to kem if sig-only suite.
        key = self._keys.get("sig") if self._keys.get("sig") is not None else self._keys.get("kem")
        if key is None:
            raise OperationUnavailable(
                f"suite {self.suite_id!r} holds no key material; refusing "
                "rather than substituting (I10)")
        return key.public_key()

    def public_key_bytes(self) -> bytes:
        return self.public_key().public_bytes_raw()

    def encapsulate(self):
        """KEM suites: -> (shared_secret, ciphertext)."""
        key = self._require("kem")
        return key.public_key().encapsulate()

    def decapsulate(self, ct: bytes) -> bytes:
        return self._require("kem").decapsulate(ct)

    def digest(self, data: bytes) -> bytes:
        if "hash" not in self._prim:
            raise OperationUnavailable(
                f"suite {self.suite_id!r} declares no hash primitive; "
                "refusing rather than substituting (I10)")
        h = hashes.Hash(self._prim["hash"]())
        h.update(data)
        return h.finalize()

    @property
    def roles(self):
        return sorted(self._prim)