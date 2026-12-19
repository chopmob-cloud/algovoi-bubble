# SPDX-License-Identifier: Apache-2.0
"""bubble_custody.py — the user-selectable custody ladder for Bubble.

This module makes the custody ladder explicit and binds each rung to a
concrete ``bubble_hsm.HsmProvider``.  It holds no era keys: Bubble's era keys
remain in ``EpochStore`` and must stay software-side and shreddable (I1/I9).
The ladder applies to the authority/issuance keys around an era (PKI CA and
composite-authority lineage keys).

Rungs, lowest to highest custody:

``software`` (rung 0)
    In-memory software keys, explicitly a sandbox/test rung.  It refuses to
    construct unless ``allow_sandbox=True`` is passed.  Never present it as
    production custody.
``pkcs11-software`` (rung 1)
    A software PKCS#11 token (SoftHSM2, softhsm2pqc, Kryoptic, NSS
    softoken) using the PKCS#11 3.2 ML-DSA profile.  Portability/CI evidence
    only, not hardware custody.
``aws-kms`` (rung 2)
    AWS KMS asymmetric keys through ``bubble_hsm_kms.AwsKmsHsm``: ML-DSA-65
    and Ed25519, HSM-backed and multi-tenant, API access.  No PKCS#11.
``pkcs11-enterprise`` (rung 3)
    A dedicated or cloud PKCS#11 HSM (AWS CloudHSM, Thales Luna, Entrust
    nShield) using a caller-supplied vendor ML-DSA profile.  Vendor numeric
    constants are never guessed; ``ml_dsa_profile`` is required.

Every rung fails closed.  There is no automatic fallback from a higher rung
to a lower one, and a missing library is reported as an unavailable option,
not silently replaced.  Era keys and the HKDF ratchet stay outside every rung;
Stage 4 live issuance is outside the v1.0.0 scope and adopter-owned.

User-facing API
---------------
``ladder()`` / ``available_options()`` describe the choices;
``open_backend(name, **config)`` constructs the selected provider;
``authority_halves(provider, ml_dsa_key_id=..., ed25519_key_id=...)`` returns
the two ``sign_binding.SigningHalf`` objects for ``BubbleCA`` /
``BubCRL``; ``authority_proof(...)`` builds a composite-authority proof.
``bubble-custody --list`` prints the ladder.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from dataclasses import asdict, dataclass

from bubble_hsm import (
    ED25519,
    ML_DSA_65,
    HsmError,
    HsmKey,
    HsmProvider,
    KeyExists,
    KeyInfo,
    KeyNotFound,
    KeySpec,
    UnsupportedAlgorithm,
    check_key_id,
    verify_with_public_key,
)
from bubble_hsm_kms import AwsKmsHsm
from bubble_hsm_mldsa import (
    STANDARD_ML_DSA_PROFILE,
    MlDsa65Pkcs11Hsm,
    MlDsaProfile,
)
from bubble_hsm_pkcs11 import Pkcs11Hsm
import sign_binding

__all__ = [
    "CustodyOption",
    "CustodyPolicy",
    "CustodyStatement",
    "KeyRef",
    "LADDER",
    "OPTION_NAMES",
    "SandboxSoftwareHsm",
    "RoutedHsm",
    "available_options",
    "ladder",
    "make_statement",
    "open_backend",
    "authority_halves",
    "authority_proof",
    "main",
]

_LADDER_ALGORITHMS = (ML_DSA_65, ED25519)


@dataclass(frozen=True)
class CustodyOption:
    """One rung of the custody ladder (public description, no secrets)."""

    rung: int
    name: str
    description: str
    algorithms: tuple[str, ...]
    hardware: bool
    production: bool
    config: tuple[str, ...]

    def __post_init__(self) -> None:
        if not isinstance(self.rung, int) or isinstance(self.rung, bool) or self.rung < 0:
            raise ValueError("rung must be a non-negative int")
        for field in ("name", "description"):
            value = getattr(self, field)
            if not isinstance(value, str) or not value:
                raise ValueError(f"{field} must be a non-empty string")
        if not isinstance(self.algorithms, tuple) or not self.algorithms:
            raise ValueError("algorithms must be a non-empty tuple")
        if not isinstance(self.config, tuple):
            raise ValueError("config must be a tuple")


LADDER = (
    CustodyOption(
        rung=0,
        name="software",
        description=(
            "Sandbox software keys in memory; explicit allow_sandbox=True "
            "required; never production custody."
        ),
        algorithms=_LADDER_ALGORITHMS,
        hardware=False,
        production=False,
        config=("allow_sandbox",),
    ),
    CustodyOption(
        rung=1,
        name="pkcs11-software",
        description=(
            "Software PKCS#11 token (SoftHSM2, softhsm2pqc, Kryoptic, NSS "
            "softoken) with the PKCS#11 3.2 ML-DSA profile; CI/portability "
            "testing only, not hardware custody."
        ),
        algorithms=_LADDER_ALGORITHMS,
        hardware=False,
        production=False,
        config=("module_path", "token_label", "slot_id", "user_pin"),
    ),
    CustodyOption(
        rung=2,
        name="aws-kms",
        description=(
            "AWS KMS asymmetric keys (ML-DSA-65 + Ed25519), FIPS 140-3 L3 "
            "HSM-backed, multi-tenant, API only (no PKCS#11)."
        ),
        algorithms=_LADDER_ALGORITHMS,
        hardware=True,
        production=True,
        config=("region_name", "keys", "client"),
    ),
    CustodyOption(
        rung=3,
        name="pkcs11-enterprise",
        description=(
            "Dedicated or cloud PKCS#11 HSM (AWS CloudHSM, Thales Luna, "
            "Entrust nShield) with a caller-supplied vendor ML-DSA profile."
        ),
        algorithms=_LADDER_ALGORITHMS,
        hardware=True,
        production=True,
        config=("module_path", "token_label", "slot_id", "user_pin",
                "ml_dsa_profile"),
    ),
)
OPTION_NAMES = tuple(option.name for option in LADDER)
MAX_CUSTODY_MESSAGE_BYTES = 4096


@dataclass(frozen=True)
class KeyRef:
    """A public reference to one ladder-held key; it never holds key bytes."""

    rung: str
    key_id: str
    algorithm: str
    role: str = "authority"

    def __post_init__(self) -> None:
        for field in ("rung", "key_id", "algorithm", "role"):
            value = getattr(self, field)
            if not isinstance(value, str) or not value:
                raise ValueError(f"key reference {field} must be non-empty")
        if self.algorithm not in _LADDER_ALGORITHMS:
            raise ValueError(
                f"key reference algorithm {self.algorithm!r} is not supported"
            )

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass(frozen=True)
class CustodyStatement:
    """Public audit record of one ladder operation, with no secrets."""

    rung: str
    key_id: str
    algorithm: str
    operation: str
    outcome: str
    detail: str = ""

    def __post_init__(self) -> None:
        for field in ("rung", "key_id", "algorithm", "operation", "outcome"):
            value = getattr(self, field)
            if not isinstance(value, str) or not value:
                raise ValueError(f"custody statement {field} must be non-empty")
        if not isinstance(self.detail, str):
            raise ValueError("custody statement detail must be a string")

    def to_dict(self) -> dict:
        return asdict(self)

    def digest(self) -> str:
        encoded = json.dumps(
            self.to_dict(), sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()


@dataclass(frozen=True)
class CustodyPolicy:
    """Software-testable policy applied before a ladder sign operation."""

    allowed_rungs: tuple[str, ...] = OPTION_NAMES
    allowed_algorithms: tuple[str, ...] = _LADDER_ALGORITHMS
    max_message_bytes: int = MAX_CUSTODY_MESSAGE_BYTES

    def __post_init__(self) -> None:
        if not isinstance(self.allowed_rungs, tuple) or not self.allowed_rungs:
            raise ValueError("policy allowed_rungs must be a non-empty tuple")
        if not isinstance(self.allowed_algorithms, tuple) or not self.allowed_algorithms:
            raise ValueError("policy allowed_algorithms must be a non-empty tuple")
        if (not isinstance(self.max_message_bytes, int)
                or isinstance(self.max_message_bytes, bool)
                or self.max_message_bytes < 1):
            raise ValueError("policy max_message_bytes must be a positive int")

    def check(self, key_ref: KeyRef, *, operation: str = "sign",
              message_len: int = 0) -> None:
        if not isinstance(key_ref, KeyRef):
            raise HsmError("policy requires a KeyRef")
        if key_ref.rung not in self.allowed_rungs:
            raise HsmError(f"policy refuses custody rung {key_ref.rung!r}")
        if key_ref.algorithm not in self.allowed_algorithms:
            raise HsmError(f"policy refuses algorithm {key_ref.algorithm!r}")
        if not isinstance(operation, str) or operation not in {
            "sign", "public_key", "generate_key", "destroy_key"
        }:
            raise HsmError(f"policy refuses operation {operation!r}")
        if not isinstance(message_len, int) or isinstance(message_len, bool):
            raise HsmError("policy message_len must be an int")
        if message_len < 0 or message_len > self.max_message_bytes:
            raise HsmError(
                f"policy refuses message length {message_len}; "
                f"limit is {self.max_message_bytes} bytes"
            )


def make_statement(rung: str, key_ref: KeyRef, operation: str,
                   outcome: str, detail: str = "") -> CustodyStatement:
    if not isinstance(key_ref, KeyRef):
        raise HsmError("custody statement requires a KeyRef")
    if key_ref.rung != rung:
        raise HsmError("custody statement rung does not match the KeyRef")
    if operation not in {"sign", "public_key", "generate_key", "destroy_key", "open"}:
        raise HsmError(f"custody statement operation {operation!r} is invalid")
    return CustodyStatement(
        rung=rung, key_id=key_ref.key_id, algorithm=key_ref.algorithm,
        operation=operation, outcome=outcome, detail=detail,
    )


def _library_available(name: str) -> bool:
    try:
        __import__(name)
    except Exception:  # noqa: BLE001 - a broken optional backend is unavailable
        return False
    return True


def library_availability() -> dict[str, bool]:
    """Library-level availability only; no credentials or token are probed.

    The software rung can always serve Ed25519; whether it can also serve
    ML-DSA-65 depends on the optional PQC library and is reported by the
    provider's ``capabilities()``.
    """
    pkcs11_ok = _library_available("pkcs11")
    return {
        "software": True,
        "pkcs11-software": pkcs11_ok,
        "aws-kms": _library_available("boto3"),
        "pkcs11-enterprise": pkcs11_ok,
    }


def ladder() -> tuple[CustodyOption, ...]:
    """Return the ladder definitions in rung order."""
    return LADDER


def available_options() -> list[dict]:
    """Return public option descriptions plus library-level availability."""
    availability = library_availability()
    rows = []
    for option in LADDER:
        row = asdict(option)
        row["algorithms"] = list(option.algorithms)
        row["config"] = list(option.config)
        row["library_available"] = availability[option.name]
        row["availability_scope"] = "library only; no credential or token probe"
        rows.append(row)
    return rows


def _option(name: str) -> CustodyOption:
    for option in LADDER:
        if option.name == name:
            return option
    raise HsmError(
        f"unknown custody option {name!r}; choose one of {', '.join(OPTION_NAMES)}"
    )


class SandboxSoftwareHsm(HsmProvider):
    """Explicit sandbox software provider (rung 0); never production.

    Holds private key objects in memory.  Construction requires
    ``allow_sandbox=True`` so a production misconfiguration cannot silently
    land on software keys.
    """

    def __init__(self, *, allow_sandbox: bool = False) -> None:
        if allow_sandbox is not True:
            raise HsmError(
                "software custody is a sandbox; pass allow_sandbox=True "
                "explicitly (production must use a hardware-backed rung)"
            )
        self._keys: dict[str, tuple[str, object, bytes]] = {}
        self._closed = False

    def _require_open(self) -> None:
        if self._closed:
            raise HsmError("software custody provider is closed")

    def capabilities(self) -> frozenset[str]:
        self._require_open()
        if sign_binding.HYBRID_PQC_AVAILABLE:
            return frozenset({ED25519, ML_DSA_65})
        return frozenset({ED25519})

    def generate_key(self, spec: KeySpec) -> KeyInfo:
        self._require_open()
        if not isinstance(spec, KeySpec):
            raise TypeError("spec must be a KeySpec")
        if spec.label in self._keys:
            raise KeyExists(f"key label already exists: {spec.label!r}")
        if spec.algorithm == ED25519:
            key = sign_binding.new_key()
        elif spec.algorithm == ML_DSA_65:
            if not sign_binding.HYBRID_PQC_AVAILABLE:
                raise UnsupportedAlgorithm("ML-DSA-65 is unavailable in this toolchain")
            key = sign_binding.new_pqc_key()
        else:
            raise UnsupportedAlgorithm(
                f"software custody cannot create algorithm {spec.algorithm!r}"
            )
        raw = key.public_key().public_bytes_raw()
        self._keys[spec.label] = (spec.algorithm, key, raw)
        return KeyInfo(key_id=spec.label, algorithm=spec.algorithm,
                       public_key=raw, label=spec.label)

    def public_key(self, key_id: str) -> KeyInfo:
        self._require_open()
        key_id = check_key_id(key_id)
        entry = self._keys.get(key_id)
        if entry is None:
            raise KeyNotFound(f"no software key with key_id {key_id!r}")
        algorithm, _, raw = entry
        return KeyInfo(key_id=key_id, algorithm=algorithm, public_key=raw,
                       label=key_id)

    def sign(self, key_id: str, message: bytes) -> bytes:
        self._require_open()
        key_id = check_key_id(key_id)
        if not isinstance(message, (bytes, bytearray, memoryview)):
            raise TypeError("message must be bytes-like")
        message = bytes(message)
        entry = self._keys.get(key_id)
        if entry is None:
            raise KeyNotFound(f"no software key with key_id {key_id!r}")
        algorithm, key, raw = entry
        signature = key.sign(message)
        if not isinstance(signature, (bytes, bytearray, memoryview)) or not                 verify_with_public_key(algorithm, raw, message, bytes(signature)):
            raise HsmError(f"software key {key_id!r} produced an invalid signature")
        return bytes(signature)

    def destroy_key(self, key_id: str) -> None:
        self._require_open()
        key_id = check_key_id(key_id)
        if key_id not in self._keys:
            raise KeyNotFound(f"no software key with key_id {key_id!r}")
        del self._keys[key_id]

    def close(self) -> None:
        self._keys.clear()
        self._closed = True


class RoutedHsm(HsmProvider):
    """Route an HsmProvider call across single-purpose providers.

    Used to pair ``Pkcs11Hsm`` (Ed25519) with ``MlDsa65Pkcs11Hsm`` (ML-DSA-65)
    on one token.  A key id resolved by more than one provider is refused as
    ambiguous rather than guessed.
    """

    def __init__(self, providers, *, algorithms=None) -> None:
        rows = tuple(providers)
        if not rows:
            raise ValueError("RoutedHsm requires at least one provider")
        for provider in rows:
            if not isinstance(provider, HsmProvider):
                raise TypeError("each routed backend must be an HsmProvider")
        if algorithms is not None:
            if not isinstance(algorithms, tuple) or not algorithms:
                raise ValueError("algorithms must be a non-empty tuple or None")
            for algorithm in algorithms:
                if not isinstance(algorithm, str) or not algorithm:
                    raise ValueError("each routed algorithm must be a non-empty string")
            self._allowed = frozenset(algorithms)
        else:
            self._allowed = None
        self._providers = rows
        self._closed = False

    def _require_open(self) -> None:
        if self._closed:
            raise HsmError("routed custody provider is closed")

    def capabilities(self) -> frozenset[str]:
        self._require_open()
        counts: dict[str, int] = {}
        for provider in self._providers:
            for algorithm in provider.capabilities():
                counts[algorithm] = counts.get(algorithm, 0) + 1
        return frozenset(
            algorithm for algorithm, count in counts.items()
            if count == 1 and (self._allowed is None or algorithm in self._allowed)
        )

    def _for_new_key(self, algorithm: str) -> HsmProvider:
        if self._allowed is not None and algorithm not in self._allowed:
            raise UnsupportedAlgorithm(
                f"algorithm {algorithm!r} is outside the routed custody ladder contract"
            )
        candidates = [p for p in self._providers if p.supports(algorithm)]
        if not candidates:
            raise UnsupportedAlgorithm(
                f"no routed PKCS#11 provider supports {algorithm!r}"
            )
        if len(candidates) > 1:
            raise HsmError(
                f"ambiguous routed providers for algorithm {algorithm!r}"
            )
        return candidates[0]

    def _for_existing_key(self, key_id: str):
        matches = []
        for provider in self._providers:
            try:
                info = provider.public_key(key_id)
            except (KeyNotFound, UnsupportedAlgorithm):
                continue
            if self._allowed is not None and info.algorithm not in self._allowed:
                continue
            matches.append((provider, info))
        if not matches:
            raise KeyNotFound(f"no routed key with key_id {key_id!r}")
        if len(matches) > 1:
            raise HsmError(
                f"ambiguous routed key id {key_id!r}: present in multiple providers"
            )
        return matches[0]

    def generate_key(self, spec: KeySpec) -> KeyInfo:
        self._require_open()
        if not isinstance(spec, KeySpec):
            raise TypeError("spec must be a KeySpec")
        return self._for_new_key(spec.algorithm).generate_key(spec)

    def public_key(self, key_id: str) -> KeyInfo:
        self._require_open()
        _, info = self._for_existing_key(check_key_id(key_id))
        return info

    def sign(self, key_id: str, message: bytes) -> bytes:
        self._require_open()
        key_id = check_key_id(key_id)
        provider, _ = self._for_existing_key(key_id)
        return provider.sign(key_id, message)

    def destroy_key(self, key_id: str) -> None:
        self._require_open()
        key_id = check_key_id(key_id)
        provider, _ = self._for_existing_key(key_id)
        provider.destroy_key(key_id)

    def close(self) -> None:
        for provider in self._providers:
            try:
                provider.close()
            except Exception:  # noqa: BLE001 - close every provider best effort
                pass
        self._closed = True


def _open_pkcs11(*, module_path, profile: MlDsaProfile, config: dict) -> RoutedHsm:
    if not isinstance(module_path, str) or not module_path:
        raise HsmError("module_path is required for a PKCS#11 custody option")
    if not isinstance(profile, MlDsaProfile):
        raise HsmError("ml_dsa_profile must be an MlDsaProfile")
    kwargs = dict(
        token_label=config.get("token_label"),
        slot_id=config.get("slot_id"),
        user_pin=config.get("user_pin"),
        pkcs11_module=config.get("pkcs11_module"),
    )
    legacy = Pkcs11Hsm(module_path, **kwargs)
    try:
        ml_dsa = MlDsa65Pkcs11Hsm(module_path, profile=profile, **kwargs)
    except Exception:
        legacy.close()
        raise
    return RoutedHsm(
        (legacy, ml_dsa),
        algorithms=_LADDER_ALGORITHMS,
    )


def open_backend(name: str, **config) -> HsmProvider:
    """Construct the provider for the named ladder option.

    Config keys not relevant to the option are ignored; secrets (PINs) are
    passed only to the provider and are never logged or returned.
    """
    try:
        option = _option(name)
    except HsmError:
        if isinstance(name, str):
            near = name.strip().lower().replace("_", "-")
            if near in OPTION_NAMES and name not in OPTION_NAMES:
                raise HsmError(
                    f"unknown custody rung {name!r}; refusing a near-match of a "
                    "built-in rung rather than routing to an external plugin"
                ) from None
        from bubble_custody_plugins import open_external_backend
        return open_external_backend(name, **config)
    if option.name == "software":
        return SandboxSoftwareHsm(
            allow_sandbox=config.get("allow_sandbox", False) is True
        )
    if option.name == "pkcs11-software":
        return _open_pkcs11(
            module_path=config.get("module_path"),
            profile=STANDARD_ML_DSA_PROFILE,
            config=config,
        )
    if option.name == "aws-kms":
        return AwsKmsHsm(
            region_name=config.get("region_name"),
            client=config.get("client"),
            keys=config.get("keys"),
        )
    if option.name == "pkcs11-enterprise":
        profile = config.get("ml_dsa_profile")
        if profile is None:
            raise HsmError(
                "pkcs11-enterprise requires ml_dsa_profile with the vendor "
                "header values; Bubble does not guess vendor constants"
            )
        return _open_pkcs11(
            module_path=config.get("module_path"),
            profile=profile,
            config=config,
        )
    raise HsmError(f"unsupported custody option {name!r}")  # pragma: no cover


def authority_halves(provider: HsmProvider, *, ml_dsa_key_id: str,
                     ed25519_key_id: str):
    """Return (ML-DSA-65 half, Ed25519 half) for BubbleCA/BubCRL.

    The keys must already exist on ``provider`` with the matching algorithm
    and labels; a mismatch is refused before any signing call.
    """
    ml_key = HsmKey(provider, ml_dsa_key_id)
    ed_key = HsmKey(provider, ed25519_key_id)
    if ml_key.algorithm != ML_DSA_65:
        raise HsmError(
            f"key {ml_dsa_key_id!r} is {ml_key.algorithm!r}, expected {ML_DSA_65!r}"
        )
    if ed_key.algorithm != ED25519:
        raise HsmError(
            f"key {ed25519_key_id!r} is {ed_key.algorithm!r}, expected {ED25519!r}"
        )
    return (sign_binding.HsmSigningHalf(ml_key),
            sign_binding.HsmSigningHalf(ed_key))


def authority_proof(lineage_id: str, *, classical_half, pqc_half, challenge: bytes,
                    era: int, suite_id: str | None = None):
    """Build a composite-authority AuthorityProof from two SigningHalves.

    Uses the same sign_binding message construction as BubbleCA; threshold
    counting and verification remain in CompositeAuthority.
    """
    import composite_authority
    if suite_id is None:
        suite_id = composite_authority.AUTHORITY_SUITE
    bundle = sign_binding.bundle_from_halves(
        classical_half=classical_half, pqc_half=pqc_half,
        suite_id=suite_id, era=era, payload=challenge,
    )
    return composite_authority.AuthorityProof(
        lineage_id=lineage_id,
        classical_sig=bundle.classical_sig,
        pqc_sig=bundle.pqc_sig,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="bubble-custody",
        description="List the Bubble custody ladder options and availability.",
    )
    parser.add_argument("--list", action="store_true",
                        help="list all ladder options (default)")
    parser.add_argument("--describe", metavar="NAME",
                        help="describe one ladder option")
    parser.add_argument("--json", dest="as_json", action="store_true",
                        help="machine-readable output")
    args = parser.parse_args(argv)
    if args.describe:
        try:
            _option(args.describe)
        except HsmError as exc:
            parser.error(str(exc))
        rows = [row for row in available_options() if row["name"] == args.describe]
    else:
        rows = available_options()
    if args.as_json:
        print(json.dumps(rows, indent=2, sort_keys=True))
        return 0
    for row in rows:
        print(
            f"rung {row['rung']}  {row['name']}  "
            f"hardware={str(row['hardware']).lower()}  "
            f"production={str(row['production']).lower()}  "
            f"library_available={str(row['library_available']).lower()}"
        )
        print(f"  {row['description']}")
        print(f"  algorithms: {', '.join(row['algorithms'])}")
        print(f"  config: {', '.join(row['config'])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
