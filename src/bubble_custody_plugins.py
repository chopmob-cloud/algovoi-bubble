# SPDX-License-Identifier: Apache-2.0
"""bubble_custody_plugins.py — opt-in external custody provider plugins.

External ladder providers are discovered through the
``algovoi.bubble.custody_providers`` entry-point group, but only when their
entry-point name is explicitly allowlisted through
``ALGOVOI_BUBBLE_CUSTODY_PLUGINS`` (a comma-separated list). Nothing is
loaded from the filesystem path or from an arbitrary environment value, and
an allowlisted plugin must expose API version 1.

A plugin returns an ``HsmProvider`` from ``open_provider``. It must never
return private material and must fail closed: a missing backend, algorithm,
key or permission raises an ``HsmError`` subclass, never a software fallback.
An in-process plugin runs with the host process's privileges. This release
ships only the local broker protocol adapter (`bubble_custody_broker`); it
does not ship an out-of-process broker or process isolation. A production
deployment must run vendor PKCS#11 code behind its own separately deployed
broker and not load it in the Bubble process.
"""
from __future__ import annotations

import importlib.metadata
import importlib.util
import os
import re
import secrets
import sys
from pathlib import Path
from abc import ABC, abstractmethod
from dataclasses import asdict, dataclass
from typing import Any, Callable, Mapping

from bubble_hsm import (
    HsmError, HsmProvider, KeySpec, load_public_key, verify_with_public_key
)
from bubble_custody import _LADDER_ALGORITHMS

PLUGIN_API_VERSION = 1
ENTRY_POINT_GROUP = "algovoi.bubble.custody_providers"
ALLOWLIST_ENV = "ALGOVOI_BUBBLE_CUSTODY_PLUGINS"
_OPERATIONS = frozenset(
    {"capabilities", "public_key", "sign", "generate_key", "destroy_key", "close"}
)


class PluginError(HsmError):
    """Base error for plugin loading, validation and TCK failures."""


class PluginDescriptorError(PluginError):
    """The plugin descriptor is malformed or unsupported."""


class PluginNotAllowed(PluginError):
    """The plugin is not in the operator allowlist."""


class PluginTckError(PluginError):
    """A plugin failed the public conformance check."""


@dataclass(frozen=True)
class PluginDescriptor:
    """Public description of one external custody provider plugin."""

    name: str
    version: str
    api_version: int
    package: str
    description: str
    algorithms: tuple[str, ...]
    hardware: bool
    production: bool
    config_fields: tuple[str, ...] = ()
    operations: tuple[str, ...] = ("capabilities", "public_key", "sign", "close")
    attestation: str = "self-asserted"

    def __post_init__(self) -> None:
        for field in ("name", "version", "package", "description"):
            value = getattr(self, field)
            if not isinstance(value, str) or not value.strip():
                raise PluginDescriptorError(f"descriptor {field} must be non-empty")
        if not isinstance(self.api_version, int) or isinstance(self.api_version, bool):
            raise PluginDescriptorError("descriptor api_version must be an int")
        if self.api_version < 1:
            raise PluginDescriptorError("descriptor api_version must be positive")
        if not isinstance(self.algorithms, tuple) or not self.algorithms:
            raise PluginDescriptorError("descriptor algorithms must be a non-empty tuple")
        if any(not isinstance(a, str) or not a for a in self.algorithms):
            raise PluginDescriptorError("descriptor algorithms must be strings")
        off_contract = sorted(set(self.algorithms) - set(_LADDER_ALGORITHMS))
        if off_contract:
            raise PluginDescriptorError(
                "descriptor algorithms are outside the ladder contract: "
                f"{off_contract}"
            )
        if not isinstance(self.hardware, bool) or not isinstance(self.production, bool):
            raise PluginDescriptorError("descriptor hardware/production must be booleans")
        if not isinstance(self.config_fields, tuple) or any(
            not isinstance(f, str) or not f for f in self.config_fields
        ):
            raise PluginDescriptorError("descriptor config_fields must be strings")
        if not isinstance(self.operations, tuple) or not self.operations:
            raise PluginDescriptorError("descriptor operations must be a non-empty tuple")
        if not isinstance(self.attestation, str) or not self.attestation.strip():
            raise PluginDescriptorError("descriptor attestation must be non-empty")
        unknown = set(self.operations) - _OPERATIONS
        if unknown:
            raise PluginDescriptorError(
                f"descriptor operations contain unsupported values: {sorted(unknown)}"
            )

    def to_dict(self) -> dict[str, Any]:
        row = asdict(self)
        row["algorithms"] = list(self.algorithms)
        row["config_fields"] = list(self.config_fields)
        row["operations"] = list(self.operations)
        return row


class CustodyProviderPlugin(ABC):
    """API v1 plugin contract for an external custody ladder provider."""

    @abstractmethod
    def descriptor(self) -> PluginDescriptor:
        """Return the immutable public descriptor for this plugin."""

    @abstractmethod
    def open_provider(self, **config: Any) -> HsmProvider:
        """Open and return the configured HsmProvider, or raise HsmError."""

    def probe_keys(self) -> Mapping[str, str]:
        """Return algorithm -> existing key id used for TCK/open probes.

        Implementations that advertise algorithms should return one key id
        for each algorithm. Returning an empty mapping is refused by
        ``open_external_backend``, because the provider's capability claim
        would otherwise be untested at open time.
        """
        return {}


def _validate_descriptor(value: object) -> PluginDescriptor:
    if not isinstance(value, PluginDescriptor):
        raise PluginDescriptorError(
            "descriptor() must return a PluginDescriptor instance"
        )
    # Re-run the dataclass checks in case a subclass bypassed __post_init__.
    PluginDescriptor(
        name=value.name,
        version=value.version,
        api_version=value.api_version,
        package=value.package,
        description=value.description,
        algorithms=tuple(value.algorithms),
        hardware=value.hardware,
        production=value.production,
        config_fields=tuple(value.config_fields),
        operations=tuple(value.operations),
        attestation=value.attestation,
    )
    if value.api_version != PLUGIN_API_VERSION:
        raise PluginDescriptorError(
            f"plugin API version {value.api_version!r} is not supported; "
            f"this Bubble build supports API version {PLUGIN_API_VERSION}"
        )
    return value


def _allowlist_from_env() -> tuple[str, ...]:
    raw = os.environ.get(ALLOWLIST_ENV, "")
    return tuple(
        item.strip() for item in raw.split(",") if item.strip()
    )


def _parse_allowlist(
    entries: tuple[str, ...],
) -> dict[str, tuple[str, str | None]]:
    """Parse allowlist entries as ``name@distribution[==version]``.

    A bare entry-point name is refused because it does not pin the
    distribution that provides the plugin. Version is optional but, when
    supplied, must match the installed distribution exactly.
    """
    parsed: dict[str, tuple[str, str | None, str]] = {}
    for item in entries:
        if not isinstance(item, str) or "@" not in item:
            raise PluginNotAllowed(
                f"allowlist entry {item!r} must pin the distribution and entry "
                "point as name@distribution[==version]:module:attribute"
            )
        name, rest = item.split("@", 1)
        identity, sep, value = rest.partition(":")
        if not name or not identity or not sep or ":" not in value:
            raise PluginNotAllowed(
                f"allowlist entry {item!r} must include the entry-point value "
                "as module:attribute"
            )
        version: str | None = None
        if "==" in identity:
            dist_name, version = identity.split("==", 1)
        else:
            dist_name = identity
        if not dist_name or (version is not None and not version) or not value:
            raise PluginNotAllowed(f"allowlist entry {item!r} is malformed")
        if name in parsed and parsed[name] != (dist_name, version, value):
            raise PluginNotAllowed(f"conflicting allowlist entries for {name!r}")
        parsed[name] = (dist_name, version, value)
    return parsed


def _entry_distribution(entry: object) -> tuple[str | None, str | None]:
    dist = getattr(entry, "dist", None)
    name = getattr(dist, "name", None) if dist is not None else None
    version = getattr(dist, "version", None) if dist is not None else None
    # Test doubles may expose dist as a small mapping or namespace.
    if isinstance(dist, dict):
        name, version = dist.get("name"), dist.get("version")
    return (
        name if isinstance(name, str) else None,
        version if isinstance(version, str) else None,
    )


def _load_one(entry: object) -> CustodyProviderPlugin:
    loader = getattr(entry, "load", None)
    if not callable(loader):
        raise PluginError("plugin entry point is not loadable")
    try:
        loaded = loader()
        if isinstance(loaded, type):
            loaded = loaded()
        if not isinstance(loaded, CustodyProviderPlugin):
            raise PluginError(
                "plugin entry point did not return a CustodyProviderPlugin"
            )
        _validate_descriptor(loaded.descriptor())
        return loaded
    except PluginError:
        raise
    except Exception as exc:  # noqa: BLE001 - plugin failures are refused
        raise PluginError(f"could not load custody plugin: {type(exc).__name__}") from None


def _verify_entry_provenance(entry: object) -> None:
    """Check the entry-point module's on-disk origin before loading it."""
    dist = getattr(entry, "dist", None)
    files = getattr(dist, "files", None) if dist is not None else None
    locate = getattr(dist, "locate_file", None) if dist is not None else None
    value = getattr(entry, "value", None)
    if files is None or not callable(locate) or not isinstance(value, str):
        raise PluginError("plugin entry point lacks distribution provenance")
    module_name = value.split(":", 1)[0]
    try:
        spec = importlib.util.find_spec(module_name)
    except Exception:  # noqa: BLE001
        spec = None
    if spec is None or not getattr(spec, "origin", None):
        # Fail closed: a module that cannot be located before load is refused
        # rather than relying only on the post-load module-file check.
        raise PluginError(
            "entry-point module origin could not be located before load"
        )
    origin = Path(spec.origin).resolve()
    for rel in files:
        try:
            candidate = Path(locate(rel)).resolve()
        except Exception:  # noqa: BLE001
            continue
        if candidate == origin:
            return
    raise PluginError(
        "entry-point module origin is not provided by the pinned distribution"
    )


def _verify_plugin_provenance(entry: object, plugin: CustodyProviderPlugin) -> None:
    """Refuse a plugin whose loaded module is not provided by its pinned dist."""
    dist = getattr(entry, "dist", None)
    files = getattr(dist, "files", None) if dist is not None else None
    locate = getattr(dist, "locate_file", None) if dist is not None else None
    if files is None or not callable(locate):
        raise PluginError(
            "plugin entry point has no distribution provenance to verify"
        )
    module_name = type(plugin).__module__
    module = sys.modules.get(module_name)
    module_file = getattr(module, "__file__", None) if module is not None else None
    if not isinstance(module_file, str) or not module_file:
        raise PluginError("loaded plugin module has no source file to verify")
    resolved = Path(module_file).resolve()
    for rel in files:
        try:
            candidate = Path(locate(rel)).resolve()
        except Exception:  # noqa: BLE001
            continue
        if candidate == resolved:
            return
    raise PluginError(
        "loaded plugin module is not provided by the pinned distribution"
    )


def _normalise_dist_name(value: object) -> str:
    """PEP 503 distribution-name normalisation."""
    return re.sub(r"[-_.]+", "-", str(value)).lower()


def _verify_entry_value(entry: object, plugin: CustodyProviderPlugin) -> None:
    value = getattr(entry, "value", None)
    if not isinstance(value, str) or ":" not in value:
        raise PluginError("plugin entry point value must be module:attribute")
    module_name, attribute = value.split(":", 1)
    if not module_name or not attribute:
        raise PluginError("plugin entry point value must be module:attribute")
    plugin_module = type(plugin).__module__
    if plugin_module != module_name:
        raise PluginError(
            "plugin entry point module does not match the loaded plugin module"
        )
    module = sys.modules.get(plugin_module)
    target: object = module
    for part in attribute.split("."):
        if target is None:
            break
        target = getattr(target, part, None)
    if not isinstance(target, type) or not isinstance(plugin, target):
        raise PluginError(
            "plugin entry point attribute does not name the loaded plugin class"
        )


def _load_plugins_impl(*, entries: list[tuple[str, object]] | None = None,
                       allowlist: tuple[str, ...] | None = None,
                       ) -> dict[str, CustodyProviderPlugin]:
    raw = tuple(allowlist) if allowlist is not None else _allowlist_from_env()
    if not raw:
        return {}
    allowed = _parse_allowlist(raw)
    if entries is None:
        try:
            eps = importlib.metadata.entry_points(group=ENTRY_POINT_GROUP)
        except Exception as exc:  # noqa: BLE001
            raise PluginError("could not enumerate custody plugin entry points") from None
        entries = [(ep.name, ep) for ep in eps]
    found: dict[str, CustodyProviderPlugin] = {}
    for name, entry in entries:
        if name not in allowed:
            continue
        pinned_dist, pinned_version, pinned_value = allowed[name]
        dist_name, dist_version = _entry_distribution(entry)
        entry_value = getattr(entry, "value", None)
        if _normalise_dist_name(dist_name) != _normalise_dist_name(pinned_dist):
            continue
        if pinned_version is not None and dist_version != pinned_version:
            continue
        if entry_value != pinned_value:
            continue
        if name in found:
            raise PluginError(f"duplicate custody plugin entry point {name!r}")
        _verify_entry_provenance(entry)
        plugin = _load_one(entry)
        _verify_plugin_provenance(entry, plugin)
        _verify_entry_value(entry, plugin)
        descriptor = _validate_descriptor(plugin.descriptor())
        if descriptor.name != name:
            raise PluginDescriptorError(
                f"plugin descriptor name {descriptor.name!r} does not match entry point {name!r}"
            )
        found[name] = plugin
    return found


def load_plugins(*, allowlist: tuple[str, ...] | None = None,
                 ) -> dict[str, CustodyProviderPlugin]:
    """Load allowlisted plugins from installed entry points only.

    Installed entry points in ``ENTRY_POINT_GROUP`` are the only source;
    there is no caller-supplied entries injection on this public API. An
    empty allowlist disables discovery.
    """
    return _load_plugins_impl(entries=None, allowlist=allowlist)


def _available_plugins_impl(*, entries: list[tuple[str, object]] | None = None,
                            allowlist: tuple[str, ...] | None = None,
                            ) -> list[dict[str, Any]]:
    plugins = _load_plugins_impl(entries=entries, allowlist=allowlist)
    rows = []
    for name in sorted(plugins):
        row = plugins[name].descriptor().to_dict()
        row["allowlisted"] = True
        rows.append(row)
    return rows


def available_plugins(*, allowlist: tuple[str, ...] | None = None,
                      ) -> list[dict[str, Any]]:
    return _available_plugins_impl(entries=None, allowlist=allowlist)


def open_external_backend(name: str, **config: Any) -> HsmProvider:
    """Open an allowlisted external plugin as an HsmProvider."""
    if not isinstance(name, str) or not name:
        raise PluginNotAllowed("plugin name must be a non-empty string")
    plugins = load_plugins()
    plugin = plugins.get(name)
    if plugin is None:
        raise PluginNotAllowed(
            f"external custody plugin {name!r} is not allowlisted; set "
            f"{ALLOWLIST_ENV} to include it"
        )
    descriptor = _validate_descriptor(plugin.descriptor())
    unknown = set(config) - set(descriptor.config_fields)
    if unknown:
        raise PluginError(
            f"plugin {name!r} does not accept config fields: {sorted(unknown)}"
        )
    try:
        provider = plugin.open_provider(**config)
    except Exception as exc:  # noqa: BLE001 - never echo plugin secret text
        raise PluginError(
            f"plugin {name!r} failed to open: {type(exc).__name__}"
        ) from None
    if not isinstance(provider, HsmProvider):
        raise PluginError(
            f"plugin {name!r} did not return an HsmProvider"
        )
    try:
        capabilities = provider.capabilities()
        missing = set(descriptor.algorithms) - set(capabilities)
    except Exception as exc:  # noqa: BLE001
        try:
            provider.close()
        except Exception:
            pass
        raise PluginError(
            f"plugin {name!r} capabilities check failed"
        ) from exc
    if missing:
        try:
            provider.close()
        except Exception:
            pass
        raise PluginError(
            f"plugin {name!r} descriptor advertises algorithms it cannot serve: "
            f"{sorted(missing)}"
        )
    try:
        probe_keys = plugin.probe_keys()
        if not isinstance(probe_keys, Mapping):
            raise PluginTckError("probe_keys() must return a mapping")
        for algorithm in descriptor.algorithms:
            key_id = probe_keys.get(algorithm)
            if not isinstance(key_id, str) or not key_id:
                raise PluginTckError(
                    f"plugin {name!r} provides no probe key for {algorithm!r}"
                )
            info = provider.public_key(key_id)
            if info.algorithm != algorithm:
                raise PluginTckError(
                    f"plugin {name!r} probe key algorithm mismatch for {algorithm!r}"
                )
            try:
                load_public_key(info.algorithm, info.public_key)
            except Exception:
                raise PluginTckError(
                    f"plugin {name!r} probe public key does not match {algorithm!r}"
                ) from None
            info_again = provider.public_key(key_id)
            if (info_again.algorithm != info.algorithm
                    or info_again.public_key != info.public_key):
                raise PluginTckError(
                    f"plugin {name!r} probe public key changed between calls"
                )
            probe_message = b"bubble-plugin-open-probe-v1:" + secrets.token_bytes(24)
            probe_message2 = b"bubble-plugin-open-probe-v2:" + secrets.token_bytes(24)
            signature = provider.sign(key_id, probe_message)
            signature2 = provider.sign(key_id, probe_message2)
            if not verify_with_public_key(
                info.algorithm, info.public_key, probe_message, signature
            ):
                raise PluginTckError(
                    f"plugin {name!r} probe signature failed for {algorithm!r}"
                )
            if not verify_with_public_key(
                info.algorithm, info.public_key, probe_message2, signature2
            ):
                raise PluginTckError(
                    f"plugin {name!r} second probe signature failed for {algorithm!r}"
                )
            if provider.verify(key_id, probe_message, signature) is not True:
                raise PluginTckError(
                    f"plugin {name!r} did not verify its own probe signature "
                    f"for {algorithm!r}"
                )
            if provider.verify(key_id, probe_message + b"!", signature) is not False:
                raise PluginTckError(
                    f"plugin {name!r} verified a wrong probe message for {algorithm!r}"
                )
            if provider.verify(key_id, probe_message, signature2) is not False:
                raise PluginTckError(
                    f"plugin {name!r} reused a signature across probe messages "
                    f"for {algorithm!r}"
                )
    except Exception as exc:  # noqa: BLE001
        try:
            provider.close()
        except Exception:
            pass
        if isinstance(exc, PluginError):
            raise
        raise PluginError(
            f"plugin {name!r} failed its open-time sign/verify probe"
        ) from None
    return provider


def run_tck(plugin: CustodyProviderPlugin, *,
            config: Mapping[str, Any] | None = None,
            sample_keys: Mapping[str, str] | None = None,
            message: bytes = b"bubble-custody-plugin-tck-v1",
            ) -> list[dict[str, Any]]:
    """Run the public provider conformance checks and return check rows.

    ``sample_keys`` maps an algorithm name to an existing key id on the
    plugin. When omitted, only descriptor, open, capabilities and wrong-key
    refusal checks run; a missing sign/verify sample is recorded as a failed
    check and ``run_tck`` raises ``PluginTckError`` after the remaining checks,
    so the caller must supply sample keys for a complete plugin check.
    """
    checks: list[dict[str, Any]] = []

    def check(name: str, fn: Callable[[], Any]) -> None:
        try:
            detail = fn()
            checks.append({"check": name, "passed": True, "detail": detail})
        except Exception as exc:  # noqa: BLE001 - never echo plugin secret text
            raise PluginTckError(
                f"TCK check {name!r} failed: {type(exc).__name__}"
            ) from None

    def _descriptor():
        descriptor = _validate_descriptor(plugin.descriptor())
        if not descriptor.package:
            raise PluginTckError("plugin package is empty")
        return descriptor.name
    check("descriptor", _descriptor)
    raw_config = dict(config or {})
    descriptor = _validate_descriptor(plugin.descriptor())
    unknown_config = set(raw_config) - set(descriptor.config_fields)
    if unknown_config:
        raise PluginTckError(
            f"TCK config contains fields the descriptor does not declare: "
            f"{sorted(unknown_config)}"
        )
    try:
        provider = plugin.open_provider(**raw_config)
    except Exception as exc:  # noqa: BLE001 - never echo plugin secret text
        raise PluginTckError(
            f"open_provider failed: {type(exc).__name__}"
        ) from None
    if not isinstance(provider, HsmProvider):
        raise PluginTckError("open_provider did not return an HsmProvider")
    try:
        def _capabilities():
            caps = provider.capabilities()
            if not isinstance(caps, frozenset) or not caps:
                raise PluginTckError("capabilities() must return a non-empty frozenset")
            descriptor = _validate_descriptor(plugin.descriptor())
            missing = set(descriptor.algorithms) - set(caps)
            if missing:
                raise PluginTckError(f"capabilities missing {sorted(missing)}")
            return sorted(caps)
        check("capabilities", _capabilities)
        def _stable_capabilities():
            first = provider.capabilities()
            second = provider.capabilities()
            if first != second:
                raise PluginTckError("capabilities() changed between calls")
            return sorted(first)
        check("capabilities_stable", _stable_capabilities)
        keys = dict(sample_keys or {})
        for algorithm, key_id in sorted(keys.items()):
            def _sign(algorithm=algorithm, key_id=key_id):
                info = provider.public_key(key_id)
                if info.algorithm != algorithm:
                    raise PluginTckError(
                        f"key {key_id!r} is {info.algorithm!r}, expected {algorithm!r}"
                    )
                try:
                    load_public_key(algorithm, info.public_key)
                except Exception:
                    raise PluginTckError(
                        f"key {key_id!r} public key does not parse as {algorithm!r}"
                    ) from None
                info_again = provider.public_key(key_id)
                if (info_again.algorithm != info.algorithm
                        or info_again.public_key != info.public_key):
                    raise PluginTckError("public_key changed between calls")
                signature = provider.sign(key_id, message)
                if not verify_with_public_key(
                    algorithm, info.public_key, message, signature
                ):
                    raise PluginTckError("signature did not verify")
                second_message = message + b":second:" + secrets.token_bytes(16)
                second_signature = provider.sign(key_id, second_message)
                if not verify_with_public_key(
                    algorithm, info.public_key, second_message, second_signature
                ):
                    raise PluginTckError("second signature did not verify")
                if provider.verify(key_id, message, signature) is not True:
                    raise PluginTckError("provider did not verify its own signature")
                if provider.verify(key_id, message + b"!", signature) is not False:
                    raise PluginTckError("signature verified over the wrong message")
                if provider.verify(key_id, message, second_signature) is not False:
                    raise PluginTckError("signature verified over the wrong message")
                return key_id
            check(f"sign:{algorithm}", _sign)
        descriptor = _validate_descriptor(plugin.descriptor())
        skipped: list[str] = []
        for algorithm in descriptor.algorithms:
            if algorithm not in keys:
                checks.append({
                    "check": f"sign:{algorithm}",
                    "passed": False,
                    "detail": "skipped: no sample key id supplied",
                })
                skipped.append(algorithm)
        if skipped:
            raise PluginTckError(
                "TCK incomplete: no sample key id supplied for "
                + ", ".join(sorted(skipped))
            )
        if "generate_key" in descriptor.operations:
            if "destroy_key" not in descriptor.operations:
                raise PluginTckError(
                    "descriptor advertises generate_key without destroy_key"
                )
            def _generate_destroy():
                algorithm = descriptor.algorithms[0]
                label = f"bubble-tck-{secrets.token_hex(6)}"
                provider.generate_key(KeySpec(algorithm=algorithm, label=label))
                try:
                    info = provider.public_key(label)
                    if info.algorithm != algorithm:
                        raise PluginTckError("generated key algorithm mismatch")
                finally:
                    provider.destroy_key(label)
                try:
                    provider.public_key(label)
                except HsmError:
                    return label
                raise PluginTckError("destroyed key was still readable")
            check("generate_destroy:key_lifecycle", _generate_destroy)
        def _missing_key():
            try:
                provider.public_key("__bubble_tck_missing_key__")
            except HsmError:
                return "refused"
            raise PluginTckError("missing key was not refused")
        check("missing_key_refused", _missing_key)
        return checks
    finally:
        try:
            provider.close()
        except Exception:
            pass
