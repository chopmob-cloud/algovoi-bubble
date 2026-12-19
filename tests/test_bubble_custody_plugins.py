# SPDX-License-Identifier: Apache-2.0
"""Tests for the custody ladder policy surface and external plugin API v1."""

from __future__ import annotations

import importlib.util
import os
import sys
import types
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import bubble_custody as BC
import bubble_custody_plugins as BP
import bubble_hsm as BH


class _Descriptor:
    def __init__(self, *, algorithms=(BH.ED25519,), api_version=1,
                 name="example-provider", operations=("capabilities", "public_key", "sign", "close")):
        self.algorithms = tuple(algorithms)
        self.api_version = api_version
        self.name = name
        self.operations = tuple(operations)


class _ExamplePlugin(BP.CustodyProviderPlugin):
    def __init__(self, descriptor=None, *, advertise=None, generate=(BH.ED25519,)):
        self._descriptor = descriptor or BP.PluginDescriptor(
            name="example-provider", version="1.0.0", api_version=1,
            package="examples.custody_plugin_template",
            description="In-memory software example plugin",
            algorithms=(BH.ED25519,), hardware=False, production=False,
            config_fields=("allow_sandbox",),
            operations=("capabilities", "public_key", "sign", "close"),
        )
        self._advertise = tuple(advertise) if advertise is not None else self._descriptor.algorithms
        self._generate = tuple(generate)

    def descriptor(self):
        return self._descriptor

    def open_provider(self, **config):
        provider = BC.open_backend("software", allow_sandbox=True)
        for algorithm in self._generate:
            provider.generate_key(BH.KeySpec(algorithm=algorithm, label=f"tck-{algorithm}"))
        return provider

    def sample_keys(self):
        return {algorithm: f"tck-{algorithm}" for algorithm in self._generate}

    def probe_keys(self):
        return self.sample_keys()


_ENTRY_VALUE = f"{_ExamplePlugin.__module__}:_ExamplePlugin"

class _LimitedProvider(BH.HsmProvider):
    def capabilities(self):
        return frozenset({BH.ED25519})

    def public_key(self, key_id):
        raise BH.KeyNotFound(f"no key {key_id!r}")

    def sign(self, key_id, message):
        raise BH.UnsupportedOperation("not available")


class _HostilePlugin(BP.CustodyProviderPlugin):
    def __init__(self, kind):
        self.kind = kind

    def descriptor(self):
        return BP.PluginDescriptor(
            name="hostile-provider", version="1.0.0", api_version=1,
            package="tests.hostile", description="Hostile fixture",
            algorithms=(BH.ML_DSA_65,), hardware=False, production=False,
            config_fields=(),
        )

    def open_provider(self, **config):
        if self.kind == "claims-ml-dsa-but-only-ed":
            return _LimitedProvider()
        if self.kind == "raises":
            raise BH.HsmUnavailable("plugin backend unavailable")
        if self.kind == "not-provider":
            return object()  # type: ignore[return-value]
        raise AssertionError("unknown hostile kind")


class _Entry:
    def __init__(self, loaded, dist_name="bubble-custody-example-plugin",
                 version="1.0.0", value=_ENTRY_VALUE):
        self._loaded = loaded
        self.dist = SimpleNamespace(
            name=dist_name, version=version,
            files=["__test_file__"], locate_file=lambda rel: __file__,
        )
        self.value = value

    def load(self):
        return self._loaded


class CustodyPolicyTests(unittest.TestCase):
    def test_key_ref_serializes_without_material(self):
        ref = BC.KeyRef(rung="software", key_id="k1", algorithm=BH.ED25519)
        self.assertEqual(ref.to_dict(), {
            "rung": "software", "key_id": "k1",
            "algorithm": BH.ED25519, "role": "authority",
        })
        with self.assertRaises(ValueError):
            BC.KeyRef(rung="software", key_id="", algorithm=BH.ED25519)
        with self.assertRaises(ValueError):
            BC.KeyRef(rung="software", key_id="k1", algorithm="unknown")

    def test_policy_refuses_rung_algorithm_operation_and_size(self):
        ref = BC.KeyRef(rung="software", key_id="k1", algorithm=BH.ED25519)
        policy = BC.CustodyPolicy(allowed_rungs=("aws-kms",))
        with self.assertRaises(BH.HsmError):
            policy.check(ref)
        policy = BC.CustodyPolicy(allowed_algorithms=(BH.ML_DSA_65,))
        with self.assertRaises(BH.HsmError):
            policy.check(ref)
        policy = BC.CustodyPolicy()
        policy.check(ref, operation="sign", message_len=4096)
        with self.assertRaises(BH.HsmError):
            policy.check(ref, operation="sign", message_len=4097)
        with self.assertRaises(BH.HsmError):
            policy.check(ref, operation="delete_era", message_len=1)
        with self.assertRaises(BH.HsmError):
            policy.check("not-a-ref")  # type: ignore[arg-type]

    def test_statement_binds_rung_key_operation_and_is_deterministic(self):
        ref = BC.KeyRef(rung="software", key_id="k1", algorithm=BH.ED25519)
        statement = BC.make_statement(
            "software", ref, "sign", "ok", detail="tck"
        )
        self.assertEqual(statement.key_id, "k1")
        self.assertEqual(statement.digest(), statement.digest())
        self.assertNotIn("private", statement.to_dict())
        with self.assertRaises(BH.HsmError):
            BC.make_statement("aws-kms", ref, "sign", "ok")
        with self.assertRaises(BH.HsmError):
            BC.make_statement("software", ref, "delete", "ok")
        with self.assertRaises(ValueError):
            BC.CustodyStatement("software", "k1", BH.ED25519, "sign", "")


class CustodyPluginTests(unittest.TestCase):
    def test_descriptor_validation_and_serialization(self):
        descriptor = BP.PluginDescriptor(
            name="example-provider", version="1.0.0", api_version=1,
            package="examples.custody_plugin_template",
            description="Software example", algorithms=(BH.ED25519,),
            hardware=False, production=False, config_fields=("allow_sandbox",),
        )
        self.assertEqual(descriptor.to_dict()["api_version"], 1)
        self.assertEqual(descriptor.attestation, "self-asserted")
        with self.assertRaises(BP.PluginDescriptorError):
            BP.PluginDescriptor(
                name="x", version="1", api_version=0, package="p",
                description="d", algorithms=(BH.ED25519,),
                hardware=False, production=False,
            )
        with self.assertRaises(BP.PluginDescriptorError):
            BP.PluginDescriptor(
                name="x", version="1", api_version=1, package="p",
                description="d", algorithms=(), hardware=False, production=False,
            )
        with self.assertRaises(BP.PluginDescriptorError):
            BP.PluginDescriptor(
                name="x", version="1", api_version=1, package="p",
                description="d", algorithms=("ecdsa-p-256",),
                hardware=False, production=False,
            )
        with self.assertRaises(BP.PluginDescriptorError):
            BP.PluginDescriptor(
                name="x", version="1", api_version=1, package="p",
                description="d", algorithms=(BH.ED25519,),
                hardware=False, production=False,
                operations=("escalate",),
            )

    def test_discovery_is_disabled_without_allowlist_and_filters_entries(self):
        plugin = _ExamplePlugin()
        entry = _Entry(plugin)
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(BP._load_plugins_impl(entries=[("example-provider", entry)]), {})
        with self.assertRaises(TypeError):
            BP.load_plugins(entries=[("example-provider", entry)])
        with self.assertRaises(TypeError):
            BP.available_plugins(entries=[("example-provider", entry)])
        loaded = BP._load_plugins_impl(
            entries=[("example-provider", entry), ("other", _Entry(_ExamplePlugin()))],
            allowlist=(f"example-provider@bubble-custody-example-plugin:{_ENTRY_VALUE}",),
        )
        self.assertEqual(list(loaded), ["example-provider"])
        rows = BP._available_plugins_impl(
            entries=[("example-provider", entry)], allowlist=(f"example-provider@bubble-custody-example-plugin:{_ENTRY_VALUE}",)
        )
        self.assertEqual(rows[0]["allowlisted"], True)

    def test_allowlist_requires_distribution_pin_and_checks_version(self):
        entry = _Entry(_ExamplePlugin())
        with self.assertRaises(BP.PluginNotAllowed):
            BP._load_plugins_impl(
                entries=[("example-provider", entry)],
                allowlist=("example-provider",),
            )
        self.assertEqual(BP._load_plugins_impl(
            entries=[("example-provider", entry)],
            allowlist=(f"example-provider@wrong-dist:{_ENTRY_VALUE}",),
        ), {})
        self.assertEqual(BP._load_plugins_impl(
            entries=[("example-provider", entry)],
            allowlist=(f"example-provider@bubble-custody-example-plugin==9.9.9:{_ENTRY_VALUE}",),
        ), {})
        self.assertIn("example-provider", BP._load_plugins_impl(
            entries=[("example-provider", entry)],
            allowlist=(f"example-provider@bubble-custody-example-plugin==1.0.0:{_ENTRY_VALUE}",),
        ))
        with self.assertRaises(BP.PluginError):
            bad_value = f"{_ExamplePlugin.__module__}:WrongClass"
            BP._load_plugins_impl(
                entries=[("example-provider", _Entry(
                    _ExamplePlugin(), value=bad_value,
                ))],
                allowlist=(f"example-provider@bubble-custody-example-plugin:{bad_value}",),
            )
        with self.assertRaises(BP.PluginError):
            missing = _Entry(_ExamplePlugin(), value="no_such_module_xyz:_ExamplePlugin")
            BP._load_plugins_impl(
                entries=[("example-provider", missing)],
                allowlist=(f"example-provider@bubble-custody-example-plugin:{missing.value}",),
            )
        with self.assertRaises(BP.PluginError):
            fake_name = "bubble_fake_entry_module_xyz"
            spec = importlib.util.spec_from_file_location(fake_name, __file__)
            module = types.ModuleType(fake_name)
            module.__spec__ = spec
            sys.modules[fake_name] = module
            try:
                wrong_module = f"{fake_name}:_ExamplePlugin"
                BP._load_plugins_impl(
                    entries=[("example-provider", _Entry(
                        _ExamplePlugin(), value=wrong_module,
                    ))],
                    allowlist=(f"example-provider@bubble-custody-example-plugin:{wrong_module}",),
                )
            finally:
                sys.modules.pop(fake_name, None)
        pep503_entry = _Entry(_ExamplePlugin(), dist_name="Bubble.Custody_Example.Plugin")
        self.assertIn("example-provider", BP._load_plugins_impl(
            entries=[("example-provider", pep503_entry)],
            allowlist=(f"example-provider@bubble-custody-example-plugin:{_ENTRY_VALUE}",),
        ))

    def test_discovery_refuses_name_mismatch_and_duplicates(self):
        with self.assertRaises(BP.PluginDescriptorError):
            BP._load_plugins_impl(
                entries=[("wrong-name", _Entry(_ExamplePlugin()))],
                allowlist=(f"wrong-name@bubble-custody-example-plugin:{_ENTRY_VALUE}",),
            )
        with self.assertRaises(BP.PluginError):
            BP._load_plugins_impl(
                entries=[("example-provider", _Entry(_ExamplePlugin())),
                         ("example-provider", _Entry(_ExamplePlugin()))],
                allowlist=(f"example-provider@bubble-custody-example-plugin:{_ENTRY_VALUE}",),
            )

    def test_open_external_backend_requires_allowlist_and_checks_capabilities(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(BP.PluginNotAllowed):
                BP.open_external_backend("example-provider")
        loaded = BP._load_plugins_impl(
            entries=[("example-provider", _Entry(_ExamplePlugin()))],
            allowlist=(f"example-provider@bubble-custody-example-plugin:{_ENTRY_VALUE}",),
        )
        self.assertIn("example-provider", loaded)
        with mock.patch.object(BP, "load_plugins", return_value=loaded):
            provider = BP.open_external_backend(
                "example-provider", allow_sandbox=True
            )
            try:
                self.assertIn(BH.ED25519, provider.capabilities())
            finally:
                provider.close()
            with self.assertRaises(BP.PluginError):
                BP.open_external_backend("example-provider", unknown="x")
        hostile = _HostilePlugin("claims-ml-dsa-but-only-ed")
        with mock.patch.object(BP, "load_plugins", return_value={"hostile-provider": hostile}):
            with self.assertRaises(BP.PluginError):
                BP.open_external_backend("hostile-provider")
        with self.assertRaises(BP.PluginError):
            BP.open_external_backend("not-allowlisted")

    def test_open_external_backend_propagates_hsm_errors_and_rejects_non_providers(self):
        for kind, error in (
            ("raises", BP.PluginError),
            ("not-provider", BP.PluginError),
        ):
            plugin = _HostilePlugin(kind)
            with mock.patch.object(BP, "load_plugins", return_value={"hostile-provider": plugin}):
                with self.assertRaises(error):
                    BP.open_external_backend("hostile-provider")

    def test_tck_passes_example_plugin_and_reports_skipped_without_keys(self):
        plugin = _ExamplePlugin()
        checks = BP.run_tck(
            plugin, config={"allow_sandbox": True},
            sample_keys={BH.ED25519: "tck-ed25519"},
        )
        self.assertTrue(all(row["passed"] for row in checks))
        self.assertTrue(any(row["check"] == "descriptor" for row in checks))
        with self.assertRaises(BP.PluginTckError):
            BP.run_tck(plugin, config={"allow_sandbox": True})
        with self.assertRaises(BP.PluginTckError):
            BP.run_tck(
                plugin, config={"allow_sandbox": True, "unknown": "x"},
                sample_keys={BH.ED25519: "tck-ed25519"},
            )

    def test_tck_exercises_generate_and_destroy_when_advertised(self):
        class LifecyclePlugin(_ExamplePlugin):
            def descriptor(self):
                return BP.PluginDescriptor(
                    name="example-provider", version="1.0.0", api_version=1,
                    package="examples.custody_plugin_template",
                    description="Software example with key lifecycle",
                    algorithms=(BH.ED25519,), hardware=False, production=False,
                    config_fields=("allow_sandbox",),
                    operations=("capabilities", "public_key", "sign",
                                "generate_key", "destroy_key", "close"),
                )
        checks = BP.run_tck(
            LifecyclePlugin(), config={"allow_sandbox": True},
            sample_keys={BH.ED25519: "tck-ed25519"},
        )
        self.assertTrue(any(
            row["check"] == "generate_destroy:key_lifecycle" and row["passed"]
            for row in checks
        ))

    def test_author_kit_ships_api_schema_and_template(self):
        import bubble_author_kit as AK
        paths = AK.kit_paths()
        self.assertEqual(set(paths), {"api", "schema", "template"})
        for path in paths.values():
            self.assertTrue(os.path.isfile(path), path)
        schema = AK.descriptor_schema()
        self.assertEqual(schema["properties"]["api_version"]["const"], 1)
        self.assertIn("CustodyProviderPlugin", Path(paths["api"]).read_text(encoding="utf-8"))

    def test_tck_refuses_hostile_plugins(self):
        hostile = _HostilePlugin("claims-ml-dsa-but-only-ed")
        with self.assertRaises(BP.PluginTckError):
            BP.run_tck(hostile)
        not_provider = _HostilePlugin("not-provider")
        with self.assertRaises(BP.PluginTckError):
            BP.run_tck(not_provider)

    def test_tck_refuses_bad_signature_unstable_capabilities_and_lifecycle_leak(self):
        class _Wrap(BH.HsmProvider):
            def __init__(self, inner, *, bad_sig=False, unstable=False, leak=False,
                         verify_false=False):
                self._inner = inner
                self._bad_sig = bad_sig
                self._unstable = unstable
                self._leak = leak
                self._verify_false = verify_false
                self._flip = False

            def capabilities(self):
                if self._unstable:
                    self._flip = not self._flip
                    caps = self._inner.capabilities()
                    return frozenset(list(caps) if self._flip else [next(iter(caps))])
                return self._inner.capabilities()

            def public_key(self, key_id):
                return self._inner.public_key(key_id)

            def sign(self, key_id, message):
                if self._bad_sig:
                    return b"\x00" * 64
                return self._inner.sign(key_id, message)

            def verify(self, key_id, message, signature):
                if self._verify_false:
                    return False
                return self._inner.verify(key_id, message, signature)

            def destroy_key(self, key_id):
                if self._leak:
                    return
                return self._inner.destroy_key(key_id)

            def close(self):
                return self._inner.close()

        class _WrappedPlugin(_ExamplePlugin):
            kind = "bad"

            def open_provider(self, **config):
                return _Wrap(
                    super().open_provider(**config),
                    bad_sig=self.kind == "bad_sig",
                    unstable=self.kind == "unstable",
                    leak=self.kind == "leak",
                    verify_false=self.kind == "verify_false",
                )

            def descriptor(self):
                base = super().descriptor()
                if self.kind == "leak":
                    return BP.PluginDescriptor(
                        name=base.name, version=base.version,
                        api_version=base.api_version, package=base.package,
                        description=base.description,
                        algorithms=base.algorithms, hardware=False,
                        production=False, config_fields=base.config_fields,
                        operations=("capabilities", "public_key", "sign",
                                    "generate_key", "destroy_key", "close"),
                    )
                return base

        for kind, key_arg in (
            ("bad_sig", {BH.ED25519: "tck-ed25519"}),
            ("unstable", {BH.ED25519: "tck-ed25519"}),
            ("leak", {BH.ED25519: "tck-ed25519"}),
            ("verify_false", {BH.ED25519: "tck-ed25519"}),
        ):
            plugin = _WrappedPlugin()
            plugin.kind = kind
            with self.assertRaises(BP.PluginTckError, msg=kind):
                BP.run_tck(
                    plugin, config={"allow_sandbox": True},
                    sample_keys=key_arg,
                )
            if kind == "verify_false":
                with mock.patch.object(
                    BP, "load_plugins", return_value={"example-provider": plugin}
                ):
                    with self.assertRaises(BP.PluginError):
                        BP.open_external_backend(
                            "example-provider", allow_sandbox=True
                        )


if __name__ == "__main__":
    unittest.main()
