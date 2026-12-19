# SPDX-License-Identifier: Apache-2.0
"""Example external custody provider plugin for AlgoVoi Bubble API v1.

This package demonstrates the whole external surface: a descriptor, an
allowlisted entry point, an HsmProvider returned from ``open_provider`` and
the public TCK. It uses the built-in sandbox rung only as an example backend;
a real external plugin would wrap its own KMS or HSM.
"""
from __future__ import annotations

import bubble_custody as BC
import bubble_hsm as BH
from bubble_custody_plugins import CustodyProviderPlugin, PluginDescriptor

PLUGIN_NAME = "example-provider"


class ExamplePlugin(CustodyProviderPlugin):
    """API v1 provider plugin that serves the two ladder algorithms."""

    def descriptor(self) -> PluginDescriptor:
        return PluginDescriptor(
            name=PLUGIN_NAME,
            version="1.0.0",
            api_version=1,
            package="bubble-custody-example-plugin",
            description=(
                "Example software-backed custody provider used by the public "
                "plugin author kit; not production custody."
            ),
            algorithms=(BH.ML_DSA_65, BH.ED25519),
            hardware=False,
            production=False,
            config_fields=("allow_sandbox",),
            operations=("capabilities", "public_key", "sign", "close"),
        )

    def open_provider(self, **config) -> BH.HsmProvider:
        if str(config.get("allow_sandbox", "")).lower() != "true":
            raise BH.HsmError(
                "the example plugin is sandbox-only; pass allow_sandbox=true"
            )
        provider = BC.open_backend("software", allow_sandbox=True)
        provider.generate_key(
            BH.KeySpec(algorithm=BH.ED25519, label="example-ed25519")
        )
        if BH.ML_DSA_65 in provider.capabilities():
            provider.generate_key(
                BH.KeySpec(algorithm=BH.ML_DSA_65, label="example-ml-dsa-65")
            )
        return provider

    def probe_keys(self):
        keys = {BH.ED25519: "example-ed25519"}
        if BH.ML_DSA_65 in self.descriptor().algorithms:
            keys[BH.ML_DSA_65] = "example-ml-dsa-65"
        return keys
