# SPDX-License-Identifier: Apache-2.0
"""Example API v1 plugin source shipped in the author kit."""
from __future__ import annotations

import bubble_custody as BC
import bubble_hsm as BH
from bubble_custody_plugins import CustodyProviderPlugin, PluginDescriptor


class TemplatePlugin(CustodyProviderPlugin):
    def descriptor(self) -> PluginDescriptor:
        return PluginDescriptor(
            name="template-provider", version="1.0.0", api_version=1,
            package="bubble-author-kit-template",
            description="Sandbox-only template provider",
            algorithms=(BH.ED25519,), hardware=False, production=False,
            config_fields=("allow_sandbox",),
            operations=("capabilities", "public_key", "sign", "close"),
        )

    def open_provider(self, **config) -> BH.HsmProvider:
        if str(config.get("allow_sandbox", "")).lower() != "true":
            raise BH.HsmError("template provider is sandbox-only")
        provider = BC.open_backend("software", allow_sandbox=True)
        provider.generate_key(
            BH.KeySpec(algorithm=BH.ED25519, label="template-ed25519")
        )
        return provider

    def probe_keys(self):
        return {BH.ED25519: "template-ed25519"}
