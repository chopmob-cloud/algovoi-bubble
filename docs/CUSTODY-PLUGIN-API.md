# Custody plugin API v1

**Status:** Frozen for AlgoVoi Bubble 1.0.0. This document and the
`bubble_author_kit` package are part of the released wheel.

Bubble's custody ladder has several built-in rungs and one opt-in extension
point for external providers. An external provider is a Python distribution
that exposes an allowlisted entry point and returns an `HsmProvider`. It is
never imported from an untrusted path and is never loaded unless the operator
names it in `ALGOVOI_BUBBLE_CUSTODY_PLUGINS`.

## 1. What an external plugin may do

- Advertise a descriptor with a stable plugin name, version, API version,
  algorithms, and self-asserted `hardware`, `production` and `attestation`
  claims. In v1.0.0 there is no hardware attestation token: those flags are
  publisher claims, not verified properties, and policy/audit must treat them
  as asserted metadata.
- Open a configured `HsmProvider` serving only algorithms it actually supports.
- Refuse unknown configuration, missing keys, unsupported operations and
  unavailable backends by raising an `HsmError` subclass.
- Return public key material, signatures and capability sets. It must never
  return private key material or PINs.

A plugin runs in the Bubble process. The allowlist is not process isolation,
and a hostile plugin can execute code with the host process's privileges.
v1.0.0 ships only the local broker protocol adapter (`bubble_custody_broker`);
it does not ship an out-of-process broker. Production vendor PKCS#11 libraries
must run behind a separately deployed broker outside the Bubble process.

## 2. Entry point and allowlist

Declare the entry point in the plugin distribution:

```toml
[project.entry-points."algovoi.bubble.custody_providers"]
my-provider = "my_provider_package:MyPlugin"
```

The entry point name must equal the descriptor's `name`, and the pinned
entry-point value `module:attribute` must name the loaded plugin class in
its own module. Discover plugins with `bubble_custody_plugins.load_plugins()`
or `bubble_custody_plugins.available_plugins()` (installed entry points only;
the public functions take no caller-supplied entries), or open one through
`bubble_custody.open_backend("my-provider", **config)` after setting:

```bash
export ALGOVOI_BUBBLE_CUSTODY_PLUGINS=my-provider@my-provider-package==1.0.0:my_provider_package:MyPlugin
```

Each allowlist entry must pin the distribution and entry-point value as
`name@distribution[==version]:module:attribute`; a bare entry-point name or a
missing value pin is refused, and a distribution, version or value mismatch
is not loaded. Distribution names are compared after PEP 503 normalisation
(lowercase, underscores to hyphens). This stops a different distribution or
entry point claiming the allowlisted name; it is not a signature and does not
stop a compromised distribution with the same name, version and value. The
pre-load entry-origin check fails closed when the entry-point module cannot
be traced, and the loaded-module provenance check verifies that the plugin
class's module file belongs to the pinned distribution; it does not
independently verify helper modules, imported payloads or distribution
contents, so the allowlist trusts the pinned distribution as a whole. An empty allowlist
disables discovery. Unknown plugins, duplicate names, name
mismatches, unsupported API versions and non-`HsmProvider` returns are
refused. There is no automatic fallback to a software provider.

## 3. Plugin contract

```python
from bubble_custody_plugins import CustodyProviderPlugin, PluginDescriptor

class MyPlugin(CustodyProviderPlugin):
    def descriptor(self) -> PluginDescriptor:
        return PluginDescriptor(
            name="my-provider", version="1.0.0", api_version=1,
            package="my-provider-package", description="...",
            algorithms=("ml-dsa-65", "ed25519"),
            hardware=True, production=True,
            config_fields=("endpoint", "key_label"),
            operations=("capabilities", "public_key", "sign", "close"),
        )

    def open_provider(self, **config):
        ...
        return provider  # an HsmProvider
```

`PluginDescriptor` exposes `to_dict()` and is immutable. API version 1 is
frozen; a plugin with another API major is refused. `probe_keys()` must map
each advertised algorithm to an existing key id; `open_external_backend` uses
it for the open-time sign/verify probe. The packaged `template_plugin.py` is a
sandbox-only reference (`allow_sandbox=True`, `hardware=False`,
`production=False`); production providers must wire their own PKCS#11/KMS or
brokered backend and advertise only the algorithms they serve.

## 4. Policy, key references and statements

`bubble_custody.KeyRef` is a public reference (`rung`, `key_id`, `algorithm`,
`role`) and contains no key bytes. `CustodyPolicy` checks the operator-declared rung label, algorithm,
operation and the caller-supplied `message_len` before signing; the policy
does not measure message bytes itself and a direct provider call bypasses it
(it is an advisory deployment control, not enforced by providers; the broker
measures the actual message length). The rung label is not attested
by the provider or bound to hardware backing; audit readers must treat it as
a deployment claim, not proof. `make_statement(...)` records a
public `CustodyStatement` with a deterministic SHA-256 digest; it is an
in-memory audit record, not a signed or persisted attestation. A policy refusal
is fail-closed and records no statement.

## 5. Broker boundary

`bubble_custody_broker.CustodyBroker` exposes a narrow JSON-compatible
protocol (protocol version 1) with `capabilities`, `public_key` and `sign`.
Messages and public keys are base64 text; the broker re-checks the policy and
the key algorithm on every request and verifies the provider's returned
signature against the returned public key before responding. A `sign`
response echoes `key_id`, `algorithm` and `message_sha256`, the local
client refuses a response that does not match its request and re-verifies the
returned signature against the returned public key; a `public_key` response
must match the requested algorithm and parse as a valid public key. The client
does not pin the broker's public key: a compromised broker can substitute its
own key, so a production deployment must pin or independently verify the key. The protocol has
no caller authentication or rate limit in v1 and no IPC server is shipped:
`LocalBrokerClient` is only the in-process software test adapter. A production
deployment must run its own separate-process broker that holds vendor
libraries and PINs, authenticates clients, rate limits requests and
persists/attests statements. Statements here are in-memory public records, not
signed or persisted evidence, and the list is a bounded 10,000-entry ring
buffer (oldest entries are evicted).

## 6. Conformance TCK

An installed plugin can be checked with the packaged command:

```bash
ALGOVOI_BUBBLE_CUSTODY_PLUGINS=my-provider@my-provider-package==1.0.0:my_provider_package:MyPlugin \
bubble-custody-tck --plugin my-provider \
  --config endpoint=https://example.invalid \
  --key ed25519=my-ed-key \
  --key ml-dsa-65=my-ml-dsa-key
```

The TCK checks the descriptor, opens the provider, checks advertised
capabilities and their stability across calls, verifies sign/verify for each
supplied key, checks that a wrong message fails verification and checks that a
missing key is refused. A sign check without a sample key is recorded as a
failed check; `run_tck` raises `PluginTckError` and the packaged command exits
1 with `TCK refused`, so a complete provider check needs sample keys for every
advertised algorithm. If the
descriptor advertises `generate_key`, it must also advertise `destroy_key`,
and the TCK exercises a generate/visible/destroy/refused lifecycle.

`open_external_backend` also requires the plugin's `probe_keys()` method to
return an existing key id for every advertised algorithm; it checks that each
public key parses for its advertised algorithm and is stable across calls,
signs and verifies two distinct probe messages, checks that a signature for
one probe does not verify for the other, and requires `provider.verify` to
return a real bool (`True` for a valid signature, `False` for a wrong one)
before returning the provider. A
plugin that cannot provide that probe is refused at open time rather than
trusted on its capability list. Entry-point discovery checks that the loaded module is a file
provided by the pinned distribution.
`python -m bubble_author_kit` prints the installed kit paths, including the
descriptor schema and template plugin.

## 7. Compatibility policy

- API major 1 is frozen at Bubble 1.0.0. An unknown major is refused.
- Plugin descriptor and policy field names are part of the v1 contract.
- Additive optional descriptor fields may be introduced in a 1.x minor
  release if old plugins remain accepted; removal or semantic change requires
  a new API major.
- Bubble does not promise new built-in rungs after 1.0.0. External providers
  ship as separate packages against this API and are not maintained by the
  Bubble release.
- The allowlist pins distribution, optional version and entry-point value; it
  does not cryptographically verify the distribution or attest hardware. An
  in-process plugin has host privileges.
- The core ERA elements (`era_kdf`, `bubble_life`, `EpochStore`,
  `destroy_order` and seal format) are not modified by this plugin surface.
