# Bubble custody plugin template

This directory is a minimal external provider package for Bubble's custody
ladder API v1. It is deliberately sandbox-only; a real provider wraps KMS or
an HSM provider and never returns private key material.

Build a wheel from this directory after installing an AlgoVoi Bubble v1.0
wheel, install it in a clean environment, allowlist it and run the TCK:

```bash
pip install /path/to/algovoi_bubble-1.0.0-py3-none-any.whl
pip install ./examples/custody_plugin_template
export ALGOVOI_BUBBLE_CUSTODY_PLUGINS=example-provider@bubble-custody-example-plugin==1.0.0:bubble_custody_example_plugin:ExamplePlugin
python tools/custody_plugin_tck.py --plugin example-provider \
  --config allow_sandbox=true \
  --key ed25519=example-ed25519 \
  --key ml-dsa-65=example-ml-dsa-65
```

An external plugin runs in the Bubble process unless a broker isolates it.
The allowlist is not process isolation. See `docs/CUSTODY-PLUGIN-API.md`.
