# Examples

## four_testnet_demos.py

One secret, four testnets, five mainnet chains, all 110 habitats — and no cross-chain
open. This is the entry point the root [README](../README.md) uses.

The implementation is [`src/bubble_demo.py`](../src/bubble_demo.py), which is what the wheel
ships and what the `bubble-demo` console script runs. This file is a thin wrapper so the
documented path keeps working from a clone.

```bash
python examples/four_testnet_demos.py
# or, installed:
pip install . && bubble-demo
```

It prints the actual value at every step: per chain the habitat digest, era key, nonce and
ciphertext, then the plaintext that comes back, then the two refusals with both keys side by
side and the exception each raised. It ends at **168 / 168** and exits non-zero if any expected
refusal does not fire.

The bindings are Sepolia (EIP-155 11155111), Bitcoin testnet3, Solana devnet and Algorand
testnet, read live on 2026-12-07 and recorded in the module, so the demo needs no network.

Acts 5 and 6 extend it: the five largest mainnet chains by DeFiLlama TVL, read from the
shipped table (never re-typed), and a per-chain sweep of all 110 bound habitats with the
full 110×109 cross-chain refusal matrix.

The test that guards it is [`tests/test_examples_four_testnets.py`](../tests/test_examples_four_testnets.py),
which includes a control that forces two chains to share a habitat and requires the demo to go
red. [`tests/test_demo_mainnet_sweep.py`](../tests/test_demo_mainnet_sweep.py) pins the
mainnet and sweep acts to the shipped table, with can-fail controls: fed a two-chain shared
habitat or a dropped sweep chain, the suite must go red.
