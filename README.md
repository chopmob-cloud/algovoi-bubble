# AlgoVoi Bubble

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)
[![Python 3.12+](assets/badge-python.svg)](https://www.python.org/)
[![Agent Trust Bench](https://img.shields.io/badge/Agent_Trust_Bench-Tested-238636)](https://agent-trust-bench.algovoi.co.uk/coverage)

**Self-verifying seals that merge, compound, and can be permanently destroyed.**

Bubble composes standard primitives (an HKDF era ratchet, AES-256-GCM, ML-KEM-768,
ML-DSA-65, X448 and a Shamir threshold split) so that risk is carried per *era*
rather than per key. A seal can be made to expire, to require several independent
devices, and to die permanently when its era is shredded.

This repository is the reference implementation and its proof: 18 modules, 384 tests,
frozen conformance vectors, NIST CAVP known-answer tests, and the recorded clean-room
evidence.

Bubble binds an era key to a *habitat*, a digest of the chain it belongs to. The guides:

| guide | what it covers |
|---|---|
| [`examples/README.md`](examples/README.md) | the four-testnet demo: how to run it, and what it prints |
| [`docs/CHAIN-COVERAGE.md`](docs/CHAIN-COVERAGE.md) | all **78 habitats**, and how each one is bound |
| [`kat/KAT-README.md`](kat/KAT-README.md) | the NIST CAVP fixtures, and how to substitute your own |
| [`docs/CHAIN-CATALOGUE.md`](docs/CHAIN-CATALOGUE.md) | every chain the DeFiLlama source lists, bound or not |

## Install and run

```bash
pip install https://github.com/chopmob-cloud/algovoi-bubble/releases/download/v0.3.0/algovoi_bubble-0.3.0-py3-none-any.whl
bubble-demo
```

Python 3.12 or later, `cryptography` 50 or later. From a clone, `pip install .` or
`python examples/four_testnet_demos.py`.

The demo seals one message under era keys bound to four testnets: Sepolia, Bitcoin
testnet3, Solana devnet and Algorand testnet. It prints the habitat digest, era key,
nonce and ciphertext for each chain, the plaintext that comes back, and the refusals
with both keys side by side and the exception each raised. It ends at **22 / 22** and
exits non-zero if any expected refusal does not fire.

The 92-second explainer is at
[chopmob-cloud.github.io/algovoi-bubble](https://chopmob-cloud.github.io/algovoi-bubble/).

## What is proven

Measured in a clean room on VM2 (`python:3.12-slim`, Python 3.12.16, `cryptography`
50.0.1) against tree `7eb37354`; the log is
[`evidence/cleanroom-public-20261207.txt`](evidence/cleanroom-public-20261207.txt).

| check | result |
|---|---|
| test suite | **384 / 384** |
| four-testnet demo | **22 / 22** |
| conformance vectors | **86 / 86**, 11 families |
| NIST CAVP KAT | **7 families**, documented unreachable cases |
| mutation | **12 / 13 killed**, one documented survivor |
| secret scan | **0** findings, planted control fires **1** |
| wheel built and run installed | yes, inside the container |

CI runs the same suite, demo, conformance and KAT on every push
([`.github/workflows/ci.yml`](.github/workflows/ci.yml)).

## What this is not

- **Not a new hardness assumption.** The primitives are standard; the composition is
  the contribution. Nothing here is claimed to be quantum-proof.
- **Not the whole estate.** The operational modules the invariants name (custody,
  ledger, lifecycle, pack verification) are private and are not shipped. Each document
  says which part it describes.
- **Not a promise of freshness or custody.** Residual risks are stated, not hidden, in
  [`docs/claims.md`](docs/claims.md).

## Documentation

| document | what it holds |
|---|---|
| [`docs/claims.md`](docs/claims.md) | the claims register: each claim, the test behind it, what it does not cover |
| [`docs/BUBBLE-INVARIANTS.md`](docs/BUBBLE-INVARIANTS.md) | the properties that must survive every change, I1 to I10 |
| [`docs/CHAIN-COVERAGE.md`](docs/CHAIN-COVERAGE.md) | 78 habitats, and how each one is bound |
| [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) | measured costs, read from the committed JSON |
| [`docs/SECURITY-VALIDATION.md`](docs/SECURITY-VALIDATION.md) | 32 attacks, mutation controls, secret sweep |
| [`docs/BUBBLE-STATUS.md`](docs/BUBBLE-STATUS.md) | current state and known limitations |
| [`docs/primitive-surface-and-interoperability.md`](docs/primitive-surface-and-interoperability.md) | primitive surface and binding families |

## Layout

| path | contents |
|---|---|
| `src/` | 18 modules: the reference implementation and the demo |
| `tests/` | 21 modules, 384 tests |
| `examples/` | the documented demo entry point (a wrapper around `src/bubble_demo.py`) |
| `vectors/` | 86 conformance vectors across 11 families |
| `kat/` | NIST CAVP fixtures and their cross-validation |
| `tools/` | the chain-table generator (`--check` fails on a stale document) |
| `docs/` | claims, invariants, coverage, benchmarks, validation, status |
| `evidence/` | machine-readable results and the raw logs |

## Security

Report a suspected vulnerability through GitHub private vulnerability reporting.
[`SECURITY.md`](SECURITY.md) states what is in scope and what is not. Do not open a
public issue for a security report.

## Licence and support

Apache License 2.0; the canonical text is in [`LICENSE`](LICENSE) and the attribution
in [`NOTICE`](NOTICE). Copyright 2026 Chris Hopley.

Bubble is free and open. If it is useful to you, support the work on
[GitHub Sponsors](https://github.com/sponsors/chopmob-cloud) or at
[www.algovoi.co.uk](https://www.algovoi.co.uk).
