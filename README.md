# AlgoVoi Bubble

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)
[![Python 3.12+](assets/badge-python.svg)](https://www.python.org/)
[![Agent Trust Bench](https://img.shields.io/badge/Agent_Trust_Bench-Tested-238636)](https://agent-trust-bench.algovoi.co.uk/coverage)

**Self-verifying seals that merge, compound, and can be permanently destroyed.**

Bubble composes standard primitives (an HKDF-SHA256 era ratchet, AES-256-GCM,
ML-KEM-768, ML-DSA-65, Ed25519, secp256k1/ECDSA and SHA-256) so that risk is carried
per *era* rather than per key. A seal can be made to expire, to require several
independent devices, and to die permanently when its era is shredded. X448 and the
Shamir threshold split belong to the private estate and are not shipped in this edition.

This repository publishes the **composition-and-test half** of Bubble with its proof: 25
modules, frozen conformance vectors, NIST CAVP known-answer tests, the recorded clean-room
evidence, and a SCITT statement and receipt binding with a live SCRAPI adapter. The operational
core (sealing, custody, ledger, envelope, rotation, pack verification) is private and not shipped;
see **What this is not** below.

Bubble is described as a biological envelope: an era is the unit of risk, a
habitat is a digest of the chain a key belongs to, the ratchet lets the envelope
evolve rather than freeze into a fixed algorithm, and fusion requires a proven
shared root, with a shared era needing both parents' keys. The framing this
design is built on, in the owner's words: *a bubble is a free mass floating in
the breeze — not bound by mathematics, not bound by the standard model, only
bound to those who have the key.*

Bubble binds an era key to a *habitat*, a digest of the chain it belongs to. The guides:

| guide | what it covers |
|---|---|
| [`examples/README.md`](examples/README.md) | the demo: four testnets, five mainnet chains, all 116 habitats; how to run it, and what it prints |
| [`docs/ERA-VS-KEYS.md`](docs/ERA-VS-KEYS.md) | why era keys beat stored keys, with measured numbers |
| [`docs/CHAIN-COVERAGE.md`](docs/CHAIN-COVERAGE.md) | all **116 habitats**, and how each one is bound |
| [`kat/KAT-README.md`](kat/KAT-README.md) | the NIST CAVP fixtures, and how to substitute your own |
| [`docs/CHAIN-CATALOGUE.md`](docs/CHAIN-CATALOGUE.md) | every chain the DeFiLlama source lists, bound or not |

## Install and run

```bash
pip install https://github.com/chopmob-cloud/algovoi-bubble/releases/download/v0.4.1/algovoi_bubble-0.4.1-py3-none-any.whl
bubble-demo
```

The v0.4.1 wheel (2026-12-15) carries the 2026-12-14 security fixes and the Bubble
PKI layer: `BubbleCA`/`BubCert` issuance and chain verification, hybrid-signed
CRLs and CRL fetch, root-key custody, composite authority, and KEM binding, with
enforcement guards F16–F22 and G3. From a clone of this repository, `pip install .`
builds the fixed tree.

The wheel contains only the 25 Python modules and their dist-info; `vectors/` and
`kat/` are not shipped in it. The conformance and KAT gates must therefore be run
from a repository clone:

```bash
python -m bubble_conform --corpus vectors/bubble_vectors_v3.json
python -m bubble_kat kat/cavp
```

From an installed wheel alone both gates refuse with exit 2 (`corpus not found` and
`GATE REFUSED: KAT fixture missing`).

Python 3.12 or later, `cryptography` 50 or later. From a clone, `pip install .` or
`python examples/four_testnet_demos.py`.

The demo seals one message under era keys bound to four testnets: Sepolia, Bitcoin
testnet3, Solana devnet and Algorand testnet; it then proves the same binding on the
five largest mainnet chains by TVL and sweeps all **116 habitats** one at a time. It
prints the habitat digest, era key, nonce and ciphertext for each chain, the plaintext
that comes back, and the refusals with both keys side by side and the exception each
raised. It ends at **174 / 174** and exits non-zero if any expected refusal does not fire.

The 92-second explainer is at
[chopmob-cloud.github.io/algovoi-bubble](https://chopmob-cloud.github.io/algovoi-bubble/).

## What is proven

Measured in a fresh VM2 clean-room container (`python:3.12-slim`, Python 3.12.16,
`cryptography` 51.0.1, pytest 9.2.0) on 2026-12-15 against tree `d2a5ddf`
(commit `eab4d0a`); the log is
[`evidence/cleanroom-public-20261215.txt`](evidence/cleanroom-public-20261215.txt).
The mutation and WAF red-team counts are from that run. Later `v0.4.1` commits add
docs, evidence, tools, CI and one post-gate hardening change in
`src/composite_authority.py` (suite 726 at that tree). The 2026-12-15
audit-remediation tree is re-gated in the same container: **771 passed, 54 subtests
passed** (Linux clean room; 734 passed with 37 POSIX-only skips on Windows),
conformance 86/86, demo 174/174, KAT 7 families with 0 failed, `mutation_harness.py`
41 killed + 1 unproven (FALCON01, liboqs absent), PKI mutation 39/39, CRL 6/6, CRL
fetch 7/7, root custody 6/6, composite authority 14/14, KEM binding 18/18, merge gate
47/47, PKI red-team 46/46, fault injection 200 refusals + 50 implicit rejections with
0 allowed and 0 unexpected; the run log is
[`evidence/cleanroom-remediation-20261215.txt`](evidence/cleanroom-remediation-20261215.txt). The 2026-12-16 migration-window constructor gate is
re-gated in the same container: **773 passed, 54 subtests passed**, conformance
86/86, demo 174/174, KAT 7 families with 0 failed, `mutation_harness.py` 42 killed +
1 unproven (FALCON01, liboqs absent; the new MW02 constructor mutant is killed),
PKI mutation 39/39, CRL 6/6, CRL fetch 7/7, root custody 6/6, composite authority
14/14, KEM binding 18/18, merge gate 47/47, PKI red-team 46/46, fault injection 200
refusals + 50 implicit rejections with 0 allowed and 0 unexpected; the run log is
[`evidence/cleanroom-migration-window-20261216.txt`](evidence/cleanroom-migration-window-20261216.txt).

Re-proven on the alignment lane (VM 101, Python 3.12.3, `cryptography` 51.0.1) on
2026-12-08 against tree `ac091f1`; the benchmark evidence is
[`evidence/bench-era-vs-key-20261208.json`](evidence/bench-era-vs-key-20261208.json),
validated by seven can-fail controls (see [`docs/ERA-VS-KEYS.md`](docs/ERA-VS-KEYS.md)).

An earlier clean-room log, [`evidence/cleanroom-public-20261207.txt`](evidence/cleanroom-public-20261207.txt),
is retained as history; the tree hash recorded in its header (`7eb37354`) is not an
object in this repository. An earlier gate ran on 2026-12-10 at commit `602f93f`
(tree `f1e7c41a69f01156bea6740edd6abe34c66de3a7`).

| check | result |
|---|---|
| test suite | **773 / 773** (current tree: 748 tests in `tests/` plus 25 in the root `test_sats.py`; 54 subtests also pass; 725 at the 2026-12-15 gate tree `d2a5ddf`) |
| SCITT adapter | live registration + ES256/Ed25519/MMR receipt verification proven against vcon-dev/scittles and sebbi.pro (SCRAPI-11); the TS URL is operator-chosen, any trusted SCITT service works |
| demo (testnets + mainnet + 116-habitat sweep) | **174 / 174** |
| conformance vectors | **86 / 86**, 11 families (run from a repository clone; `vectors/` is not in the wheel) |
| NIST CAVP KAT | **7 families**, documented unreachable cases (attempted ML-KEM-768 VAL decapsulation mismatches count as failures, never as unreachable; 10/55 matched with liboqs and 0/55 without, where the backend is absent; run from a repository clone because `kat/cavp` is not in the wheel) |
| mutation | **43 single-point mutants: 42 killed + 1 unproven** in the pinned clean room (FALCON01 needs liboqs, so its covering test early-returns on the refusal path there; the new MW02 constructor mutant is killed; the 42/42 liboqs-host record at [`evidence/cleanroom-liboqs-20261215.txt`](evidence/cleanroom-liboqs-20261215.txt) predates MW02). The merge-gate battery adds **47 / 47 killed** (`tools/merge_gate_mutation_check.py`), the PKI layer **39 / 39** (`tools/pki_mutation_check.py`), CRL **6 / 6** (`tools/crl_mutation_check.py`), CRL fetch **7 / 7** (`tools/crl_fetch_mutation_check.py`), root custody **6 / 6** (`tools/root_custody_mutation_check.py`), composite authority **14 / 14** (`tools/authority_mutation_check.py`) and KEM binding **18 / 18** (`conformance/kem_mutation_check.py`); all of these run in CI |
| PKI red-team battery | **46 / 46 sound** (`tools/pki_redteam_battery.py`: 39 refusal attacks, 1 implicit-rejection detection, 6 honest controls; every denial row must also match its expected refusal reason); fault injection: honest controls pass, then **200 refusal exceptions + 50 ML-KEM implicit-rejection disagreements**, 0 allowed, 0 unexpected (`tools/pki_sidechannel_fault_check.py`) |
| era-vs-keys benchmark | **PASS**, 7/7 controls fired |
| secret scan | **0** findings in a working-tree scan and on the HEAD commit diff (`gitleaks` 8.24.3 with the shipped `.gitleaks.toml`); planted control fires **1**. Full history reports **5** reviewed non-secrets (four demo era keys in an older copy of the clean-room evidence log, redacted at HEAD, and one test-string false positive). The 16 GitHub secret-scanning alerts were the vendored upstream gitleaks sample-key allowlist literals, rewritten as equivalent regexes and resolved as false positives; details in [`docs/SECURITY-VALIDATION.md`](docs/SECURITY-VALIDATION.md) |
| wheel built and run installed | yes, inside the container ([`evidence/cleanroom-wheel-20261215.txt`](evidence/cleanroom-wheel-20261215.txt): `bubble-demo` 174/174, 10 modules import; size and sha256 are recorded in the evidence log). The wheel carries only the 25 modules and dist-info, so the conformance and KAT gates require a repository clone |

The workflow at [`.github/workflows/ci.yml`](.github/workflows/ci.yml) runs the
suite, demo, conformance, KAT and mutation checks from a repository checkout on
every push to `main`.

## IETF Internet-Draft

The composition rules and object lifecycle are published as Internet-Draft
[`draft-av-bubble-pqc-00`](https://datatracker.ietf.org/doc/draft-av-bubble-pqc/),
*Bubble PQC: Object Lifecycle and Composition Rules over Post-Quantum Primitives*
(Informational; Independent Submission; posted 2026-12-15; expires 2027-06-18).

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
| [`docs/BUBBLE-CHARTER.md`](docs/BUBBLE-CHARTER.md) | the framework charter: the sentence, scope, assumptions, invariants, measured state |
| [`docs/BUBBLE-ANNEX.md`](docs/BUBBLE-ANNEX.md) | the claim-to-check map: each claim, its verdict, and the evidence behind it |
| [`docs/BUBBLE-THREAT-MODEL.md`](docs/BUBBLE-THREAT-MODEL.md) | the adversary model, non-goals, and the attack-to-guard map |
| [`docs/PKI-THREAT-MODEL.md`](docs/PKI-THREAT-MODEL.md) | the PKI threat model annex: assets, adversary, and the attack-to-guard map for the PKI layer |
| [`docs/ROOT-KEY-CUSTODY-DESIGN.md`](docs/ROOT-KEY-CUSTODY-DESIGN.md) | the root-key custody and crypto-agility design note |
| [`docs/PRIVATE-CORE-INTERFACE.md`](docs/PRIVATE-CORE-INTERFACE.md) | the contract between the published half and the private operational core |
| [`docs/BUBBLE-INVARIANTS.md`](docs/BUBBLE-INVARIANTS.md) | the properties that must survive every change, I1 to I10 |
| [`docs/CHAIN-COVERAGE.md`](docs/CHAIN-COVERAGE.md) | 116 habitats, and how each one is bound |
| [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) | measured costs, read from the committed JSON |
| [`docs/ERA-VS-KEYS.md`](docs/ERA-VS-KEYS.md) | why era keys beat stored keys: the argument and the validated numbers |
| [`docs/SECURITY-VALIDATION.md`](docs/SECURITY-VALIDATION.md) | the validation record: clean-room gate, mutation batteries, red-team battery |
| [`docs/primitive-surface-and-interoperability.md`](docs/primitive-surface-and-interoperability.md) | primitive surface and binding families |
| [`docs/BUBBLE-SCITT-INTEROP.md`](docs/BUBBLE-SCITT-INTEROP.md) | SCITT interop: the statement and receipt binding, the live SCRAPI adapter, and what remains unproven |

## Layout

| path | contents |
|---|---|
| `src/` | 25 modules: the reference implementation, the SCITT binding, the PKI layer, CRL and CRL fetch, root-key custody, composite authority, KEM binding, and the demo |
| `tests/` | 37 modules, 748 tests (plus the 25-test root `test_sats.py`: 773 total) |
| `sats_core.py`, `test_sats.py` | the SATS/1 reference core and its standalone acceptance gate (run from the repo root) |
| `examples/` | the documented demo entry point (a wrapper around `src/bubble_demo.py`) |
| `vectors/` | 86 conformance vectors across 11 families |
| `kat/` | NIST CAVP fixtures and their cross-validation |
| `tools/` | the chain-table generator (`--check` fails on a stale document), the catalogue generator, the era-vs-keys benchmark (`--check` validates committed evidence), and the mutation batteries (including the KEM conformance battery under `conformance/`) |
| `docs/` | claims, invariants, coverage, benchmarks, validation, SCITT interop |
| `evidence/` | machine-readable results and the raw logs |
| `mutation_harness.py` | seeded single-point mutants over the shipped modules; reports KILLED, SURVIVED, or UNPROVEN (covering test skipped / backend absent) with a green-control gate |
| `SECURITY.md` | security policy: what is in scope and how to report |
| `LICENSE`, `NOTICE`, `.gitleaks.toml` | licence, attribution and the scope of this edition, and the secret-scan config |
| `.github/` | the standalone-checkout CI workflow (`workflows/ci.yml`) and the funding config (`FUNDING.yml`) |
| `CHANGELOG.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `CITATION.cff` | release history, how to contribute, the community standard, and how to cite the software |

## Security

Report a suspected vulnerability through GitHub private vulnerability reporting.
[`SECURITY.md`](SECURITY.md) states what is in scope and what is not. Do not open a
public issue for a security report.

## Licence and support

Apache License 2.0; the canonical text is in [`LICENSE`](LICENSE) and the attribution
in [`NOTICE`](NOTICE). Copyright 2026 Chris Hopley.

Cite the software with [`CITATION.cff`](CITATION.cff). For the protocol text,
cite Internet-Draft [`draft-av-bubble-pqc-00`](https://datatracker.ietf.org/doc/draft-av-bubble-pqc/).

Bubble is free and open. If it is useful to you, support the work on
[GitHub Sponsors](https://github.com/sponsors/chopmob-cloud) or at
[www.algovoi.co.uk](https://www.algovoi.co.uk).
