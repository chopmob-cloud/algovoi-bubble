# AlgoVoi Bubble

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)
[![Python 3.12+](assets/badge-python.svg)](https://www.python.org/)
[![Agent Trust Bench](https://img.shields.io/badge/Agent_Trust_Bench-Tested-238636)](https://agent-trust-bench.algovoi.co.uk/coverage)

**Self-verifying seals that merge, compound, and can be retired by era.**

> **Read [ERRATA.md](ERRATA.md) first.** It states what shredding does not do and corrects
> earlier figures and claims.

Bubble composes standard primitives (an HKDF-SHA256 era ratchet, AES-256-GCM,
ML-KEM-768, ML-DSA-65, Ed25519, secp256k1/ECDSA and SHA-256) so that risk is
carried per era rather than per key. A seal can be made to expire, and its
stored era key can be shredded so the era store refuses it. Since the 2026-12-22 update, keys made with
`EpochStore.create()` are random and no seed can rederive them. Keys derived with the
ratchet or `derive_era_key` can still be rederived; see `ERRATA.md`. The v1.0.0 release (2026-12-19, updated in place 2026-12-22) is the final public build and ships the
operational core, the PKI layer, HSM custody adapters (ECDSA P-256, Ed25519 and
ML-DSA-65 PKCS#11), the optional authority-key custody ladder (software,
PKCS#11, AWS KMS and enterprise PKCS#11 HSM), the frozen external custody
provider plugin API v1 with an installed author kit, TCK command and template
plugin, RFC 7748 X448 key agreement with a hybrid ML-KEM-768
combiner (`x448_agility.py`), the Shamir k-of-n threshold split over GF(256)
(`shamir_split.py`), the `bubble-verify` ERA front door (`era_verify.py`), and two additive ERA
overlays: threshold root custody (`era_custody.py`) and the Perishable Habitat Quorum
(`era_quorum.py`), tested by internal adversarial review (the v0.9.1 and v1.0.0 red-team rounds;
the v1.0.0 w7r3 retest is recorded in
evidence/internal-red-team-w7r3-20261219.md), together with the in-repo
clean-room gate. Stage 4 live issuance is outside the v1.0.0 scope and adopter-owned.

This repository publishes the Bubble reference implementation with its proof: 50
Python modules plus the installed author-kit package, frozen conformance vectors, NIST CAVP KAT fixtures used as library self-tests (not CAVP validation), the recorded
clean-room evidence, and a SCITT statement and receipt binding with a live SCRAPI adapter.
The operational core (sealing, custody, ledger and key anchoring, epoch storage,
lifecycle, signing, pack verification, canonicalisation, domain separation, limits and
gate logging) ships in `src/` with its tests in `tests/`. Stage 4 live wiring is outside the v1.0.0 scope and adopter-owned; see **What this is not** below.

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

## Scope in the AlgoVoi estate

Bubble v1.0.0 is the protocol reference release in this repository. Adjacent packages are separate and are not part of, dependencies of, or evidence for Bubble v1.0.0.

A separate post-v1 production hardening line, `algovoi-bubble-production`, is published as a public repository and as `algovoi-bubble-production` 0.1.0 on PyPI. It carries production control overlays around the frozen v1.0.0 core: deployment profile, broker, audit, witness, ceremony and rotation controls. It is not part of v1.0.0 or its evidence bundle; Stage 6 shadow-pilot status is recorded in that repository.

| Repository or package | Relationship to Bubble v1.0.0 |
|---|---|
| `algovoi-bubble` (this repository) | The Bubble protocol reference release; the only code covered by the v1.0.0 clean-room evidence. |
| `algovoi-bubble-production` (public, 0.1.0) | Separate post-v1 production hardening line around the frozen v1.0.0 core. Public and published to PyPI; outside v1.0.0 and its evidence bundle. |
| `algovoi-substrate-pqc` 0.1.3 | Separate substrate-author utility for JCS canonical bytes and the `signature_algorithm` registry (ES256, Ed25519, Falcon-1024, ML-DSA-65). Outside Bubble v1.0.0; not a Bubble dependency or evidence claim, and no independent audit. |
| `avm-algovoi-falcon` | Separate Falcon-1024 key and Algorand account asset. Outside Bubble v1.0.0; not a Bubble dependency or evidence claim. |
| `substrate2` (private) | Private PQC, Keystone and federation development. Unpublished and outside Bubble v1.0.0. |

## Install and run

```bash
pip install git+https://github.com/chopmob-cloud/algovoi-bubble@main
bubble-demo
bubble-verify
```

v1.0.0 (2026-12-19, updated in place 2026-12-22) is the terminal public build. The wheel with sha256 `782b188f...` predates
the shredding fix, and so does the clean-room evidence below. The build carries the operational core, the Bubble PKI layer,
the custody ladder, the frozen external custody provider plugin API v1 and the additive ERA overlays: `BubbleCA`/`BubCert` issuance
and chain verification, hybrid-signed CRLs and CRL fetch, root-key custody,
composite authority, KEM binding, PKCS#11-backed key custody (ECDSA P-256 and
ML-DSA-65; optional extra `.[hsm]` with `python-pkcs11>=0.10.1`), and the optional
authority-key custody ladder (`bubble_custody.py`, console script `bubble-custody`)
offering software, PKCS#11, AWS KMS (`bubble_hsm_kms`, extra `.[kms]`) and
enterprise PKCS#11 HSM rungs. HSM is the ultimate option, not a requirement, and
no rung falls back automatically. The v1.0.0 evidence exercised PKCS#11 against
software tokens and AWS KMS against a fake client; no hardware HSM or production
KMS was tested. It also ships `x448_agility.py` (RFC 7748 X448 key agreement and
hybrid ML-KEM-768 combiner; a separate research profile, not the X25519MLKEM768
hybrid TLS codepoint), `shamir_split.py` (Shamir threshold
split with optional shard commitments), `era_verify.py` with the `bubble-verify`
console script, `era_custody.py` (threshold root custody with a version/k/n/seed-bound
root commitment) and `era_quorum.py` (Perishable Habitat Quorum with hybrid
ML-DSA-65 + Ed25519 breaths and an atomic-snapshot, fail-closed journal; v0.9.1 added
torn-tail recovery, epoch rollback refusal, I9 winner cross-check and pre-verification
refusals, and v1.0.0 adds HMAC-SHA256 journal record authentication, policy/key-reference/statement
types, the allowlisted external plugin API with broker protocol and the packaged author kit
(`bubble-author-kit`, `bubble-custody-tck`, `docs/CUSTODY-PLUGIN-API.md`)). The
v1.0.0 in-place software custody slice adds `era_share_vault.py`,
`era_custody_topology.py`, `era_action_policy.py` and `era_pending_intent.py`
for encrypted share envelopes, declared-topology refusal, action-class pending
certificates and an anchored journal (see `docs/CUSTODY-MITIGATION.md`). The overlays do not modify the ERA core and do not include Stage 4 live issuance or live wiring; read
`docs/ERA-THRESHOLD-CUSTODY.md` for the controls and limits. From a clone of this repository, `pip install .` builds the fixed tree.

The ladder covers authority and issuance keys only; era keys and the HKDF ratchet stay
outside every rung. Software rungs are sandbox/CI only; AWS KMS is API-only and
multi-tenant, not PKCS#11; KMS key deletion is scheduled (minimum seven-day window),
not instantaneous shredding. On a post-create read-back failure the KMS adapter schedules deletion of the key it created; if that cleanup fails the refusal names the key as orphaned. Stage 4 live issuance is outside the v1.0.0 scope and adopter-owned.

### See an era die in sixty seconds

`bubble-verify` is the ERA front door. With no arguments it creates a temporary
era store, seals a message under an era key, opens it while the era is present,
shreds the era (zero-overwrite and removal through `EpochStore.prune`), and
shows the same seal refused with `era has been destroyed`:

```bash
bubble-verify
```

It also accepts a seal JSON file and an existing store:

```bash
bubble-verify seal.json --store DIR --vault-key-file KEYFILE --shred
```

Use `--window N` if the store's retention window is not 1. Add `--json` for a
machine-readable report. The default run is a public demonstration with fixed
demo constants; it does not include Stage 4 live issuance or live wiring.

The wheel contains only the 52 Python modules (50 top-level modules plus the 2-module `bubble_author_kit` package) and their dist-info; `vectors/` and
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

Measured in a fresh clean-room container (`python:3.12-slim`, Python 3.12.16,
`cryptography` 51.0.1, pytest 9.2.0, `python-pkcs11` 0.10.1, liboqs 0.17.0 built
into the gate image with `liboqs-python` 0.17.0) on 2026-12-22 against the v1.0.0
r12 tree; the raw r12 log is
[`evidence/cleanroom-v1.0.0-20261222-r12.txt`](evidence/cleanroom-v1.0.0-20261222-r12.txt).
The r12 log reports **1479 passed, 12 skipped, 150 subtests passed** (1,491
collected; unittest rc=0); the follow-up F4/F5 clean-room retest after the
provenance contract test reports **1480 passed, 12 skipped, 150 subtests passed**
(1,492 collected, `evidence/cleanroom-v1.0.0-20261222-f4f5.txt`), conformance 86/86, demo 174/174 on both entry
points, KAT 7 families with 0 failed (ML-KEM-768 VAL 10/55 matched with 45
unreachable), `mutation_harness.py` 67 mutants: 67 killed + 0 unproven (score
100.0%), PKI mutation 41/41, CRL 8/8, custody 17/17, CRL fetch 7/7, root
custody 6/6, composite authority 14/14, KEM binding 18/18, merge gate 47/47,
private-core mutation 84/84, era custody 7/7, era quorum 40/40, PKI red-team 46/46,
and fault injection 200 refusal exceptions + 50 implicit rejections with 0 allowed
and 0 unexpected. The software custody slice adds era_share_vault 17/17 and
era_action_policy 16/16 mutants. The wheel build, install and import checks pass inside the same
container. PKCS#11 custody was exercised
in a separate SoftHSM2 software-token container on 2026-12-17 (see
[`evidence/cleanroom-v0.6.0-20261217.txt`](evidence/cleanroom-v0.6.0-20261217.txt)).

The software-token validation matrix across four PKCS#11 tokens (SoftHSM2 2.6.1,
softhsm2pqc 0.1.6, Kryoptic 1.5.5 and NSS softoken 3.135.0) is recorded in
[`evidence/software-token-validation-20261218.md`](evidence/software-token-validation-20261218.md);
software tokens are portability evidence only, not hardware custody.

Earlier clean-room logs are retained as history:
[`evidence/cleanroom-v0.5.0-20261217.txt`](evidence/cleanroom-v0.5.0-20261217.txt),
[`evidence/cleanroom-public-20261215.txt`](evidence/cleanroom-public-20261215.txt),
[`evidence/cleanroom-remediation-20261215.txt`](evidence/cleanroom-remediation-20261215.txt)
and
[`evidence/cleanroom-migration-window-20261216.txt`](evidence/cleanroom-migration-window-20261216.txt).
Their suite counts are historical and are not the current figure.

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
| test suite | **1480 passed, 12 skipped** (1,492 collected, plus **150 subtests passed**; follow-up F4/F5 clean-room retest, `evidence/cleanroom-v1.0.0-20261222-f4f5.txt`; the r12 log records 1479 before the added provenance test, `evidence/cleanroom-v1.0.0-20261222-r12.txt`) |
| SCITT adapter | live registration + ES256/Ed25519/MMR receipt verification proven against vcon-dev/scittles and sebbi.pro (SCRAPI-11); the TS URL is operator-chosen, any trusted SCITT service works |
| demo (testnets + mainnet + 116-habitat sweep) | **174 / 174** |
| conformance vectors | **86 / 86**, 11 families (run from a repository clone; `vectors/` is not in the wheel) |
| NIST CAVP KAT fixtures (library self-tests; not CAVP validation) | **7 families**, documented unreachable cases (attempted ML-KEM-768 VAL decapsulation mismatches count as failures, never as unreachable; 10/55 matched with liboqs and 0/55 without, where the backend is absent; the clean-room gate image builds liboqs 0.17.0 in, so its run matches 10/55 with 45 unreachable and 0 failed; run from a repository clone because `kat/cavp` is not in the wheel) |
| mutation | **67 single-point mutants: 67 killed** in the pinned clean room (the gate image builds liboqs 0.17.0 from source with `liboqs-python==0.17.0`, so FALCON01's covering test runs; MW02, HSM01, HSM02, X44801–X44807, SHAMIR01–SHAMIR06 and ERA01–ERA05 are killed; [`evidence/cleanroom-v1.0.0-20261222-r12.txt`](evidence/cleanroom-v1.0.0-20261222-r12.txt)). GitHub CI runs without liboqs and leaves the FALCON01 mutant unproven, never counted as a kill or a pass. The merge-gate battery adds **47 / 47 killed** (`tools/merge_gate_mutation_check.py`), the PKI layer **41 / 41** (`tools/pki_mutation_check.py`), CRL **8 / 8** (`tools/crl_mutation_check.py`), custody **17 / 17** (`tools/custody_mutation_check.py`), CRL fetch **7 / 7** (`tools/crl_fetch_mutation_check.py`), root custody **6 / 6** (`tools/root_custody_mutation_check.py`), composite authority **14 / 14** (`tools/authority_mutation_check.py`), KEM binding **18 / 18** (`conformance/kem_mutation_check.py`), ERA custody **7 / 7** (`tools/era_custody_mutation_check.py`), ERA quorum **40 / 40** (`tools/era_quorum_mutation_check.py`), ERA share vault **17 / 17** (`tools/era_share_vault_mutation_check.py`) and ERA action policy **16 / 16** (`tools/era_action_policy_mutation_check.py`); all of these run in CI |
| PKI red-team battery | **46 / 46 sound** (`tools/pki_redteam_battery.py`: 39 refusal attacks, 1 implicit-rejection detection, 6 honest controls; every denial row must also match its expected refusal reason); fault injection: honest controls pass, then **200 refusal exceptions + 50 ML-KEM implicit-rejection disagreements**, 0 allowed, 0 unexpected (`tools/pki_sidechannel_fault_check.py`) |
| era-vs-keys benchmark | **PASS**, 7/7 controls fired |
| secret scan | **0** findings in a working-tree scan and on the HEAD commit diff (`gitleaks` 8.24.3 with the shipped `.gitleaks.toml`); planted control fires **1**. Full history reports **5** reviewed non-secrets (four demo era keys in an older copy of the clean-room evidence log, redacted at HEAD, and one test-string false positive). The 16 GitHub secret-scanning alerts were the vendored upstream gitleaks sample-key allowlist literals, rewritten as equivalent regexes and resolved as false positives; details in [`docs/SECURITY-VALIDATION.md`](docs/SECURITY-VALIDATION.md) |
| wheel built and run installed | yes, inside the container (`evidence/cleanroom-v1.0.0-20261222-r12.txt`; installed version 1.0.0, `bubble-demo` 174/174 and wheel build/install/import passed; the wheel carries all 56 py files and the author-kit package and dist-info, so the conformance and KAT gates require a repository clone) |

The workflow at [`.github/workflows/ci.yml`](.github/workflows/ci.yml) runs the
suite, demo, conformance, KAT and mutation checks from a repository checkout on
every push to `main`, plus a Windows job for the `msvcrt` quorum journal tests.

## Reproduce the proof

The clean-room gate ships in this repository so anyone can re-run it on a
fresh clone. `scripts/reproduce.sh` builds a pinned `python:3.12-slim` image
(`Dockerfile`: `cryptography==51.0.1`, `cbor2==6.3.0`, `pytest==9.2.0`,
`build==1.6.1`, `setuptools==80.9.0`, `wheel==0.47.0`, `python-pkcs11==0.10.1`,
`liboqs-python==0.17.0` against liboqs 0.17.0 built from source in the image)
and runs
`scripts/gate.sh` inside it:

```bash
git clone https://github.com/chopmob-cloud/algovoi-bubble.git
cd algovoi-bubble
sh scripts/reproduce.sh
```

`scripts/gate.sh` runs compileall, the pytest suite (`tests/` and
`test_sats.py`), `unittest discover`, the demo, conformance, KAT, the mutation
harness and every mutation battery, generated-document drift checks, and a
wheel build, install, import and demo. It prints one rc line per stage and
ends with `GATE_EXIT=0` only if every stage passed. The wheel is built with
`SOURCE_DATE_EPOCH` set to the commit timestamp, so on the pinned Linux image
the wheel sha256 is byte-identical between runs; pass
`EXPECTED_WHEEL_SHA256=<sha>` to make the gate fail when it differs. A build
on another platform (for example Windows) carries the same modules with
different zip metadata and is not expected to match the Linux wheel sha.

## IETF Internet-Draft

The composition rules and object lifecycle are published as Internet-Draft
[`draft-av-bubble-pqc-01`](https://datatracker.ietf.org/doc/draft-av-bubble-pqc/),
*Bubble PQC: Object Lifecycle and Composition Rules over Post-Quantum Primitives*
(Informational; Independent Submission; posted 2026-12-19; expires 2027-06-22).

## What this is not

- **Not a new hardness assumption.** The primitives are standard; the composition is
  the contribution. Nothing here is claimed to be quantum-proof.
- **Not live wiring or live custody.** The reference core ships, with optional
  custody adapters (ECDSA P-256, Ed25519 and ML-DSA-65 via PKCS#11, plus AWS KMS
  for authority keys); software remains the default and HSM is the ultimate
  option, not a requirement. X448 key agreement and the Shamir threshold split
  ship in `x448_agility.py` and `shamir_split.py`. `era_custody.py` and
  `era_quorum.py` are additive software overlays: they are not hardware
  non-exportability, tamper resistance, or AI-proof prevention, and their honest
  limits are in [`docs/ERA-THRESHOLD-CUSTODY.md`](docs/ERA-THRESHOLD-CUSTODY.md);
  Stage 4 live issuance and live wiring are outside the v1.0.0 scope.
- **Stage 4 live issuance is adopter-owned, not a pending AlgoVoi gate.**
  Bubble does not ship, approve, operate or supervise production issuance.
  Adopters who build or run one do so under their own governance, risk
  assessment and controls. No AlgoVoi approval gate or future clearance is
  offered or implied. Each document says which part it describes.
- **Not independently audited or CAVP-certified.** This is pre-production
  reference code with no production adoption to date. The clean-room gate,
  mutation batteries and the v0.9.1/v1.0.0 red-team rounds are internal evidence,
  not a named independent third-party audit or certification. NIST CAVP KAT fixtures
  are library self-tests, not CAVP validation or CMVP certification. The v1.0.0
  evidence exercised PKCS#11 against software tokens and AWS KMS against a fake
  client; no hardware HSM or production KMS was tested.
- **Not a standards-track or hybrid-TLS profile.** The IETF Internet-Draft is an
  Independent Submission, not IETF consensus or a standard. X448 + ML-KEM-768 is
  a separate research profile, not the X25519MLKEM768 hybrid TLS codepoint, and
  Bubble makes no interoperability claim against that codepoint. `BubbleCA` /
  `BubCert` is a custom reference certificate format, not X.509 composite PKI.
  `secp256k1/ECDSA` and ECDSA P-256 are chain-specific or classical
  compatibility profiles, not PQ-authoritative keys.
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
| [`docs/AGENT-PAYMENT-THREAT-MODEL.md`](docs/AGENT-PAYMENT-THREAT-MODEL.md) | agent-payment threats mapped to shipped controls and limits |
| [`docs/ROOT-KEY-CUSTODY-DESIGN.md`](docs/ROOT-KEY-CUSTODY-DESIGN.md) | the root-key custody and crypto-agility design note |
| [`docs/HSM-CUSTODY-DESIGN.md`](docs/HSM-CUSTODY-DESIGN.md) | the HSM custody adapter design: provider contract, PKCS#11 reference, algorithm support matrix |
| [`docs/PRIVATE-CORE-INTERFACE.md`](docs/PRIVATE-CORE-INTERFACE.md) | the interface contract for the operational core, now shipped |
| [`docs/BUBBLE-INVARIANTS.md`](docs/BUBBLE-INVARIANTS.md) | the properties that must survive every change, I1 to I10 |
| [`docs/CHAIN-COVERAGE.md`](docs/CHAIN-COVERAGE.md) | 116 habitats, and how each one is bound |
| [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) | measured costs, read from the committed JSON |
| [`docs/ERA-VS-KEYS.md`](docs/ERA-VS-KEYS.md) | why era keys beat stored keys: the argument and the validated numbers |
| [`docs/ERA-THRESHOLD-CUSTODY.md`](docs/ERA-THRESHOLD-CUSTODY.md) | threshold root custody and the Perishable Habitat Quorum: controls, honest limits and the AI/post-quantum posture |
| [`docs/CUSTODY-MITIGATION.md`](docs/CUSTODY-MITIGATION.md) | software custody mitigation slice: encrypted share envelopes, declared-topology refusal, action-class pending certificates and anchored journal |
| [`docs/SECURITY-VALIDATION.md`](docs/SECURITY-VALIDATION.md) | the validation record: clean-room gate, mutation batteries, red-team battery |
| [`docs/primitive-surface-and-interoperability.md`](docs/primitive-surface-and-interoperability.md) | primitive surface and binding families |
| [`docs/BUBBLE-SCITT-INTEROP.md`](docs/BUBBLE-SCITT-INTEROP.md) | SCITT interop: the statement and receipt binding, the live SCRAPI adapter, and what remains unproven |

## Layout

| path | contents |
|---|---|
| `src/` | 56 py files including the author-kit package: the reference implementation, the operational core (sealing, custody, ledger, epoch storage, lifecycle, signing, pack verification and supporting modules), the SCITT binding, the PKI layer, CRL and CRL fetch, root-key custody, composite authority, KEM binding, the HSM custody adapters (ECDSA P-256, Ed25519 and ML-DSA-65), the optional authority-key custody ladder and AWS KMS adapter (`bubble_custody.py`, `bubble_hsm_kms.py`), X448 key agreement, the Shamir threshold split, the ERA front door (`era_verify.py`), the additive ERA overlays (`era_custody.py`, `era_quorum.py`, `era_share_vault.py`, `era_custody_topology.py`, `era_action_policy.py`, `era_pending_intent.py`) and the demo |
| `tests/` | 74 test modules plus the 25-test root `test_sats.py`; 1,480 passed and 12 skipped in the F4/F5 clean-room retest (`evidence/cleanroom-v1.0.0-20261222-f4f5.txt`; the r12 log records 1,479 before the added provenance test, `evidence/cleanroom-v1.0.0-20261222-r12.txt`) |
| `sats_core.py`, `test_sats.py` | the SATS/1 reference core and its standalone acceptance gate (run from the repo root) |
| `examples/` | the documented demo entry point (a wrapper around `src/bubble_demo.py`) |
| `vectors/` | 86 conformance vectors across 11 families |
| `kat/` | NIST CAVP fixtures and their cross-validation |
| `tools/` | the chain-table generator (`--check` fails on a stale document), the catalogue generator, the era-vs-keys benchmark (`--check` validates committed evidence), and the mutation batteries (including the KEM conformance battery under `conformance/`) |
| `docs/` | claims, invariants, coverage, benchmarks, validation, SCITT interop |
| `evidence/` | machine-readable results and the raw logs |
| `Dockerfile`, `scripts/` | the pinned clean-room image, the gate script (`scripts/gate.sh`), and `scripts/reproduce.sh` to build and run both |
| `mutation_harness.py` | seeded single-point mutants over the shipped modules; reports KILLED, SURVIVED, or UNPROVEN (covering test skipped / backend absent) with a green-control gate |
| `SECURITY.md` | security policy: what is in scope and how to report |
| `LICENSE`, `NOTICE`, `.gitleaks.toml` | licence, attribution and the scope of this edition, and the secret-scan config |
| `.github/` | the standalone-checkout CI workflow (`workflows/ci.yml`), the funding config (`FUNDING.yml`) and the dependabot config (`dependabot.yml`) |
| `CHANGELOG.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `CITATION.cff` | release history, how to contribute, the community standard, and how to cite the software |

## Security

Report a suspected vulnerability through GitHub private vulnerability reporting.
[`SECURITY.md`](SECURITY.md) states what is in scope and what is not. Do not open a
public issue for a security report.

## Licence and support

Apache License 2.0; the canonical text is in [`LICENSE`](LICENSE) and the attribution
in [`NOTICE`](NOTICE). Copyright 2026 Chris Hopley.

Cite the software with [`CITATION.cff`](CITATION.cff). For the protocol text,
cite Internet-Draft [`draft-av-bubble-pqc-01`](https://datatracker.ietf.org/doc/draft-av-bubble-pqc/).

Bubble is free and open. If it is useful to you, support the work on
[GitHub Sponsors](https://github.com/sponsors/chopmob-cloud) or at
[www.algovoi.co.uk](https://www.algovoi.co.uk).

## Related

<!-- related:begin -->
Part of the AlgoVoi **security** category — [browse the security category](https://github.com/chopmob-cloud?tab=repositories&q=topic%3Asecurity).

- [`algovoi-bubble-production`](https://github.com/chopmob-cloud/algovoi-bubble-production): Separate post-v1 production hardening line around the frozen v1.0.0 core
- [`algovoi-bubble-production-ts`](https://github.com/chopmob-cloud/algovoi-bubble-production-ts): TypeScript port of the post-v1 production overlays, bound to the frozen v1.0.0 core
- [`algovoi-agent-trust-bench`](https://github.com/chopmob-cloud/algovoi-agent-trust-bench): the open adversarial x402 security test suite
- [`algovoi-secure-hub`](https://github.com/chopmob-cloud/algovoi-secure-hub): the self-hosted security and trust hub
- [`algovoi-advisories`](https://github.com/chopmob-cloud/algovoi-advisories): Public security advisories for AlgoVoi software and services
- [`algovoi-fabric`](https://github.com/chopmob-cloud/algovoi-fabric): Security composition core for agentic commerce
- [`algovoi-keystone`](https://github.com/chopmob-cloud/algovoi-keystone): the Keystone L2 SDK
- [`algovoi-substrate`](https://github.com/chopmob-cloud/algovoi-substrate): the JCS (RFC 8785) canonicalisation substrate underneath
<!-- related:end -->
