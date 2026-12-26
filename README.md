# AlgoVoi Bubble

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)
[![Python 3.12+](assets/badge-python.svg)](https://www.python.org/)

> **Status:** v1.0.1 release (2026-12-24); not on PyPI.
> v1.0.0 was released 2026-12-19 and updated in place on 2026-12-22 (same
> version and tag); v1.0.1 adds the custodian-bound `era_destroy` module. See
> [ERRATA.md](ERRATA.md) and [docs/SECURITY-VALIDATION.md](docs/SECURITY-VALIDATION.md)
> for the validation record and stated limits.

## What Bubble is

Bubble is a Python 3.12+ reference implementation of a per-era key lifecycle and
sealed-box format, built from standard primitives: HKDF-SHA256, AES-256-GCM,
ML-KEM-768, ML-DSA-65 and ML-DSA-87 (`sats_seal.py`), Ed25519, ECDSA (secp256k1
and P-256), X448 (RFC 7748), Shamir secret sharing over GF(256), SHA-256, and
canonical CBOR/COSE. Sealed blobs are bound to a *habitat*: a 32-byte SHA-256
digest of the chain or testnet, carried as authenticated data. `era_kdf.derive_era_key`
also binds suite id, era, habitat digest, ML-KEM ciphertext digest and purpose
into a derived key. 116 habitats are precomputed in `chain_context.py`.

An era is a key-lifecycle slot. `EpochStore.create(era, vault_key=...)` draws a
random 32-byte key and stores it encrypted under a 32-byte vault key. A seal is an
AES-256-GCM ciphertext whose authenticated data includes the era number and the
habitat (`bubble_life.seal`). `EpochStore.destroy(era)` / `prune()` zero-overwrite
the stored key file, remove it, and record a tombstone; that store then refuses
the era (`get` and `put` raise `StoreError`, and a destroyed era cannot be
resurrected through that store's API). Zero-overwrite plus removal is a
filesystem-level operation; it does not guarantee physical erasure on SSDs,
copy-on-write filesystems, snapshots or backups. `bubble-verify` demonstrates the
store refusal sequence end to end.

A separate custodian-bound path, `era_destroy.DestroyableEraStore`, is part of
the v1.0.1 tree and was not in the v1.0.0 wheel. It keeps each era key inside an
`EraDestroyCustodian`, returns only sealed blobs, and persists only a random
store id, era numbers and pending/destroyed tombstones in the store directory
(no key or vault key).
`destroy()` calls the custodian and records a tombstone only when the
custodian explicitly confirms destruction, so a restored copy of the store
directory alone cannot reopen the era. That terminal property holds only where
the custodian is a genuine non-exportable key boundary with one independent
random key per era and no restorable key backup. `ReferenceCustodian` in the
module is an in-process test double, not a hardware or remote custodian;
hardware and remote custodian adapters are not shipped. The v1.0.0
`epoch_store` path and its limits remain as described in `ERRATA.md`.

### Supported surface

The claim this repository can be judged on is carried by four v1.0.0 modules
plus their tests: `epoch_store` (random per-era key; delete and tombstone
refusal), `bubble_life` (seal and open with era and habitat as authenticated
data), `era_kdf` (five-field derived keys) and `chain_context` (habitat
digests). The other 50 top-level modules and the `bubble_author_kit` package
stay in the repository as reference material; `era_destroy` is the new
custodian-bound path in v1.0.1, covered by its own tests and the internal
v1.0.1 release red-team run, and the rest is outside the v1.0.0 claim; no part of the
repository has been independently audited.

### What shredding does not do

`ERRATA.md` E1 states the limit; it is repeated here because the headline claim was
earlier overstated:

- **Destroying an era removes the stored copy from one epoch store and makes that
  store refuse the era. It does not make a copy unreadable.** A copied era key, or
  a backup of the store together with its vault key (including one taken before
  destruction), still opens the data.
- **Keys derived rather than created are not shreddable.** Keys made with the
  HKDF ratchet or `derive_era_key` can be rederived from a retained seed or an
  earlier key; earlier keys derive later eras. `put()` imports a caller-supplied
  32-byte key: the store does not know whether it was derived, and the caller may
  hold a copy, so the store cannot promise that destroying its record removes
  every way back to the data.
- A destroyed era is gone from that store only; there is no global revocation and
  no on-chain or external record of the destruction.

Other corrections from `ERRATA.md`: the 533x "era vs key" rotation figure compares
two different outcomes (E2); `bubble-verify` exercises HKDF and AES-GCM and uses no
KEM or signature, so it is not evidence of post-quantum key establishment or
authentication (E3); the habitat is authenticated data on the seal path, while the
suite/era/habitat binding of the key itself applies to `era_kdf.derive_era_key`
(E4); and the tests, mutation results and red-team rounds are internal, with no
independent audit (E6).

## Install and run

From a clone of this repository:

```bash
pip install git+https://github.com/chopmob-cloud/algovoi-bubble@v1.0.1
bubble-demo
bubble-verify
```

The repository is not on PyPI. The v1.0.1 release on GitHub carries
`algovoi_bubble-1.0.1-py3-none-any.whl` (267,158 bytes, sha256
`c946526a2059ad481806e6a0a938bc60236a2c6ba74536f9b3dde627b6f24147`, 57 `.py` files),
built from code commit `da3bfef` in the Linux gate with `SOURCE_DATE_EPOCH=1798120574`;
its tag points at the docs commit on top of that code commit. The v1.0.0
release carries `algovoi_bubble-1.0.0-py3-none-any.whl` (261,180 bytes, sha256
`4a8be00c7d7309dad47aa25250caa87419e78fed144e2b9d38dba6a4b3cf9d1a`, 56 `.py` files;
hash confirmed from the downloaded asset on 2026-12-24). The release notes record
it as built in the pinned Linux gate with `SOURCE_DATE_EPOCH=1767225600`. The
release tag `v1.0.0` points at `9c0b1843` (docs commit on top of the gated code
commit `84a9320`, 2026-12-19; updated in place 2026-12-22). Requires Python 3.12+
and `cryptography>=50`, `cbor2>=5`.

### Watch the store refuse a destroyed era

`bubble-verify` creates a temporary era store, stores a random era key, seals a
message, opens it while the key is present, destroys the era (zero-overwrite and
removal through `EpochStore.prune`), and shows the same seal refused with
`era has been destroyed`:

```bash
bubble-verify
```

It also accepts a seal JSON file and an existing store:

```bash
bubble-verify seal.json --store DIR --vault-key-file KEYFILE --shred
```

`--window N` sets the store's retention window (default 1); `--json` prints a
machine-readable report. The default run uses public demo constants only. It
demonstrates local key removal and store refusal; it is not proof against a copy
or a backup, and it exercises no KEM or signature.

The demo (`bubble-demo`, or `python examples/four_testnet_demos.py`) seals one
message under era keys with the seal habitat-bound to four testnets (Sepolia,
Bitcoin testnet3, Solana devnet, Algorand testnet), then to the five largest
mainnet chains by TVL and all 116 habitats, prints digests and outputs, and ends
at 174/174 with cross-chain and wrong-habitat refusals. A recorded run is in the
clean-room logs below.

From a clone, `pip install .` builds the tree. The wheel carries 57 Python files
(55 top-level modules plus the two-module `bubble_author_kit` package); `vectors/`
and `kat/` are **not** shipped in the wheel, so the conformance and KAT gates must
be run from a clone:

```bash
python -m bubble_conform --corpus vectors/bubble_vectors_v3.json
python -m bubble_kat kat/cavp
```

From an installed wheel alone both gates refuse with exit 2 (`corpus not found`
and `GATE REFUSED: KAT fixture missing`).

## What v1.0.0 shipped

The v1.0.1 tree adds `src/era_destroy.py`; current file and test counts are in
the [Layout](#layout) section below.

- `src/`, 54 top-level modules plus the 2-module `bubble_author_kit` package:
  the operational core (`epoch_store`, `bubble_life`, `era_kdf`, `sats_canon`,
  `sats_domain`, `sats_limits`, `bubble_sign`, `sign_binding`, `pack_verify`,
  `chain_context`, `gate_run`, `exposure`, `ledger_key` and related modules); the
  PKI layer (`bubble_pki`, `bubble_crl`, `crl_fetch`, `composite_authority`,
  `kem_binding`); the HSM/custody adapters for ECDSA P-256, Ed25519 and ML-DSA-65
  via PKCS#11 and the optional authority-key custody ladder
  (`bubble_custody`, `bubble_hsm*`, `bubble_custody_broker`,
  `bubble_custody_plugins`, `custody_plugin_tck`); the additive ERA overlays
  (`era_custody`, `era_quorum`, `era_share_vault`, `era_custody_topology`,
  `era_action_policy`, `era_pending_intent`, `era_verify`, `x448_agility`,
  `shamir_split`, `shred_intent`, `migration_window`); the SCITT statement and
  receipt binding (`scitt_binding`); and the demos.
- `tests/`: 75 test modules plus the 25-test root `test_sats.py`.
- `vectors/`: 86 conformance vectors across 11 families; `kat/`: NIST CAVP KAT
  fixtures used as library self-tests, **not** CAVP validation or CMVP
  certification.
- `tools/`: doc-drift checks (chain table, chain catalogue, benchmark), the
  mutation batteries and the red-team battery.
- `evidence/`: recorded gate logs; `docs/`: claims, invariants and threat models;
  `Dockerfile`, `scripts/gate.sh`, `scripts/reproduce.sh`: the pinned clean-room
  gate; `mutation_harness.py`: seeded single-point mutants.

Scope note: the v1.0.0 evidence exercised PKCS#11 against software tokens and AWS
KMS against a fake client; **no hardware HSM or production KMS was tested**.
Software rungs are sandbox/CI only. The custody ladder covers authority and
issuance keys only; era keys and the HKDF ratchet stay outside every rung. Stage 4
live issuance and live wiring are outside v1.0.0 and adopter-owned.

### Guides

| guide | what it covers |
| --- | --- |
| [`examples/README.md`](examples/README.md) | the demo: testnets, mainnet chains, all 116 habitats |
| [`docs/ERA-VS-KEYS.md`](docs/ERA-VS-KEYS.md) | the era-key design argument and measured numbers (see ERRATA E2) |
| [`docs/CHAIN-COVERAGE.md`](docs/CHAIN-COVERAGE.md) | all 116 habitats and how each is bound |
| [`docs/CHAIN-CATALOGUE.md`](docs/CHAIN-CATALOGUE.md) | every chain the DeFiLlama source lists, bound or not |
| [`kat/KAT-README.md`](kat/KAT-README.md) | the NIST CAVP fixtures and how to substitute your own |

## Scope in the AlgoVoi estate

Bubble v1.0.1 is the current protocol reference release in this repository;
v1.0.0 remains the prior frozen release. Adjacent packages are separate and are
not part of, dependencies of, or evidence for Bubble v1.0.1.

| Repository or package | Relationship to Bubble v1.0.1 |
| --- | --- |
| `algovoi-bubble` (this repository) | Current protocol reference release (v1.0.1); v1.0.0 remains the prior release. In-repository clean-room evidence and the four-module claim cover v1.0.0; the v1.0.1 red-team result is recorded in the private results archive; no independent audit. |
| `algovoi-bubble-production` (PyPI 0.1.0 yanked; no new package published) | Separate post-v1 production overlay 0.1.2 (profile, broker, audit, witness, ceremony, rotation), bound to the pinned v1.0.1 core. Internal red-team PASS on 0.1.2 with no blocking findings; no independent audit; package distribution remains withdrawn. |
| `algovoi-bubble-production-ts` (source only; not on npm) | TypeScript port of the production overlay 0.1.2, bound to the pinned v1.0.1 core. Internal red-team PASS on 0.1.2 with no blocking findings; no independent audit; not published on npm. |
| `algovoi-bubble-production-go` (source only; tagged v0.1.2) | Go port of the production overlay 0.1.2, bound to the pinned v1.0.1 core. Internal red-team PASS on 0.1.2 with no blocking findings; no independent audit; public source repository with signed tag v0.1.2. |
| `algovoi-bubble-production-rust` (source only; tagged v0.1.2) | Rust port of the production overlay 0.1.2, bound to the pinned v1.0.1 core. Internal red-team PASS on 0.1.2 with no blocking findings; no independent audit; source repository with signed tag v0.1.2, not published on crates.io. |
| `algovoi-substrate-pqc` 0.1.3 | Separate substrate utility for JCS canonical bytes and the signature-algorithm registry. Outside Bubble v1.0.1; not a Bubble dependency or evidence claim. |
| `avm-algovoi-falcon` | Separate Falcon-1024 key and Algorand account asset. Outside Bubble v1.0.1; not a Bubble dependency or evidence claim. |
| `substrate2` (private) | Private PQC, Keystone and federation development. Unpublished and outside Bubble v1.0.1. |

## Evidence (internal, not an independent audit)

The v1.0.0 evidence was recorded in a pinned clean-room container
(`python:3.12-slim`, Python 3.12.16, `cryptography` 51.0.1, `cbor2` 6.3.0,
pytest 9.2.0, `python-pkcs11` 0.10.1, liboqs 0.17.0 built from source with
`liboqs-python` 0.17.0). The v1.0.0 figures are from the named in-repository log files;
they are internal evidence, not a third-party audit.

| check | recorded result |
| --- | --- |
| test suite | 1,480 passed, 12 skipped, 150 subtests passed (`evidence/cleanroom-v1.0.0-20261222-f4f5.txt`; the r12 log records 1,479 before the added provenance test) |
| conformance | 86/86, 11 families (from a clone; `vectors/` is not in the wheel) |
| demo | 174/174 on both entry points |
| KAT | 7 families, 0 failed; ML-KEM-768 VAL 10/55 matched with 45 unreachable |
| mutation harness | 67/67 killed in the liboqs gate image; GitHub CI (no liboqs) leaves the FALCON01 mutant UNPROVEN and does not count it as a kill; mutation batteries: merge gate 47/47, PKI 41/41, CRL 8/8, custody 17/17, CRL fetch 7/7, root custody 6/6, composite authority 14/14, KEM binding 18/18, ERA custody 7/7, ERA quorum 40/40, ERA share vault 17/17, ERA action policy 16/16, private-core 84/84 |
| PKI red-team battery | 46/46 sound (`tools/pki_redteam_battery.py`) |
| era-vs-keys benchmark | PASS, 7/7 controls fired (`evidence/bench-era-vs-key-20261208.json`); the 533x rotation comparison is not like-for-like (ERRATA E2) |
| secret scan | 0 findings in a working-tree scan (gitleaks 8.24.3 with the shipped `.gitleaks.toml`); see `docs/SECURITY-VALIDATION.md` for history |
| wheel | `algovoi_bubble-1.0.0-py3-none-any.whl`, 261,180 bytes, sha256 `4a8be00c…`; 56 Python files |

The `v0.9.1` and `v1.0.0` red-team rounds, the mutation batteries and the
clean-room gate were run internally; see `docs/SECURITY-VALIDATION.md` and the
`evidence/` logs. The v1.0.1 release red-team validation (2026-12-24, clean-room
VM2 container on the v1.0.1 release archive at tag point `c6ee5ba`) returned PASS
with 0 blocking findings and 1 packaging advisory: 1,520 tests passed, 12
skipped, 150 subtests passed; demo 174/174; core mutation harness 67/67 killed;
terminal `era_destroy` probe 62/62; targeted terminal mutants 4/4 killed. The
advisory records that the published release wheel was built from code commit
`da3bfef` and a tag-tree rebuild differs only in `METADATA` and `RECORD`. Its
result sheet is in the private red-team results archive, not in this repository.
Two further clean-room gate runs on 2026-12-25 on the `728a51e` tree (a
docs-only descendant of the `v1.0.1` tag point; no source change), one on
`vlab-guac` and one on `vm2`, used the existing Python 3.12.16 toolchain
(`cryptography` 51.0.1, `cbor2` 6.3.0, pytest 9.2.0). The only addition to
the existing image was SoftHSM2 2.6.1, which supplied a software PKCS#11 token
(`bubble-hsm-test`) so the live-token PKCS#11 lane ran instead of skipping.
The already-present python-pkcs11 0.10.1 provided the PKCS#11 binding used
for `Pkcs11Hsm`, and liboqs-python 0.17.0 provided the optional liboqs backend
for the KAT/KEM tests and module mutation coverage. Both
complete runs returned `GATE_EXIT=0`: 1,528 tests passed, 4
skipped, 150 subtests passed (the four skips are Windows-only and no-archive
tests, with no PKCS#11 skips); all mutation batteries passed, including 67/67
module mutants, 84/84 private-core, 41/41 PKI, 47/47 merge-gate and 18/18 KEM;
the PKI red-team battery was 46/46 sound, fault injection passed, and the
terminal `era_destroy` probe was 62/62. Both gate rebuilds of the `728a51e`
tree produced `algovoi_bubble-1.0.1-py3-none-any.whl` at 268,640 bytes with
sha256 `7dc8ea00492fbdf6678dc08bd5d0963eb9c930ca148d5d6b06b2d7fd5d0ba58c`.
These gate rebuilds are not the published v1.0.1 release asset, which is
267,158 bytes with sha256
`c946526a2059ad481806e6a0a938bc60236a2c6ba74536f9b3dde627b6f24147`.
These runs are additional internal clean-room evidence, not
an independent audit; their raw logs and image exports are in the private
results archive.
README-only commits after that release are not part of the release red-team run.
The workflow at `.github/workflows/ci.yml` runs the suite, demo,
conformance, KAT and mutation checks on pushes to `main`, plus a Windows job for
the `msvcrt` quorum journal tests.

### Reproduce the gate

From a clone of this repository:

```bash
git clone https://github.com/chopmob-cloud/algovoi-bubble.git
cd algovoi-bubble
sh scripts/reproduce.sh
```

`scripts/reproduce.sh` builds the pinned `python:3.12-slim` image from the
`Dockerfile` and runs `scripts/gate.sh` inside it. The gate runs compileall, the
pytest suite (`tests/` and `test_sats.py`), `unittest discover`, the demo,
conformance, KAT, `mutation_harness.py`, the mutation batteries, generated-document
drift checks, and a wheel build/install/import/demo check; it ends with
`GATE_EXIT=0` only if every stage passed. The wheel is built with
`SOURCE_DATE_EPOCH` set to the commit timestamp; pass
`EXPECTED_WHEEL_SHA256=<sha>` to make the gate fail if it differs. A wheel built
on another platform has the same modules with different zip metadata and does not
match the Linux wheel hash.

### Benchmark guide

A single-host v1.0.1 clean-room snapshot (2026-12-24, `vlab-guac`, 11th Gen
Intel Core i7-11700, 8 vCPU, Linux 6.8.0-149-generic, Docker overlay on ext4,
Python 3.12.16, `cryptography` 51.0.1, network disabled) measured the shipped
API. Values are run 1 medians from two runs; sample counts are n=3,000 per
64 B and 4 KiB, n=100 per 1 MiB, n=500 per custodian 4 KiB, and n=500 / 300
for the two destroy paths. This is library speed on one host, not a capacity
plan, an HSM measurement or an independent audit. The seal path is
AES-256-GCM and contains no ML-KEM or ML-DSA operation.

| operation | payload | encrypt | decrypt |
| --- | ---: | ---: | ---: |
| `bubble_life.seal` / `open_` | 64 B | 2.17 µs | 1.86 µs |
| `bubble_life.seal` / `open_` | 4 KiB | 2.66 µs | 2.50 µs |
| `bubble_life.seal` / `open_` | 1 MiB | 111.45 µs | 118.68 µs |
| `DestroyableEraStore` + `ReferenceCustodian` | 4 KiB | 42.25 µs | 42.60 µs |

Mean throughput at 1 MiB was 8,627 MiB/s encrypt and 7,846 MiB/s decrypt,
computed over total elapsed time; run 2 medians were 2.70/2.53 µs at 4 KiB
and 116.27/114.23 µs at 1 MiB. `bubble_life` uses a precomputed era key and
excludes key derivation and PQC handshake/signature cost.
`DestroyableEraStore` includes its index read and lock; `ReferenceCustodian`
is the in-process test double, so real HSM or remote custodian latency is
additional.

| runtime and destroy | result |
| --- | --- |
| full core suite (`pytest tests test_sats.py -q`) | 23.98 s; 1,520 passed, 12 skipped, 150 subtests |
| benchmark harness wall time | 8.79 s |
| import of the five core modules (fresh interpreter) | 32.9 ms median (n=5; run 2: 33.4 ms) |
| `EpochStore.destroy` (shred stored key copy) | 7.71 ms median; 9.26 ms p95 |
| `DestroyableEraStore.destroy` (custodian + tombstone) | 6.09 ms median; 7.68 ms p95 |

Destroy values include durable index writes and fsync; the in-memory
`destroy_order` path in the shipped benchmark is 0.074 ms. Run the shipped
era-vs-key benchmark with `PYTHONPATH=src python tools/bench_era_vs_key.py --quick`.
The per-call encrypt/decrypt and durable-destroy snapshot is internal clean-room
evidence; raw results `results-run1.json` and `results-run2.json` are held in
the private benchmark archive, not in this repository.

## IETF Internet-Draft

The composition rules and object lifecycle are published as Internet-Draft
[`draft-av-bubble-pqc-01`](https://datatracker.ietf.org/doc/draft-av-bubble-pqc/),
*Bubble PQC: Object Lifecycle and Composition Rules over Post-Quantum Primitives*
(Informational; Independent Submission; posted 2026-12-19; expires 2027-06-22).
It is an individual submission, not IETF consensus or an approved standard.

## What this is not

- **Not a new hardness assumption.** The primitives are standard and no formal
  analysis of the composition is claimed; nothing here is claimed to be
  quantum-proof.
- **Not an erasure guarantee.** Destroying an era removes the stored copy in one
  store and that store refuses it. Copies, backups, seed-derived keys, ratchet keys
  and keys imported via `put()` still open the data (see ERRATA E1 above).
  Zero-overwrite does not guarantee physical erasure on SSDs, copy-on-write
  filesystems, snapshots or backups.
- **Not independently audited, certified or production-proven.** There is no
  production adoption and no third-party audit. NIST CAVP KAT fixtures are library
  self-tests, not CAVP validation or CMVP certification. The v1.0.0 evidence
  exercised PKCS#11 against software tokens and AWS KMS against a fake client; no
  hardware HSM or production KMS was tested.
- **Not live wiring or live custody.** Stage 4 live issuance and live wiring are
  outside the v1.0.0 scope and adopter-owned; no AlgoVoi approval gate or future
  clearance is offered or implied. `era_custody.py` and `era_quorum.py` are
  additive software overlays, not hardware non-exportability, tamper resistance or
  AI-proof prevention; their limits are in
  [`docs/ERA-THRESHOLD-CUSTODY.md`](docs/ERA-THRESHOLD-CUSTODY.md).
- **Not a standards-track or hybrid-TLS profile.** The IETF draft is an Independent
  Submission. X448 + ML-KEM-768 is a separate research profile, not the
  X25519MLKEM768 hybrid TLS codepoint. `BubbleCA`/`BubCert` is a custom reference
  certificate format, not X.509 composite PKI. `secp256k1/ECDSA` and ECDSA P-256
  are chain-specific or classical compatibility profiles, not PQ-authoritative
  keys.
- **Not a promise of freshness or custody.** Residual risks are stated, not
  hidden, in [`docs/claims.md`](docs/claims.md).

## Documentation

| document | what it holds |
| --- | --- |
| [`ERRATA.md`](ERRATA.md) | corrections to the v1.0.0 record; read before quoting any figure |
| [`docs/claims.md`](docs/claims.md) | the claims register: each claim, its test, what it does not cover |
| [`docs/BUBBLE-CHARTER.md`](docs/BUBBLE-CHARTER.md) | the framework charter: scope, assumptions, invariants, measured state |
| [`docs/BUBBLE-ANNEX.md`](docs/BUBBLE-ANNEX.md) | the claim-to-check map and evidence behind each verdict |
| [`docs/BUBBLE-THREAT-MODEL.md`](docs/BUBBLE-THREAT-MODEL.md) | the adversary model, non-goals and attack-to-guard map |
| [`docs/PKI-THREAT-MODEL.md`](docs/PKI-THREAT-MODEL.md) | the PKI threat model annex |
| [`docs/AGENT-PAYMENT-THREAT-MODEL.md`](docs/AGENT-PAYMENT-THREAT-MODEL.md) | agent-payment threats mapped to shipped controls and limits |
| [`docs/ROOT-KEY-CUSTODY-DESIGN.md`](docs/ROOT-KEY-CUSTODY-DESIGN.md) | root-key custody and crypto-agility design note |
| [`docs/HSM-CUSTODY-DESIGN.md`](docs/HSM-CUSTODY-DESIGN.md) | HSM custody adapters: provider contract, PKCS#11 reference, algorithm matrix |
| [`docs/PRIVATE-CORE-INTERFACE.md`](docs/PRIVATE-CORE-INTERFACE.md) | the interface contract for the operational core, now shipped |
| [`docs/BUBBLE-INVARIANTS.md`](docs/BUBBLE-INVARIANTS.md) | the invariants I1 to I10 that must survive every change |
| [`docs/CHAIN-COVERAGE.md`](docs/CHAIN-COVERAGE.md) | 116 habitats and how each is bound |
| [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) | measured costs, read from the committed JSON |
| [`docs/ERA-VS-KEYS.md`](docs/ERA-VS-KEYS.md) | era keys vs stored keys: argument, numbers, and the E2 correction |
| [`docs/ERA-THRESHOLD-CUSTODY.md`](docs/ERA-THRESHOLD-CUSTODY.md) | threshold root custody and the Perishable Habitat Quorum: controls and limits |
| [`docs/CUSTODY-MITIGATION.md`](docs/CUSTODY-MITIGATION.md) | software custody mitigation: share envelopes, topology, action policy, journal |
| [`docs/SECURITY-VALIDATION.md`](docs/SECURITY-VALIDATION.md) | validation record: clean-room gate, mutation batteries, red-team battery |
| [`docs/primitive-surface-and-interoperability.md`](docs/primitive-surface-and-interoperability.md) | primitive surface and binding families |
| [`docs/BUBBLE-SCITT-INTEROP.md`](docs/BUBBLE-SCITT-INTEROP.md) | SCITT interop: statement and receipt binding, live SCRAPI adapter, unproven parts |

## Layout

| path | contents |
| --- | --- |
| `src/` | 57 Python files: 55 top-level modules plus the two-module `bubble_author_kit` package (operational core, PKI, custody adapters, ERA overlays, SCITT binding, demos) |
| `tests/` | 76 test modules plus the 25-test root `test_sats.py` |
| `sats_core.py`, `test_sats.py` | the SATS/1 reference core and its standalone acceptance gate (run from the repo root) |
| `examples/` | the documented demo entry point (a wrapper around `src/bubble_demo.py`) |
| `vectors/` | 86 conformance vectors across 11 families |
| `kat/` | NIST CAVP fixtures and their cross-validation |
| `tools/` | chain-table and catalogue generators (`--check` fails on drift), the era-vs-keys benchmark (`--check`), mutation batteries and the red-team battery |
| `docs/` | claims, invariants, coverage, benchmarks, validation, SCITT interop |
| `evidence/` | machine-readable results and raw gate logs |
| `Dockerfile`, `scripts/` | the pinned clean-room image, `scripts/gate.sh`, `scripts/reproduce.sh` |
| `mutation_harness.py` | seeded single-point mutants over shipped modules; reports KILLED, SURVIVED or UNPROVEN with a green-control gate |
| `SECURITY.md` | security policy: what is in scope and how to report |
| `LICENSE`, `NOTICE`, `.gitleaks.toml` | licence, attribution and the scope of this edition, and the secret-scan config |
| `.github/` | the standalone-checkout CI workflow (`workflows/ci.yml`), funding and dependabot config |
| `CHANGELOG.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `CITATION.cff` | release history, contribution guide, community standard and citation metadata |

## Security

Report a suspected vulnerability privately to the maintainer, Chris Hopley, at
chris@algovoi.co.uk. [`SECURITY.md`](SECURITY.md) states what is in scope and
what is not. Do not open an issue for a security report.

## Licence and support

Apache License 2.0; the canonical text is in [`LICENSE`](LICENSE) and the attribution
in [`NOTICE`](NOTICE). Copyright 2026 Chris Hopley.

Cite the software with [`CITATION.cff`](CITATION.cff). For the protocol text, cite
Internet-Draft [`draft-av-bubble-pqc-01`](https://datatracker.ietf.org/doc/draft-av-bubble-pqc/).

Bubble is Apache-licensed software, free to use. If it is useful to you, support the work on
[GitHub Sponsors](https://github.com/sponsors/chopmob-cloud) or at
[www.algovoi.co.uk](https://www.algovoi.co.uk/).

## Related

<!-- related:begin -->
Part of the AlgoVoi **security** category — [browse the security category](https://github.com/chopmob-cloud?tab=repositories&q=topic%3Asecurity).

- [`algovoi-bubble-production`](https://github.com/chopmob-cloud/algovoi-bubble-production): post-v1 production overlay 0.1.2 bound to the pinned v1.0.1 core (package distribution withdrawn)
- [`algovoi-bubble-production-ts`](https://github.com/chopmob-cloud/algovoi-bubble-production-ts): TypeScript port of the post-v1 production overlay 0.1.2, bound to the pinned v1.0.1 core (not published on npm)
- [`algovoi-bubble-production-go`](https://github.com/chopmob-cloud/algovoi-bubble-production-go): Go port of the post-v1 production overlay 0.1.2, bound to the pinned v1.0.1 core (public source, tagged v0.1.2)
- [`algovoi-bubble-production-rust`](https://github.com/chopmob-cloud/algovoi-bubble-production-rust): Rust port of the post-v1 production overlay 0.1.2, bound to the pinned v1.0.1 core (source only, tagged v0.1.2)
- [`algovoi-agent-trust-bench`](https://github.com/chopmob-cloud/algovoi-agent-trust-bench): the open adversarial x402 security test suite
- [`algovoi-secure-hub`](https://github.com/chopmob-cloud/algovoi-secure-hub): the self-hosted security and trust hub
- [`algovoi-advisories`](https://github.com/chopmob-cloud/algovoi-advisories): public security advisories for AlgoVoi software and services
- [`algovoi-fabric`](https://github.com/chopmob-cloud/algovoi-fabric): security composition core for agentic commerce
- [`algovoi-keystone`](https://github.com/chopmob-cloud/algovoi-keystone): the Keystone L2 SDK
- [`algovoi-substrate`](https://github.com/chopmob-cloud/algovoi-substrate): the JCS (RFC 8785) canonicalisation substrate underneath
<!-- related:end -->
