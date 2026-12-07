# AlgoVoi Bubble

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)
[![Python 3.12+](assets/badge-python.svg)](https://www.python.org/)
[![Agent Trust Bench](https://img.shields.io/badge/Agent_Trust_Bench-Tested-238636)](https://agent-trust-bench.algovoi.co.uk/coverage)

**Self-verifying seals that merge, compound, and can be permanently destroyed.**

Bubble is a composition of standard cryptographic primitives — an HKDF era ratchet,
AES-256-GCM, ML-KEM-768, ML-DSA-65, X448, and a Shamir threshold split — arranged so that
risk is carried per *era* rather than per key, and so that a seal can be made to expire,
to require several independent devices, and to die permanently when its era is shredded.

It introduces **no new hardness assumption**. Every primitive is already standard and
already deployed elsewhere; what Bubble contributes is a composition law and a policy
interface. TLS 1.3, MLS and Signal's double ratchet are likewise compositions, and nobody
would trust them if they were new mathematics.

SATS/1 (`sats/1`) is the sealed handshake and transaction protocol underneath it.

> **What this repository is.** It publishes the Bubble PQC sandbox reference framework:
> the overview, benchmarks, security-validation evidence, **and the reference implementation
> with its test suite, conformance vectors, and NIST CAVP KAT fixtures**.
> The implementation is a sandbox reference model only — no live wiring, no destructive
> capability granted. Stage 4 (live wiring) remains owner-minted approval only (HOLD).
> All validation was performed in isolated sandbox environments.


---

## Run it in five seconds

One secret, four testnets, four keys. This seals the same message under an era
key bound to Sepolia, Bitcoin testnet3, Solana devnet and Algorand testnet, then
proves that no seal opens on the wrong chain or the wrong era:

```bash
python examples/four_testnet_demos.py
```

Or install it and run the console script: `pip install .` then `bubble-demo`.

It prints the actual value at every step: the message and the demo secret's
fingerprint, then for each chain the habitat digest, era key, nonce, ciphertext
and the plaintext that comes back, then the two refusals with both keys side by
side and the exception each raised. After that, **22 / 22** checks: 4 same-chain
opens, 12 cross-chain refusals, 4 wrong-era refusals, and 2 binding controls. The exit code is 0 only if every expected open succeeds and
every expected refusal actually fires. The four chain bindings were read live on
2026-12-07 and are recorded in the file, so no network access is needed to run
it. `tests/test_examples_four_testnets.py` covers the same code, including a
control that forces two chains to share a habitat and requires the demo to go
red.

---

## What is Bubble? — the 92-second video

[![What is Bubble?](media/what-is-bubble-poster.png)](https://chopmob-cloud.github.io/algovoi-bubble/video.html)

**[Watch the video](https://chopmob-cloud.github.io/algovoi-bubble/video.html)** — 1920×1080, 60 fps,
92 s, H.264, 3.99 MB (3,993,486 bytes). Captions are burned in, so it plays with sound off.

GitHub's file viewer refuses to render an MP4 of this size, so the player is served by GitHub Pages
from this same repository. [Open the MP4 directly](https://chopmob-cloud.github.io/algovoi-bubble/media/what-is-bubble.mp4) if you prefer.

Nine scenes: the single-key blast radius, risk per era, the bubble as a bundle, threshold sharing,
permanent death, the standard primitives it composes, and the measured evidence. Every figure on
screen is read from a file in [`evidence/`](evidence/), and the closing scene states what the design
does **not** claim.

> **Note:** The rendered video still shows the pre-correction tally `1066 / 1066, zero excluded`. The corrected figure is **1065 / 1066, 1 skipped** (see "Historical clean-room gate" below and [`docs/SECURITY-VALIDATION.md`](docs/SECURITY-VALIDATION.md)). The video has not been re-rendered; the documents are authoritative where they differ.

## What a bubble is

A bubble is one device's complete, self-verifying seal: its own keypair, its own signed
ledger, its own gate logs and its own artefacts. **It verifies alone, with nothing but its
public key.**

A bubble is a *bundle*, not a file — `ledger.jsonl`, `key.pub.pem`, `logs/`, and the stage
artefacts. Shipping the ledger alone moves a claim without its evidence, and fails
verification.

**Bubbles merge.** A merged bubble records, for each child, the path to its ledger, that
ledger's SHA-256, the child's key fingerprint, leaf count and hosts, and signs that manifest
with a new key. Verification walks the children on disk and re-verifies each one, so the
merged object is a *view over living evidence*, not a copy of it.

Strength is `reproductions × distinct hosts × leaves`. A merge is strictly stronger than any
child on both counters, and nesting is associative: `(A+B)+C` and `A+B+C` report identical
leaves, hosts, reproductions and score.

**Threshold `k` is the point.** A merged bubble is valid only while at least `k` children
still verify. Capture of fewer than `k` degrades it; capture of `k` ends it.

**Custody.** The root bubble holds the public key and the shard commitments. It holds no
secret, so capturing it buys nothing. The private key is never stored: it is split k-of-n
over GF(2^8), and each shard lives in its own hardened bubble with its own commitment.

---

## Chain coverage: the 50 chains by DeFi TVL

`chain_context.py` binds an era key to one chain through a 32-byte habitat
digest built from that chain's own identifier: a genesis block hash, an EIP-155
`chain_id`, an Antelope chain id, or the earliest surviving ledger where the
genesis has been lost. The table is generated from the module by
`tools/gen_chain_table.py`, and `tools/gen_chain_table.py --check` fails if the
documents are out of date, so they cannot drift from the code. The binding
families, the reason each chain has the binding it has, and what is not claimed
are set out in
[`docs/primitive-surface-and-interoperability.md`](docs/primitive-surface-and-interoperability.md).

<!-- BEGIN chain-table: generated by tools/gen_chain_table.py -->
Top 50 chains by DeFi TVL, read from `https://api.llama.fi/v2/chains` on 2026-12-06, plus the habitats supported beyond that ranking. 78 habitats in total.

| # | Chain | Habitat key | Binding | DeFi TVL |
|---:|---|---|---|---:|
| 1 | Ethereum | `ethereum` | EIP-155 chain_id 1 | $32.27b |
| 2 | Solana | `solana` | genesis hash | $4.20b |
| 3 | Tron | `tron` | genesis hash | $3.74b |
| 4 | Base | `base` | EIP-155 chain_id 8453 | $3.66b |
| 5 | BSC | `bnb` | EIP-155 chain_id 56 | $3.65b |
| 6 | Hyperliquid L1 | `hyperliquid` | canonical name only | $2.20b |
| 7 | Arbitrum | `arbitrum` | EIP-155 chain_id 42161 | $1.04b |
| 8 | Robinhood Chain | `robinhood` | EIP-155 chain_id 4663 | $923m |
| 9 | Monad | `monad` | EIP-155 chain_id 143 | $654m |
| 10 | Bitcoin | `btc` | genesis hash | $578m |
| 11 | Arc | `arc` | EIP-155 chain_id 5042 | $565m |
| 12 | Ink | `ink` | EIP-155 chain_id 57073 | $561m |
| 13 | Polygon | `polygon` | EIP-155 chain_id 137 | $552m |
| 14 | Anubis | `anubis` | EIP-155 chain_id 6714 | $425m |
| 15 | Avalanche | `avalanche` | EIP-155 chain_id 43114 | $382m |
| 16 | OP Mainnet | `optimism` | EIP-155 chain_id 10 | $360m |
| 17 | Plasma | `plasma` | EIP-155 chain_id 9745 | $360m |
| 18 | Sui | `sui` | canonical name only | $304m |
| 19 | X Layer | `xlayer` | EIP-155 chain_id 196 | $261m |
| 20 | Stable | `stable` | EIP-155 chain_id 988 | $234m |
| 21 | Stellar | `stellar` | network passphrase SHA-256 | $198m |
| 22 | Provenance | `provenance` | canonical name only | $150m |
| 23 | Near | `near` | canonical name only | $136m |
| 24 | Pharos | `pharos` | EIP-155 chain_id 1672 | $109m |
| 25 | Flare | `flare` | EIP-155 chain_id 14 | $95m |
| 26 | Gnosis | `gnosis` | EIP-155 chain_id 100 | $66m |
| 27 | Cronos | `cronos` | EIP-155 chain_id 25 | $65m |
| 28 | Tempo | `tempo` | EIP-155 chain_id 4217 | $63m |
| 29 | Mixin | `mixin` | canonical name only | $58m |
| 30 | dYdX | `dydx` | canonical name only | $55m |
| 31 | Mantle | `mantle` | EIP-155 chain_id 5000 | $52m |
| 32 | Stacks | `stacks` | canonical name only | $43m |
| 33 | Cardano | `cardano` | canonical name only | $40m |
| 34 | Rootstock | `rootstock` | EIP-155 chain_id 30 | $39m |
| 35 | PulseChain | `pulsechain` | EIP-155 chain_id 369 | $38m |
| 36 | Algorand | `algorand` | genesis hash | $37m |
| 37 | Aptos | `aptos` | canonical name only | $36m |
| 38 | BOT Chain | `bot_chain` | EIP-155 chain_id 677 | $34m |
| 39 | Starknet | `starknet` | canonical name only | $34m |
| 40 | TON | `ton` | canonical name only | $34m |
| 41 | RISE | `rise` | EIP-155 chain_id 4153 | $33m |
| 42 | XPR Network | `xpr` | Antelope chain_id SHA-256, not a block hash | $31m |
| 43 | XRPL | `xrpl` | earliest surviving ledger | $25m |
| 44 | Vaulta | `vaulta` | Antelope chain_id SHA-256, not a block hash | $25m |
| 45 | THORChain | `thorchain` | canonical name only | $24m |
| 46 | Katana | `katana` | EIP-155 chain_id 747474 | $24m |
| 47 | Berachain | `berachain` | EIP-155 chain_id 80094 | $22m |
| 48 | World Chain | `worldchain` | EIP-155 chain_id 480 | $20m |
| 49 | Morph | `morph` | EIP-155 chain_id 2818 | $19m |
| 50 | Hedera | `hedera` | EIP-155 chain_id 295 | $19m |

Supported beyond the recorded top 50 (28 habitats):

| Habitat key | Binding |
|---|---|
| `aurora` | EIP-155 chain_id 1313161554 |
| `bch` | genesis hash |
| `blast` | EIP-155 chain_id 81457 |
| `celo` | EIP-155 chain_id 42220 |
| `cosmos_hub` | canonical name only |
| `doge` | genesis hash |
| `etc` | EIP-155 chain_id 61 |
| `fantom` | EIP-155 chain_id 250 |
| `harmony` | EIP-155 chain_id 1666600000 |
| `injective` | canonical name only |
| `kava_evm` | EIP-155 chain_id 2222 |
| `klaytn` | EIP-155 chain_id 8217 |
| `kusama` | genesis hash |
| `linea` | EIP-155 chain_id 59144 |
| `ltc` | genesis hash |
| `manta` | EIP-155 chain_id 169 |
| `metis` | EIP-155 chain_id 1088 |
| `mode` | EIP-155 chain_id 34443 |
| `moonbeam` | EIP-155 chain_id 1284 |
| `moonriver` | EIP-155 chain_id 1285 |
| `okx` | EIP-155 chain_id 66 |
| `osmosis` | canonical name only |
| `polkadot` | genesis hash |
| `polygon_zkevm` | EIP-155 chain_id 1101 |
| `scroll` | EIP-155 chain_id 534352 |
| `voi` | genesis hash |
| `zksync_era` | EIP-155 chain_id 324 |
| `zora` | EIP-155 chain_id 7777777 |

Every habitat is a 32-byte SHA-256 digest of the binding named above, and `test_all_habitats_are_distinct` proves no two chains share one. A binding marked `canonical name only` is not genesis-bound and is labelled that way in `chain_context.HABITAT_PROVENANCE` so a consumer can refuse it.
<!-- END chain-table -->

---

## What is proven, and what is not

Every claim this project makes names the test that would fail if it stopped being true, and
what the claim does **not** cover. That register is [`docs/claims.md`](docs/claims.md)
(C1–C24, residual risks R1–R7). A claim with no test does not belong in a README.

The invariants that must survive every change are in
[`docs/BUBBLE-INVARIANTS.md`](docs/BUBBLE-INVARIANTS.md), each naming the code that enforces
it and the check that fails if it is removed.

### Consolidated framework documentation (2026-12-05)

The following documents were compiled from live hash collections taken 2026-12-05 from VM 8020, VM 8021, and host .171 — all outputs re-read, nothing quoted from memory.

| document | purpose |
|---|---|
| [`docs/BUBBLE-STATUS.md`](docs/BUBBLE-STATUS.md) | **Authoritative single-page status** — hardening history, benchmark scorecard, per-surface validation table, full artefact inventory with sha256, evidence transcript index, 9 documented limitations (section 7; the register entry count in this doc is a snapshot that drifts from the server's live register) |
| [`docs/bubble-framework-charter-v0.2.md`](docs/bubble-framework-charter-v0.2.md) | Framework charter with C1 red-team edits E1–E12 merged, invariants I9/I10 added (v0.1 also at `v0.1.md`) |
| [`docs/bubble-nsa-grade-testing-plan.md`](docs/bubble-nsa-grade-testing-plan.md) | NSA/GCHQ-level benchmark plan; B1/B2 executed, 26/32 standing |
| [`docs/bubble-stage0-annex-v2.md`](docs/bubble-stage0-annex-v2.md) | Stage 0 claim-to-check map with observed verdicts after Stages 1–3 (12 PASS, 1 PASS-by-construction-untested) |
| [`docs/primitive-surface-and-interoperability.md`](docs/primitive-surface-and-interoperability.md) | **Primitive surface and interoperability** — standard toolchain (ML-DSA-65, ML-KEM-768, Ed25519), Falcon-512 opt-in (liboqs, b2 decision 2026-12-06), VOI/Algorand AVM alignment, suite identifiers, what is not claimed |
| [`docs/bubble-stage4-decision-brief.md`](docs/bubble-stage4-decision-brief.md) | Stage 4 = HOLD, owner-minted approval only |
| [`docs/bubble-next-phase-plan.md`](docs/bubble-next-phase-plan.md) | Phase A–D plan (A4 soak running, A2 real hybrid biggest value item) |
| [`docs/system-map-2026-11-28.md`](docs/system-map-2026-11-28.md) | Full .239/.249 system map with findings and applied fixes |

### Current validation state

Measured 2026-12-07 on a clean-room Linux x86_64 container, Python 3.12.16,
`cryptography` 50.0.1, from the committed tree (not a working checkout). The
run's own log is [`evidence/cleanroom-public-20261207.txt`](evidence/cleanroom-public-20261207.txt):

| gate | result |
|---|---|
| Full test suite (`unittest discover`) | **384 / 384** passed, 0 failed, 0 errored, 0 skipped |
| Four-testnet demo (`examples/four_testnet_demos.py`) | **22 / 22** checks passed: 4 same-chain opens, 12 cross-chain refusals, 4 wrong-era refusals, 2 controls |
| Conformance vectors (`bubble_conform.py`) | **86 / 86** matched |
| NIST CAVP KAT (`bubble_kat.py`) | **7 / 7** families pass (sigVer noCtx/preHash and ML-KEM encapDecap carry documented unreachable cases) |
| Mutation harness (`mutation_harness.py`) | **12 / 13** killed, 1 documented survivor (M04-verdict-string-flip), 92.3% |
| Second mutation harness (server-side, not published; 30 mutants over the sign/erasure/merge modules) | **30 / 30** killed, 100% |
| Secret sweep (gitleaks 8.30.1) | **0 findings** under the shipped `.gitleaks.toml`, whose allowlist is file-scoped to the attributed golden-vector literals; the same tree with those allowlists removed reports **20**, and a planted AWS key fires exactly once |
| ATB conformance lane (Agent Trust Bench) | **21 boundary behaviours In Place** in the bench's published coverage map (`test_bubble_sandbox`, read from `agent-trust-bench.algovoi.co.uk/coverage.json`); the lane is written by hand, not model-reviewed |
| Independent model review | two independent reviewers on the chain-coverage change: Claude found two comment defects (an overclaimed verification header and a mis-grouped Antelope listing), both fixed and re-reviewed clean; Mistral returned clean on the same bytes and blocks that packet when a stale TVL figure is planted. Earlier security review: a calibrated reviewer, clean on its final bytes, with one module carrying a single clean verdict because the second reviewer's credit ran out |

The 2026-12-06 code-and-security review of this tree (1 HIGH, 5 MEDIUM,
10 LOW) is fixed in commits `e8aa7ba` and `cc31a4e`; every finding is
revalidated, and the figures above are the post-fix state.

#### Historical clean-room gate (private tree, 2026-12-04)

The committed [`evidence/cleanroom-public-20261204.txt`](evidence/cleanroom-public-20261204.txt)
records an earlier gate run against the private, pre-restructure flat source
tree, which carried more test modules than this published edition:

| gate | result |
|---|---|
| Full test suite, run twice | **1065 / 1066** passed, 0 failed, 0 errored, **1 skipped**, 0 excluded |
| Deterministic attack harness | **32 attacks, 32 blocked, 0 landed, 0 wrong-type** |
| Honest positive controls | **6 / 6** succeeded |
| Mutation controls (guard removed → attack must land) | **4 / 4** teeth proven, 0 vacuous |
| Docs-gate mutation matrix | **7 / 7** mutants each re-reddened their own test |
| Secret sweep | 299 files at gate time, planted control fired; 5 hits, every one attributed (2 test fixtures, 2 scanner pattern literals, 1 planted control literal) |
| `release_test.py` | rc=0, 5 / 5 checks ok ([raw JSON](evidence/release-test-public-20261204.json)) |

That log reports `Ran 1066 tests` with `OK (skipped=1)` while its `WORKER GATE`
line says `1066/1066 passed, 0 failed, 0 errored, 0 excluded` — a tally that
counted the skipped test as a pass. The corrected reading is arithmetic you can
do on the published log yourself: 1066 collected minus 1 skipped is **1065
passed**. The log is preserved unedited, because rewriting a raw log would
destroy the evidence. The tally defect was subsequently fixed in the
implementation's `worker_gate.py`; that is a self-report, the post-fix gate log
is not published in this edition, and it is not the basis for the corrected row.

This private-tree suite is a different tree from the 384-test suite above, and
the two are not to be read as one suite shrinking.

Details, the full attack catalogue and reproduction commands:
[`docs/SECURITY-VALIDATION.md`](docs/SECURITY-VALIDATION.md).
Throughput and latency figures: [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md).
Raw machine-readable results: [`evidence/`](evidence/).

A blocked attack is only counted when the harness also proves the guard has teeth: removing
that guard alone must let the same attack land. An attack that "fails" because the artefact
went missing is not a catch, and the gate rejects it.

**One timing instrument, measured and then made robust.** `test_timing` asserts that
`hmac.compare_digest` stays within 5% between an equal pair and a differing-last-byte pair
at 1 KiB. On 2026-12-04 three consecutive clean-room gate runs failed that bound (12.8%,
5.4%, 5.6%), while a quiet window on the same host measured at most 4.49% across 12 trials.
The cause is arithmetic rather than the property: one scheduler interruption inside a ~26 ms
sampling window adds about 20 ns per call, about 4% of a 0.5 us operation, and a single mean
lets that one hiccup decide the result. The instrument now takes the median of five
independent blocks. The 5% bound is unchanged. A deterministic fake-clock test proves the
difference (a single mean reports 1.0 us, the median reports 0.5 us against a known 0.5 us
cost), and a second test proves the robust instrument still sees a real early exit, so
rejecting noise has not blinded it. The static checks, `compare_digest` present in both
finish paths, carry the security weight regardless of the clock.

---

## Design rule

> No new hardness assumption enters the system.

| bubble property | primitive it composes | assumption inherited | what Bubble adds |
|---|---|---|---|
| per-era key | HKDF-SHA256 ratchet from a seed | PRF security of HMAC-SHA256 | one direction, one era at a time |
| confidentiality | AES-256-GCM | IND-CPA + INT-CTXT | era and habitat bound into the AAD |
| era key custody | ML-KEM-768 wrap / Shamir split | IND-CCA2 / threshold secrecy | *where* the only copy lives |
| habitat binding | SHA-256 commitment | collision resistance | the commitment sits inside the AAD, so it is enforced |
| freshness | monotone epoch over an HMAC chain | chain unforgeability | the counter gates decryption, not just logging |
| permanent destruction | key erasure (crypto-shredding) | — | a shredded era never returns, on either side of a merge |

The assumption each row inherits is the assumption the primitive already carries; Bubble adds no
new one. Where a row shows no assumption, the property is behavioural and is proved by a refusal in
the suite, not by mathematics.

---

## Residual risks — stated, not hidden

- **Key capture.** Everything rests on the operator key and passphrase. An attacker who
  reads process memory on the signing host, or obtains both factors, owns every bubble.
  Custody, file modes and shard sealing raise the cost; none make capture impossible.
- **The passphrase is one secret.** k-of-n sharing protects against a copied shard *set*,
  not against the passphrase leaking. Attested restore adds a second factor, but only when
  the caller passes a root and device directories.
- **No freshness by default.** Nothing rejects an old bubble replayed today. A consumer
  that needs freshness must impose its own floor on `epoch` / `issued_at`.
- **Copy is lossless.** A bubble is JSON and bytes. Copying it changes nothing. The security
  question is always who holds the key.
- **The ratchet does not expire material already captured.** It bounds *future* exposure.
- **Third-party ML-DSA.** Post-quantum hardness is inherited from the implementation. This
  project neither verifies nor reimplements it.
- **Rotating the signing key does not re-key the envelope.** A copied shard set stays
  attackable at the same offline cost until the envelope is re-sealed.
- **Reconstruction window.** Combining k shards puts the whole key in one process's memory
  for the signing window. Threshold *signing* would remove that; ML-DSA has no standardised
  scheme for it. Until then the window is the exposure.

## Language this project does not use

"quantum-proof", "unbreakable", "the bubble cannot be squashed", "harder to forge",
"k-of-n protects the key" (true only for a copied shard set, and only with the passphrase
risk attached). The claims register does not support any of them.

---

## Running it

Python 3.12 or later, and `cryptography`. Measured here with Python 3.12.16 and
`cryptography` 50.0.1; the ML-DSA `sigVer` mu KAT lane needs `cryptography` 49 or
later, and below that three cases per family are documented-unreachable rather
than passed.

```bash
pip install cryptography==50.0.1

PYTHONPATH=src python -m unittest discover -s tests -v      # 384 tests
python examples/four_testnet_demos.py                      # 22/22 demo checks
PYTHONPATH=src python src/bubble_conform.py                # 86/86 vectors
PYTHONPATH=src KAT_CAVP_DIR=kat/cavp python -m unittest tests.test_kat -v   # 7 KAT families
PYTHONPATH=src python mutation_harness.py                  # 12/13, M04 survives by design
PYTHONPATH=src python tools/gen_chain_table.py --check     # chain tables current
```

The optional ML-KEM encapDecap KAT lane uses liboqs when it is importable and
reports 45 documented-unreachable vectors when it is not; nothing else changes.

---

## Reading the evidence

Every figure from a run on this tree is read from a file in `evidence/`, not transcribed; the raw
logs are committed beside the scored JSON so a reader can check a number against the run
that produced it.

| file | what it records |
|---|---|
| `evidence/bench-sats-20261203.json` | SATS/1 primitive, handshake and envelope timings |
| `evidence/bench-bubble-20261203.json` | bubble seal/open, ratchet, AEAD throughput, scaling |
| `evidence/redteam-cleanroom-20261203.json` | all 32 attacks, each with its outcome and exception type |
| `evidence/redteam-controls-cleanroom-20261203.json` | the four mutation controls and whether each guard has teeth |
| `evidence/cleanroom-public-20261206.txt` | the current gate log: suite, conformance, KAT, mutation controls and the secret sweep on the chain-coverage tree |
| `evidence/cleanroom-public-20261204.txt` | the previous gate log, including both suite runs and the benchmark controls |
| `evidence/cleanroom-public-20261203.txt` | the gate log before that, retained as history |
| `evidence/bench-bubble-20261204.json` | the later bubble benchmark run |
| `evidence/secvalidate-public-20261204.txt` | the security stage log, scored from its own JSON |
| `evidence/secret-sweep-public-20261204.txt` | every sweep hit, with the planted-control result |
| `evidence/release-test-public-20261204.json` | the release checks, each with its own exit status |
| `evidence/secvalidate-public-20261203.txt` | the security stage log, scored from its own JSON |
| `evidence/secvalidate-clone-20261203.txt` | the same stage run with no environment variables set |
| `evidence/secret-sweep-public-20261203.txt` | every sweep hit, with the planted-control result |
| `evidence/release-test-public-20261203.json` | the release checks, each with its own exit status |
| `evidence/suite-stability-20261203.json` | the interleaved A/B measurements behind the flake disclosure |

Two things are deliberately recorded as failures rather than smoothed over:
`evidence/redteam-8021.json` is a run in the private source tree that did not
parse and is not cited as a pass (that file is not part of this edition), and
the timing flake is attributed by measurement, not assertion.

The commands that produced these artefacts are listed in
[`docs/SECURITY-VALIDATION.md`](docs/SECURITY-VALIDATION.md) and
[`docs/BENCHMARKS.md`](docs/BENCHMARKS.md). They run against the private source tree.

---

## Layout of this repository

| path | contents |
|---|---|
| `src/` | reference implementation and demo (**18 modules**: era_kdf, rng_policy, shred_intent, sign_binding, migration_window, suite_registry, suite_providers, canary, destroy_order, exposure_report, bubble_merge, bubble_conform, bubble_kat, falcon_agility, make_bubble_vectors, **chain_context**, **bubble_demo**, **bubble_version**) |
| `tests/` | test suite (**21 modules**, **384 tests**: test_era_kdf, test_rng_policy, test_shred_intent, test_sign_binding, test_migration_window, test_suite_registry, test_suite_providers, test_canary, test_destroy_order, test_exposure_report, test_bubble_merge, test_bubble_conform, test_kat, test_hybrid_sig, test_adversarial, test_compromise, test_sweeps, test_falcon_agility, test_grace_bounds, **test_chain_context**, **test_examples_four_testnets**) |
| `examples/` | `four_testnet_demos.py` — a thin wrapper around `src/bubble_demo.py`, so the documented path keeps working from a clone |
| `tools/` | `gen_chain_table.py` — renders the chain-coverage tables in this README and the interoperability doc from `chain_context` (`--check` fails when a document is stale) |
| `pyproject.toml` | package metadata: `algovoi-bubble` 0.3.0, dependency `cryptography>=50`, the `bubble-demo` console script |
| `.github/workflows/` | CI: suite, demo, conformance, KAT, mutation, secret scan, and the wheel built and run installed |
| `vectors/` | golden conformance vectors (bubble_vectors_v3.json — 86 vectors across 11 families) |
| `kat/` | NIST CAVP KAT cross-validation (bubble_kat.py + 8 vendored CAVP files in cavp/) |
| `docs/` | claims register, invariants, benchmarks, security validation, consolidated framework docs (charter, status, annexes, phase plans, system map) |
| `evidence/` | machine-readable results and the raw logs they were scored from |
| `media/` | the explainer video and its poster frame |
| `LICENSE` | the canonical Apache License 2.0 text |
| `NOTICE` | attribution notice, and the scope of this edition |

## Licence

**Apache License 2.0.** The canonical text is in [`LICENSE`](LICENSE) and the
attribution notice is in [`NOTICE`](NOTICE).

Copyright 2026 Chris Hopley <chris@algovoi.co.uk> (AlgoVoi, www.algovoi.co.uk).

**What this covers.** The documentation, evidence files, media, **reference implementation,
test suite, conformance vectors, and KAT fixtures** published in this repository
are licensed under Apache 2.0 and may be reused under its terms.

**Sandbox disclaimer.** The reference implementation is a sandbox reference model only.
No live wiring, no destructive capability granted. Stage 4 (live wiring) remains
owner-minted approval only (HOLD). All validation was performed in isolated sandbox
environments.

**What you can verify from this edition.** Every figure from a run on this tree is
attributable to a raw log committed under [`evidence/`](evidence/), and you can check that the
figure matches the log. **You CAN now re-run the suite, the harness and the gates
from this repository** — the code that produces them is published here.
Run `PYTHONPATH=src python -m unittest discover -s tests -v` to execute the test suite.
Run `python examples/four_testnet_demos.py` for the five-second four-testnet demo.
Run `PYTHONPATH=src python mutation_harness.py` for mutation testing.
Run `PYTHONPATH=src KAT_CAVP_DIR=kat/cavp python -m unittest tests.test_kat -v` for KAT cross-validation.

## Security

Report a suspected vulnerability through GitHub private vulnerability reporting
(Security tab, "Report a vulnerability"). [`SECURITY.md`](SECURITY.md) states
what is in scope for this sandbox and what it does not claim. Please do not open
a public issue for a security report.

## Support

Bubble is free and open, Apache-2.0. We need donations to support the ongoing
research and development. If the product is useful to you, please support us
on [GitHub Sponsors](https://github.com/sponsors/chopmob-cloud) or at
[www.algovoi.co.uk](https://www.algovoi.co.uk).
