# Bubble Charter: Claim-to-Check Map

Public edition annex. Every verdict cites a test file committed in this
repository and the figure measured on this published implementation. The
verdict vocabulary: PASS means the observed behaviour matches the claim under
the cited test; ABSENT means no check exists. A row with no check is the work
list, not a pass.

## Post-quantum protection

| # | Claim | Verdict | Evidence |
|---|---|---|---|
| P1 | Era keys bound to suite id, era, habitat digest, ML-KEM ciphertext digest, and purpose; the ratchet has no inverse | PASS | `tests/test_era_kdf.py`; corpus family era_kdf (8 cases) |
| P2 | Hybrid signatures with AND verification and distinct context strings; verify fails closed | PASS | `tests/test_sign_binding.py`; corpus families sign_binding (10) and hybrid_sig (11); mutation SIGN01 |
| P3 | Crypto-agility: registry, per-era negotiation, measured ratchet cost | PASS | `tests/test_suite_registry.py`; ratchet 3.239 us in `evidence/bench-era-vs-key-20261208.json` |
| P4 | Migration windows; deprecation only after conformance passes | PASS | `tests/test_migration_window.py`; corpus family migration_window (3) |
| P5 | Published golden vectors for ratchet, binding, merge, shredding | PASS | `vectors/bubble_vectors_v3.json`, 86 frozen-literal cases across 11 families; 86/86 in `tests/test_bubble_conform.py` |
| P6 | Keys only from the library CSPRNG; RNG failure refuses rather than degrading | PASS | `tests/test_rng_policy.py`, including the mandated failed-RNG case |

## Shredding and destruction

| # | Claim | Verdict | Evidence |
|---|---|---|---|
| S1 | Intent shredding reaches a quorum verdict and never silently degrades | PASS | `tests/test_shred_intent.py`; corpus family shred_intent (15) |
| S2 | Destroy order is fixed: store before envelope, never the reverse | PASS | `tests/test_destroy_order.py`; mutation DES01 |
| S3 | Exposure report counts retained eras; a retained seed or earlier key still derives later eras, so there is no one-era bound | PASS | `tests/test_exposure_report.py`; corpus family exposure_report (8) |
| S4 | Canary signals fire on drift and do not fire on a clean state | PASS | `tests/test_canary.py`; corpus family canary (5) |
| S5 | Fusion never extends a lifetime; destruction wins; refused merges write nothing | PASS | `tests/test_bubble_merge.py`; corpus family bubble_merge (9); mutations MERGE01, MERGE02 |

## SCITT binding

| # | Claim | Verdict | Evidence |
|---|---|---|---|
| C1 | Statement schema rejects unknown kinds, fields, and out-of-vocabulary verdicts | PASS | `tests/test_scitt_binding.py`; mutations SCITT01, SCITT02, SCITT05 |
| C2 | Habitat digest, era bound, and bind outcome are enforced | PASS | `tests/test_scitt_binding.py`; mutations SCITT03, SCITT04, SCITT07 |
| C3 | Receipt verification dispatches on shape and refuses a stale or misbound index | PASS | `tests/test_scitt_binding.py`; mutation SCITT06 |
| C4 | The COSE_Sign1 signature structure uses the RFC 9052 context, not the Sign context | PASS | `tests/test_scitt_binding.py` SigStructureContext pins the literal "Signature1" |

## Chain binding

| # | Claim | Verdict | Evidence |
|---|---|---|---|
| H1 | Era keys bind to a chain habitat digest; a key for chain A is refused on chain B | PASS | `tests/test_chain_context.py`; 13340/13340 foreign opens refused in `evidence/bench-era-vs-key-20261208.json` |
| H2 | Habitat provenance is recorded as a binding kind, never a comment | PASS | `tests/test_chain_context.py`, provenance registry |
| H3 | The full habitat set is pinned by a single aggregate freeze digest | PASS | `tests/test_chain_context.py`, TestHabitatFreeze |

## X448 and Shamir threshold split

| # | Claim | Verdict | Evidence |
|---|---|---|---|
| X1 | X448 key agreement matches RFC 7748 section 5.2 scalar-multiplication vectors and the section 6.2 Curve448 Diffie-Hellman vector; malformed and small-order peer keys are refused, and released-buffer/surrogate-suite inputs raise the named error | PASS | `tests/test_x448_agility.py`; mutations X44801-X44807 |
| X2 | The hybrid combiner binds the X448 secret, the ML-KEM-768 secret, the transcript and the suite label under HKDF-SHA256 with length-prefixed inputs | PASS | `tests/test_x448_agility.py` (`HybridCombinerTests`, frozen vector `5d619df1...`) |
| S1 | Any threshold shards reconstruct; fewer than threshold, duplicate x, x=0 and inconsistent shards are refused; commitments refuse tampered or shifted shards | PASS | `tests/test_shamir_split.py`; mutations SHAMIR01-SHAMIR06 |

## Mutation coverage

63 single-point mutants across 19 modules, each a unique anchor killed by a
named test. The clean-room gate image builds liboqs 0.17.0 from source with
liboqs-python 0.17.0, so the Falcon mutant is exercised: all 63 are killed
(`evidence/cleanroom-v0.8.3-20261218.txt`). GitHub CI runs without liboqs
and still reports the Falcon mutant UNPROVEN (liboqs absent, its covering test
early-returns on the refusal path), never counted as killed or as a pass; the
MW02 constructor mutant and the X448/SHAMIR mutants are killed. The operational
core adds 81 mutants in `tools/private_core_mutation_check.py`, 81/81 killed in
the v0.5.0 release clean room (`evidence/cleanroom-v0.5.0-20261217.txt`).

`mutation_harness.py` reports three mutually exclusive verdicts: KILLED,
SURVIVED, UNPROVEN. The harness mutates in place and restores byte-identically.
