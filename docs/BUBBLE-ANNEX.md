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
| S3 | Exposure report counts retained eras; legacy derivation still lets a retained seed or an earlier key derive later eras, so no one-era bound exists for those keys; `EpochStore.create()` keys are random and independent | PASS | `tests/test_exposure_report.py`; corpus family exposure_report (8) |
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

Profile note: X448 + ML-KEM-768 is a separate research/agility profile. It is not
the X25519MLKEM768 hybrid TLS codepoint and Bubble makes no interoperability
claim against that codepoint. `secp256k1/ECDSA` appears in the chain-specific
classical suites `bubble-evm-classical-v1` and `bubble-btc-classical-v1`; it is
not a PQ-authoritative signing path.

| # | Claim | Verdict | Evidence |
|---|---|---|---|
| X1 | X448 key agreement matches RFC 7748 section 5.2 scalar-multiplication vectors and the section 6.2 Curve448 Diffie-Hellman vector; malformed and small-order peer keys are refused, and released-buffer/surrogate-suite inputs raise the named error | PASS | `tests/test_x448_agility.py`; mutations X44801-X44807 |
| X2 | The hybrid combiner binds the X448 secret, the ML-KEM-768 secret, the transcript and the suite label under HKDF-SHA256 with length-prefixed inputs | PASS | `tests/test_x448_agility.py` (`HybridCombinerTests`, frozen vector `5d619df1...`) |
| S1 | Any threshold shards reconstruct; fewer than threshold, duplicate x, x=0 and inconsistent shards are refused; commitments refuse tampered or shifted shards | PASS | `tests/test_shamir_split.py`; mutations SHAMIR01-SHAMIR06 |

## ERA threshold custody and Perishable Habitat Quorum (v0.9.0, hardened in v0.9.1 and v1.0.0)

| # | Claim | Verdict | Evidence |
|---|---|---|---|
| T1 | Threshold root splits reconstruct from any k distinct shares; the root commitment binds version, k, n and seed; below-threshold, duplicate-x, tampered-shard, malformed-metadata and cross-split inputs are refused | PASS | `tests/test_era_custody.py`; mutations EC1-EC7 |
| T2 | `RootCustody` opens legacy data through the existing ERA path (sealing refuses since the 2026-12-22 update), wipes its internal buffer on normal and exception exit as a best-effort measure, and refuses use after exit, re-entry, nesting or a failed enter | PASS | `tests/test_era_custody.py`; best-effort wipe boundary stated in `docs/ERA-THRESHOLD-CUSTODY.md` |
| Q1 | Quorum breaths are hybrid ML-DSA-65 + Ed25519, strict 13-field objects, bound to suite, era, habitat, chain epoch, expiry, purpose, custody domain, lineage and counter; ML-DSA absence fails closed; exact key roles are pinned | PASS | `tests/test_era_quorum.py`; mutations EQ1-EQ5, EQ12, EQ14, EQ15, EQ17, EQ19-EQ22, EQ27 |
| Q2 | The atomic-snapshot fsync'd journal reloads counters and epoch metadata under an OS lock, fails closed on torn reads or write errors, refuses counter replay and epoch rollback against a non-rollback adversary, chains v2 records with HMAC-SHA256 requiring a caller-supplied `mac_key`, refuses wrong keys, tampering, splicing and legacy downgrade, requires an explicit `legacy_checkpoint` for legacy migration, drops non-JSON torn tails and refuses a JSON tail unless explicitly accepted, and refuses malformed complete-looking records or recovery without a v2 record | PASS | `tests/test_era_quorum.py`; mutations EQ6, EQ7, EQ16, EQ18, EQ23, EQ24, EQ31-EQ34 |
| Q3 | Membership drift requires a live quorum, is effective only at the next era, binds the current era and the new entry, and enforces unique IDs, domains, lineages and key material plus the removal floor | PASS | `tests/test_era_quorum.py`; mutations EQ8-EQ10, EQ13, EQ19, EQ20 |
| Q4 | `evaluate_with_quorum` preserves I9, bounds the intent/cancellation batches at 32 and 64 respectively, re-binds the actual accepted winner using `shred_intent._parse`, runtime cross-checks the winner against the I9 activation-cap record, requires live breaths covering every signal identity and never consumes counters on a validation refusal | PASS | `tests/test_era_quorum.py`; mutations EQ10, EQ11, EQ21, EQ25, EQ30; `src/shred_intent.py` unchanged |
| Q5 | Oversized (count or encoded bytes), duplicate, unregistered and below-threshold quorum requests are refused before hybrid signature verification; the concurrency test runs on POSIX and Windows | PASS | `tests/test_era_quorum.py`; mutations EQ26, EQ28, EQ29; CI Windows quorum job |

### Journal and I9 limits

The journal is logically append-only by convention (records are added, but
written via atomic snapshot replacement, not in-place append). v2 records carry
an HMAC-SHA256 chain with a caller-supplied software `mac_key`; a writer
without the key cannot alter a record, but a key holder can forge a chain and
delete-and-rollback to an earlier valid prefix still needs an external
checkpoint or protected storage. Legacy v1 records are refused unless
`allow_legacy=True` and a matching external `legacy_checkpoint` are supplied;
recovery requires at least one authenticated v2 record. Atomic snapshot appends prevent a torn live journal from
a failed write; `recover_torn_tail(expected_counters={...},
expected_chain_epoch=..., expected_now_epoch=...)` drops a non-JSON trailing fragment and
refuses a missing journal, a mismatched checkpoint, or a JSON tail unless the operator explicitly accepts it with
matching checkpoint values and explicit tail epoch fields. It cannot
restore deleted records or repair a malformed complete line. `apply_drift`
consumes the journal before returning the new registry, and the caller must
durably persist that registry; a crash between the two fails closed with burned
counters. The I9 winner-selection key is mirrored from `shred_intent.py`, pinned
by a tie-break test, and cross-checked at runtime against the I9 activation-cap
record; a future change to selection or reason wording makes the overlay refuse
closed. First-use caller-clock trust, per-path single use and bounded
hybrid-verification CPU cost remain disclosed availability and deployment
limits.

## Mutation coverage

67 single-point mutants across 19 modules, each a unique anchor killed by a
named test. The clean-room gate image builds liboqs 0.17.0 from source with
liboqs-python 0.17.0, so the Falcon mutant is exercised: all 67 are killed
(`evidence/cleanroom-v1.0.0-20261222-r12.txt`). GitHub CI runs without liboqs
and still reports the Falcon mutant UNPROVEN (liboqs absent, its covering test
early-returns on the refusal path), never counted as killed or as a pass; the
MW02 constructor mutant and the X448/SHAMIR mutants are killed. The operational
core adds 81 mutants in `tools/private_core_mutation_check.py`, 81/81 killed in
the v0.5.0 release clean room (`evidence/cleanroom-v0.5.0-20261217.txt`). The
v0.9.0 overlay adds 7 era-custody mutants and 22 era-quorum mutants, all killed
in the v0.9.0 clean room (`evidence/cleanroom-v0.9.0-20261218.txt`); v0.9.1
extends the era-quorum battery to 34 mutants, all killed (v1.0.0). The in-place
v1.0.0 update extends the private-core battery to 84 mutants; P84-P86 cover the
EpochStore index reloads for put, get and eras, all 84 killed
(`evidence/cleanroom-v1.0.0-20261219-r4.txt`).

`mutation_harness.py` reports three mutually exclusive verdicts: KILLED,
SURVIVED, UNPROVEN. The harness mutates in place and restores byte-identically.
