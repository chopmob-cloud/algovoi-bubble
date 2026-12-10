# Bubble Threat Model

Public edition annex. This document states the adversary model, what is
explicitly out of scope, and the attack-to-guard map. Every guard names the
test or mutation that fails when the guard is removed. Nothing here is a
claim of unconditional security; each row is a refusal proven to fail closed.

## 1. Adversary model

The framework is specified against these adversaries:

- An adversary who stores ciphertext now and decrypts later.
- A network adversary who can replay, drop, and reorder messages.
- Device theft that carries the device's keys with it.
- Operator compromise of one shard below the threshold.
- A future cryptographically relevant quantum computer that breaks classical
  primitives but not ML-KEM-768 or ML-DSA-65 at their stated categories.

## 2. Non-goals

Explicitly not covered, and not claimed:

- A compromised endpoint where the plaintext already exists.
- An adversary holding k of n shards plus the passphrase (that is the owner).
- A weak or compromised random number generator.
- Supply-chain compromise of the crypto library.
- Any claim that the ratchet makes traffic analysis harder.

## 3. Attack-to-guard map

| Attack | Guard (module) | Proof |
|---|---|---|
| Cross-chain replay: open a chain-A seal on chain-B | habitat digest binding (chain_context, era_kdf) | 13340/13340 foreign opens refused; `tests/test_chain_context.py` |
| Era rollback: open era-n material with an era-n-1 key | ratchet with no exported inverse | control `ratchet_no_inverse` fired; `evidence/bench-era-vs-key-20261208.json` |
| Wrong-era open | era key binding | 116/116 wrong-era refusals; same evidence |
| Resurrect a destroyed era | destroy_order with no restore API | `restore_api_present=false`, `open_after_destroy_refused=true`; mutations DES01, DES02 |
| Silent algorithm swap | migration window requires conformance before close | mutation MW01; `tests/test_migration_window.py` |
| Forge one half of a hybrid signature | AND verification of both halves | mutation SIGN01; `tests/test_sign_binding.py` |
| Separator forgery in the context string | `\Z`-anchored suite token | `tests/test_sign_binding.py` |
| RNG failure producing a weak key | fail-closed refusal, no fallback | mutation RNG01; failed-RNG case in `tests/test_rng_policy.py` |
| Fuse unrelated bubbles | proven key relationship required | mutation MERGE01; `tests/test_bubble_merge.py` |
| Merge resurrecting a destroyed era | destruction wins on either side | `tests/test_bubble_merge.py`; corpus family bubble_merge (9) |
| Exposure number typed instead of derived | report regenerated from inputs only | mutation EXPOSURE01; `tests/test_exposure_report.py` |
| Stale or misbound SCITT receipt index | index and tree-size binding, signature over the recomputed peak | mutation SCITT06; `tests/test_scitt_binding.py` |
| Wrong COSE_Sign1 context (non-interoperable signatures) | literal "Signature1" pinned | `SigStructureContext` in `tests/test_scitt_binding.py` |
| Host lacking a primitive degrading silently | I10 refusal, never a skip | `test_i10_deterministic_injected_toolchain`, `test_i10_hybrid_kem_removed` |
| Seed silently ignored on a keyless suite | Rule 3 refusal in `_make_keys` | mutation SUITE01; `tests/test_suite_providers.py` |
| Unknown statement kind, field, or verdict | schema guards | mutations SCITT01, SCITT02, SCITT05 |
| Habitat provenance confusion | binding-kind registry, never a comment | mutations CHAINCTX01, CHAINCTX02; `tests/test_chain_context.py` |
| Out-of-range chain_id degrades to a raw OverflowError | EIP-155 u64 bound check raises a clean refusal | mutation CHAINCTX03; `tests/test_chain_context.py` (red team RT-1, 2026-12-06) |
| Malformed era input (negative, over ceiling, empty digest) | `_check_era` and `derive_era_key` guards refuse with ValueError | mutations EK01, EK03, EK05, EK06; `tests/test_era_kdf.py` |
| Destruction fired by a single signal | quorum of distinct registered verifier keys | mutations M01-M13; `tests/test_shred_intent.py` |

## 4. Empirical validation

The guards above are not asserted; they are exercised:

- 32 attacks blocked, 0 landed, honest positive controls 6/6, mutation
  controls 4/4 (`docs/SECURITY-VALIDATION.md`).
- 42 single-point mutants across 15 modules, each killed by a named test:
  42/42 on a liboqs host, 41 killed + 1 unproven in the clean room and CI
  (FALCON01 needs liboqs; its covering test early-returns on the refusal
  path, so it is classified unproven, never a pass). The PKI layer adds
  25 mutants (25/25 killed) via `tools/pki_mutation_check.py`.
- Conformance vectors 86/86, 11 families; NIST CAVP KAT 7 families; suite
  533 passed, 50 subtests.

The boundary stands: no live wiring, Stage 4 issuance HOLD, Apache-2.0. The
sealing, envelope, custody, rotation, and pack modules are private and their
threat model is not published here.
