# BUBBLE CHARTER v0.2 — STAGE 0 ANNEX (v1, superseded by v2)

Authored by the orchestrator session (hermes, 192.168.5.162), 2026-12-05.
Written at Stage 0 before Stages 1-3 landed. Superseded by
bubble-stage0-annex-v2.md which records the actual observed verdicts after
Stages 1-3 completion.

This v1 remains for the record as the pre-work claim-to-check map. Every row
below was a FAIL or ABSENT at Stage 0; the v2 annex records what Stages 1-3
actually closed.

## PQC protection (P1-P6)

| # | Claim | Stage 0 verdict | Planned check |
|---|---|---|---|
| P1 | Hybrid era keys bound to suite_id, era, habitat_digest, mlkem_ct_digest, purpose; ratchet has no inverse | ABSENT | era_kdf KAT vectors + per-field flip test |
| P2 | Hybrid signatures with AND-verification and distinct context strings | FAIL (structural stand-in) | A2 upgrade: real ML-DSA-65 + Ed25519 |
| P3 | Crypto-agility: registry, per-era negotiation, MEASURED ratchet cost | ABSENT | T7 measured cost; suite_registry negative controls |
| P4 | Migration windows; deprecation only after conformance passes | ABSENT | migration_window era-gated close tests |
| P5 | Published golden vectors for ratchet, habitat binding, merge, shredding | ABSENT | bubble_vectors_v3.json 86 cases across 11 families |
| P6 | Keys only from OS CSPRNG via the library; RNG failure refuses rather than degrading; conformance includes a failed-RNG case | ABSENT | rng_policy.py + test_rng_policy.py (entry 41) |

## Self-destruct (S1-S6)

| # | Claim | Stage 0 verdict | Planned check |
|---|---|---|---|
| S1 | Shredding is per-era key erasure; merge takes union; erasure PROVEN not asserted | ABSENT | canary prove_erasure + merge union semantics |
| S2 | Honest exposure: computed_at_chain_head, stale reports refused | ABSENT | exposure_report computed_at_chain_head + stale refusal |
| S3 | Retained-era store with rolling destroy window | FAIL (partial) | C1 evidence — retained-era store design |
| S4 | Independent signed triggers; two-signal quorum + 7-day cancellable grace + one-era cap | ABSENT | shred_intent QUORUM_MIN_SIGNALS=2, GRACE_DAYS_DEFAULT=7, max_eras_per_activation=1 |
| S5 | Evidence outlives keys | ABSENT (by construction) | destroy-envelope-then-read-back-transcripts check |
| S6 | No undo; store emptied FIRST, envelope second, logged receipts, INCOMPLETE on interruption | ABSENT | destroy_order execute_destroy ordering + INCOMPLETE state |

## New invariants

| # | Claim | Stage 0 verdict | Planned check |
|---|---|---|---|
| I9 | No automatic destructive trigger on a single signal | ABSENT | shred_intent two-signal quorum |
| I10 | Conformance valid only under pinned toolchain; missing PQC primitives must report FAIL, never OK | ABSENT | .171 host cryptography 41.0.7 I10 gate FAIL rc=2 |

## Status

Stage 0 claim-to-check map: all rows FAIL or ABSENT. These were the Stage 1-3
work list. See bubble-stage0-annex-v2.md for actual observed verdicts after
completion.