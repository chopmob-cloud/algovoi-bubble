# BUBBLE CHARTER v0.2 — STAGE 0 ANNEX v2: CLAIM-TO-CHECK MAP (SUPERSEDES v1)

Authored by the orchestrator session (hermes, 192.168.5.162), 2026-12-05,
superseding bubble-stage0-annex.md (v1, written at Stage 0 before Stages 1-3
landed). Every observed verdict below cites a real transcript or a live
re-run recorded in the handover register (.171:/srv/handover/HANDOVER-REGISTER.md,
entries 30-44) or the parallel-lane evidence directories:
- 8020/8021: /srv/bubble-test/evidence/ (T1-r3, T2-r3, T34-r3, T5, T6, T7, T8, *-par, P6, *-a2)
- .171: /srv/weekend/evidence/S3-r3/, S3-par/ (P6-venv.txt, P6-host.txt, A2-venv.txt, A2-host-gate.txt)
- local: C:\Users\admin\AppData\Local\Temp\c1\_p6_tests.txt, _par_tests.txt, _par_conform.txt

Verdict vocabulary as v1: PASS = observed behaviour matches the claim under the
cited run; FAIL = contradiction; ABSENT = no check exists. FAIL/ABSENT rows
were the Stage 1 work list; this annex records what Stage 1-3 actually closed.

## PQC protection (P1-P6)

| # | Claim | Observed verdict (v2) | Evidence |
|---|---|---|---|
| P1 | Hybrid era keys bound to suite_id, era, habitat_digest, mlkem_ct_digest, purpose; ratchet has no inverse | **PASS** — era_kdf.py binds all five fields (MAX_FIELD_LEN, MAX_ERA=1024 fail-closed per D2); per-field flip tests; frozen golden literals in test_era_kdf.py | 136/136 local+8020+8021+.171-venv; corpus era_kdf family (8 cases); T1-r3/T1-par |
| P2 | Hybrid signatures with AND-verification and distinct context strings | **PASS (real hybrid, A2)** — sign_binding.py SignatureBundle requires BOTH halves; context "bubble-sig-v1\|suite_id\|era=N" with \Z-anchored suite token (no separator forgery); verify() fails closed. A2 upgrade (entry 44, 2026-12-05): the PQC half is now a GENUINE ML-DSA-65 key — new_pqc_key() (library CSPRNG; RuntimeError refusal when absent, I10) and pqc_key_from_seed() (Rule 3: seed->public-key bytes deterministic; ML-DSA signature bytes randomized and NEVER frozen — recomputed at replay through the real API). Cross-scheme replay fails closed in BOTH directions; hybrid_sig corpus family (11 cases). The structural Ed25519-both model is retained only for backward compatibility with the frozen v2 corpus. Real ML-DSA-65/ML-KEM-768 primitives are covered by the pqc_kat corpus family (6 cases) under the pinned toolchain | corpus sign_binding (10) + pqc_kat (6); T2-r3/T2-par 75/75 |
| P3 | Crypto-agility: registry, per-era negotiation, MEASURED ratchet cost | **PASS** — suite_registry.py register/adopt/shred/negotiate with ResurrectionRefused; T7 measured ratchet cost 5.024 s / 5.02 s < 15 s budget on BOTH guests (measured at run time, never assumed) | T7-r3, T7-par; corpus suite_registry (5) |
| P4 | Migration windows; deprecation only after conformance passes | **PASS (era-gated)** — migration_window.py: close() raises ConformanceRequired without conformance (no silent swaps, WindowNotClosed); after legal close the old algorithm raises OldAlgorithmRefused. Honest limit: modelled with era-based close, NOT calendar start/end dates | corpus migration_window (3); test_migration_window.py |
| P5 | Published golden vectors for ratchet, habitat binding, merge, shredding | **PASS** — bubble_vectors_v3.json (v2 lineage + A2 hybrid_sig): 86 frozen-literal cases across 11 families (era_kdf 8, sign_binding 10, shred_intent 15, destroy_order 6, exposure_report 8, canary 5, suite_registry 5, migration_window 3, bubble_merge 9, pqc_kat 6, hybrid_sig 11), reproducible across cryptography 50.0.1 AND 51.0.1 | T2-a2 86/86 on 8020+8021+.171-venv (v2 lineage: T2-r3/T2-par 75/75) |
| P6 | Keys only from OS CSPRNG via the library; RNG failure refuses rather than degrading; conformance includes a failed-RNG case | **PASS (added 2026-12-05, entry 41)** — rng_policy.py: generate() wraps the library generator; ANY Exception becomes RNGFailureRefused; no fallback, seed, time or pid path exists (API surface asserted: only RNGFailureRefused + generate). BaseException (Ctrl-C) passes through untouched. test_rng_policy.py: 6 tests incl. the mandated failed-RNG case | _p6_tests.txt (local 136/136); P6-venv.txt + P6-host.txt (.171, both rc=0); 8020/8021 136/136 |

## Self-destruct (S1-S6)

| # | Claim | Observed verdict (v2) | Evidence |
|---|---|---|---|
| S1 | Shredding is per-era key erasure; merge takes union; erasure PROVEN not asserted | **PASS** — canary.py prove_erasure refuses open-attempt-per-destroyed-era; merge union semantics in bubble_merge.py | corpus canary (5), bubble_merge (9) |
| S2 | Honest exposure: computed_at_chain_head, stale reports refused | **PASS** — exposure_report.py carries computed_at_chain_head and refuses stale reports | corpus exposure_report (8) |
| S3 | Retained-era store with rolling destroy window | **PASS (partial, v1 noted)** — unchanged this round; C1 evidence stands | C1 transcripts (.171 /srv/weekend/evidence/C1/) |
| S4 | Independent signed triggers; I9: two-signal quorum + 7-day cancellable grace + one-era cap | **PASS** — shred_intent.py: QUORUM_MIN_SIGNALS=2, GRACE_DAYS_DEFAULT=7 (MAX 365), max_eras_per_activation=1; D1 fix: signals presented without verifier_registry are REFUSED ("no verifier_registry configured"), _bound() rejects signature-less signals, ledger_id required and cross-checked; D1 negative control re-probed at acceptance (entry 40) | corpus shred_intent (15, incl. negative controls); test_shred_intent.py 20,076 B |
| S5 | Evidence outlives keys | **PASS by construction, untested** — flag stands (v1 unchanged): no automated destroy-envelope-then-read-back-transcripts check exists | convention + register chain |
| S6 | No undo; E2: store emptied FIRST, envelope second, logged receipts, INCOMPLETE on interruption | **PASS** — destroy_order.py execute_destroy(store, envelope, era, runner=cb): store-first ordering, receipts, INCOMPLETE state on interrupted shred | corpus destroy_order (6) |

## New invariants

| # | Claim | Observed verdict (v2) | Evidence |
|---|---|---|---|
| I9 | No automatic destructive trigger on a single signal | **PASS** — closed by the S4 row above | shred_intent corpus + tests |
| I10 | Conformance valid only under pinned toolchain; missing PQC primitives must report FAIL, never OK | **PASS** — .171 host cryptography 41.0.7 (no mlkem/mldsa): GATE FAIL rc=2, re-verified in the 5-lane parallel run; .171 venv 51.0.1 and 8020/8021 50.0.1: green | S3-r3/T3-host.txt, S3-par, T2-r3 |

## Status

Executable-check status after Stages 1-3 + entry 41: PASS 12 rows (P1-P6,
S1-S4, S6, I9, I10), PASS-by-construction-untested 1 (S5, flagged), honest
limits documented inline (P2 structural stand-in SUPERSEDED by the A2 real hybrid, entry 44; P4 era-gated not calendar).
Test surface: 149 unit tests + 86 frozen corpus vectors (A2, entry 44), green on three
toolchains (local Windows py3.14.7/crypto 50.0.1; 8020+8021 py3.12.3/crypto
50.0.1; .171 venv crypto 51.0.1) plus the .171 host I10 negative control.

Nothing in this annex authorises a live change. Live wiring remains Stage 4,
owner-minted approval only (see bubble-stage4-decision-brief.md).