# BUBBLE — NEXT PHASE PLAN (v1, 2026-12-05)

State at planning time: Stages 0-3 complete. Sandbox validated on three
toolchains (136 unit tests, 75 frozen vectors) plus the .171 host I10
negative control. Register entries 40-42 (heads 0ed095e6 -> 3a010823 ->
ad63b543). Stage 4 (live wiring) is owner-minted approval only.

## Phase A — sandbox deepening (executable now, no owner approval needed)

A1. S5 evidence-survival automation check.
    Today S5 is "PASS by construction, untested": no automated check destroys
    an envelope store and reads back its transcripts. Add test_evidence_survival.py:
    destroy the envelope store, then assert transcripts/register remain readable
    and digests still verify. Closes the last untested flag.
    Acceptance: new module green on all three toolchains; register entry.

A2. P2 real hybrid upgrade (biggest value item).
    SignatureBundle currently uses Ed25519 as a stand-in for BOTH halves;
    the honest limit is documented in annex v2. Upgrade to a real hybrid:
    ML-DSA-65 (pqc half) + Ed25519 (classical half), native in cryptography
    50.0.1/51.0.1 (the pqc_kat family already proves the primitives import).
    Frozen vectors per Rule 3: ML-DSA is randomized, so freeze seed->pubkey
    bytes and verdicts only, never signature bytes.
    Acceptance: hybrid signature family >= 6 corpus cases; 136+ tests green
    on three toolchains; I10 host gate still FAILs rc=2 without PQC.

A3. Deterministic adversarial fuzz pass.
    Seeded pseudo-random generators (fixed seeds, reproducible runs) against
    shred_intent.evaluate, era_kdf field flips, and the migration-window
    state machine. Assertion = fail-closed invariants: every adversarial
    input is refused or accepted exactly per spec, never crashes, never
    silently passes.
    Acceptance: fuzz module with seed log in the transcript; zero unexpected
    verdicts; register entry.

A4. Soak / reproducibility (RUNNING now, this turn).
    25x full battery (unittest discover + conform) per guest, 8020 and 8021,
    with health re-check after. Catches flakiness, non-determinism, timing
    drift. Acceptance: 25/25 pass on both guests; T7 timing variance within
    +/-20% of 5.02 s.

Order: A4 (running) -> A2 -> A1 -> A3.

## Phase B — Stage 4 preparation (documents now; execution owner-gated)

B1. Per-strand execution plans with acceptance criteria:
    (i) nightly refresh strand, (ii) pack encryption, (iii) estate-service
    adoption under migration-window rules.
B2. Exact approval-manifest shape for control-plane issuance (HMAC-signed,
    operator-key lane). Chat text does NOT issue it (charter S8).
B3. Per-strand rollback plans; operator access never locked out (standing
    owner rule).

## Phase C — publication (owner decision, never ours)

C1. Package assembly: charter v0.2 + invariants + annex v2 + golden vectors
    + conformance runner + measured bounds (T7: 5.02 s < 15 s) + threat
    model annex.
C2. Owner picks venue and timing. Nothing publishes without owner decision.

## Phase D — Stage 4 live wiring (owner-minted; NOT started)

D1 nightly refresh strand -> D2 pack encryption -> D3 estate-service
adoption, each individually revertible. Short-burst load rules on
8020/8021 (they co-host the production embedding LB pair 10.10.10.251/.252);
T8 health re-check after every batch. Destructive paths (shred/destroy)
stay sandbox-only absent a separate explicit owner approval.

## Recommendation

Execute Phase A now (A4 already running; then A2, A1, A3). Phase B
documents proceed in parallel since they are paper only. Phases C and D
wait on the owner. No estate changes beyond test load; sandbox-only
throughout; Christine not involved, permissions remain removed.