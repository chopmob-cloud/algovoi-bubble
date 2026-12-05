# Bubble — Adversarial Validation & Maturity Benchmark Plan (v0.1)

Status: B1 EXECUTED 2026-12-05 (register entry 45, head 24b2eb23e822…). B2 EXECUTED 2026-12-05 (register entry 46, head 95035fb2aa75…). B3–B4 remain planning. Sandbox reference models only; no live wiring; no destructive
capability. Stage 4 remains owner-gated (HOLD recommendation unchanged).
Author: hermes-orchestrator, 2026-12-05. Companion to bubble-next-phase-plan.md
(Phase A items A1–A4 remain; this plan deepens validation beyond them).

## 0. What "NSA/GCHQ level" means here — and the honest ceiling

At that level, testing means: independent adversarial effort whose job is to
BREAK the system; external known-answer cross-validation (not self-generated
literals alone); fault injection at the OS level; evidence-chain discipline;
and documented limits.

The ceiling a pure-Python sandbox reference implementation can NEVER cross,
and must never claim: FIPS 140-3 / CAVP certification, side-channel or
timing-attack resistance, hardware root of trust, formally proved code.
Every scorecard produced from this plan must carry an explicit
OUT-OF-SCOPE-BY-CONSTRUCTION row for those. Claiming them would be the one
thing that drops the benchmark below agency standard.

## 1. Test classes

- **TA — External KAT cross-validation.** Ingest official NIST CAVP KAT files
  for ML-DSA-65 and ML-KEM-768 (offline copies; no internet in test lanes) and
  run our binding/KDF layer over them. Current frozen literals are
  self-generated (Rule 3): cross-version reproducible, but NOT externally
  correct. This is the single biggest standing gap.
- **TB — Adversarial corpus expansion.** Attacker-crafted conformance cases,
  each of which must FAIL CLOSED with a specific refusal string: registry
  poisoning; replayed old-negotiation messages; era freeze/rollback; quorum
  spoofing (same verifier signing twice — independence check); signals replayed
  across ledgers; truncated/corrupted signature bytes; corpus file hash
  mismatch. Added as new corpus families with frozen seeds/verdicts (Rule 3).
- **TC — OS-level fault injection.** LD_PRELOAD CSPRNG-failure harness on
  8020/8021 (upgrades P6 from monkeypatch to real injection); partial-write
  crash during shred (destroy_order atomicity); clock skew; duplicate message
  delivery; and automation of the I10 mldsa-absent negative control as a
  permanent lane (currently a manual .171 host run).
- **TD — Deterministic adversarial fuzz (Phase A3).** Seeded PRNG mutation of
  every corpus input. Invariants: never crash without a refusal, never degrade
  silently, byte-identical replay of frozen verdicts.
- **TE — Exhaustive bounded sweeps.** era 0..1024 KDF binding matrix
  (field-flip × era), grace_days 0..365 boundaries, MAX_FIELD_LEN boundaries.
  Runtime budget measured at run time per I6 (15 s), never assumed.
- **TF — Hybrid compromise matrix.** Classical-half-only compromise, PQC-half-
  only compromise, both compromised (shred order must still execute),
  mid-protocol key substitution, AND-bypass via type confusion. Each must
  produce the documented fail-closed behaviour, not a pass.
- **TG — Evidence-chain audit.** handover-verify.py re-run after every append
  (current: 46 entries verified, head 95035fb2aa75…); Rule 8 transcript hash
  discipline; fresh transcript namespace per phase so certified evidence stays
  valid.
- **TH — Independent review.** A second external reviewer pass whose mandate is
  to break, not confirm (Christine round or owner-minted reviewer; her
  permissions stay removed until the owner decides otherwise), plus the
  owner spot-check protocol used for entry 40.

## 2. Benchmark rubric — 0–4 per dimension, evidence-cited

Scores move ONLY on new evidence; every score cites transcript hashes.

| Dim | Question | Baseline | Evidence |
|---|---|---|---|
| D1 Primitive correctness vs EXTERNAL vectors | 3/4 | official NIST CAVP KAT ingested (usnistgov/ACVP-Server @ c719d09b, frozen offline) and reproduced: keyGen pk 25/25, ML-KEM ek 25/25, sigVer pure/mu 15/15 across 3 toolchains; sk/dk/encapDecap/sigVer-preHash machine-checked unreachable | entry 45; B1-*/T*-adv transcripts |
| D2 Hybrid composition soundness | 4/4 | genuine ML-DSA-65 AND-enforcement; cross-scheme replay impossible both directions; tamper detected | entry 44 (A2), T2-a2 86/86 ×3 surfaces |
| D3 Key lifecycle | 4/4 | CSPRNG-only + refuse-on-failure + resurrection refusal; OS-level LD_PRELOAD injection automated on 8020/8021/.171-venv; mode-1 Rust-getrandom bypass + mode-2 PanicException documented and pinned by test | entry 46; T-TC-csprng.txt ×3 surfaces |
| D4 Migration agility | 3/4 | measured ratchet cost 5.0217/5.0193 s < 15 s; era-gated close; calendar-time limit documented | T7-a2 both guests |
| D5 Adversarial resilience | 4/4 | 57-case adversarial corpus with automated negative AND positive controls; TD deterministic fuzz built: 250 hostile calls ×5 surfaces, 0 violations, identical frozen-seed digests, mutant runtime+shape controls detected | entry 46; T-TD-fuzz.txt ×4 surfaces + local freeze |
| D6 Evidence integrity | 4/4 | 46-entry hash chain verified; 3 toolchains + live negative control; fresh namespaces | handover-verify OK, head 95035fb2aa75… |
| D7 Independent review | 2/4 | one external review cycle (D1–D5) + owner spot-check; single reviewer, not independent teams | entry 40; _extreview_rereview_answer.md |
| D8 Operational readiness posture | 3/4 | Stage 4 HOLD documented; no live wiring; decision brief exists | bubble-stage4-decision-brief.md |

**Standing: 26/32 after B2 (baseline was 22/32; B1 +2, B2 +2).** OUT-OF-SCOPE-BY-CONSTRUCTION (never scored, never
claimed): certification, side channels, hardware trust, formal proof.

## 3. Phasing

- **B1** (executable now, sandbox-only): TA external KAT ingestion + TB
  adversarial corpus. No estate changes beyond file deploys.
- **B2**: TC fault-injection automation + TD fuzz (this absorbs Phase A3).
- **B3**: TE exhaustive sweeps + TF compromise matrix.
- **B4**: TH independent review + full scorecard re-score.

Each phase ends with: parity audit 8020/8021, .171 venv green + host I10 gate
FAIL rc=2, register entry, scorecard re-score. Parallelism across lanes per
skill:bubble-parallel-lanes; short-burst load only (8020/8021 co-host the
production embedding LB pair).

## 4. What moves the numbers — owner inputs needed

1. **TA**: DONE with disclosed deviation — files were sourced once from the
   official NIST usnistgov/ACVP-Server GitHub repo (commit c719d09b…) and frozen
   as offline fixtures; test lanes make no network calls at runtime. Owner may
   still substitute their own offline copies; hashes are recorded in entry 45.
2. **TC**: nothing — LD_PRELOAD harness is buildable in-sandbox.
3. **TH**: owner decision on the second reviewer (Christine remains
   permission-removed until then).
4. **Stage 4**: unchanged — HOLD, owner-minted approval only.