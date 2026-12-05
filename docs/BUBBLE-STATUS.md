# Bubble — Current Build / Hardening / Benchmark / Validation Status

Authoritative single-page status for the Bubble framework (sandbox reference models only;
no live wiring; no destructive capability granted). Compiled 2026-12-05 from LIVE hash
collections taken the same day from VM 8020, VM 8021 and host .171 (all outputs re-read,
nothing quoted from memory). Companion to: bubble-nsa-grade-testing-plan.md (rubric +
phasing), bubble-framework-charter-v0.2.md (invariants), bubble-stage4-decision-brief.md
(HOLD), bubble-next-phase-plan.md.

Register state at compilation: **46 chained entries verified, head
`95035fb2aa752aed7dd1482041457fdb0349505108af5a601e58670ab183c16f`**
(`handover-verify.py` → "OK: 46 chained entries verified; pre-chain portion matches genesis").

---

## 1. Build / edition lineage

| Layer | Editions | Current |
|---|---|---|
| Charter | v0.1 → v0.2 | v0.2 (invariants I1–I10; honest-ceiling rule) |
| Conformance corpus | v0 → v1 (103→121 after Stage-3 fixes) → v2 (75) → v3 | **v3 = 86 vectors** (v2's 75 + 11 `hybrid_sig`); raw sha `469f98e7…`, canonical `db1b5352…` |
| Test suite | 11 modules / 149 tests (A2) → 13 modules / 218 tests (B1) | **15 modules** after B2 (+`test_tc_csprng.py` 5 tests, +`test_fuzz.py` 6 tests) |
| Hybrid signature | classical stand-in → real hybrid (A2) | **ML-DSA-65 AND Ed25519** in `sign_binding.py`, backward-compatible; I10 refuses (FAIL rc=2) on toolchains without PQC |
| Register | entries 30–46 | 46 entries, hash-chained, verified after every append |

Key register heads (chain of custody): 40 `0ed095e65c3b` (external review D1–D5, owner PASS ACCEPTED) ·
41 `3a0108232549` (P6/E11 CSPRNG conformance) · 42 `ad63b543a446…` (whole-codebase validation) ·
43 `767ff40b23af25c8…` (25× soak) · 44 `9dfedf2a0487…` (A2 real hybrid) · 45 `24b2eb23e822…` (B1 KAT+adversarial) ·
46 `95035fb2aa75…` (B2 TC+TD).

## 2. Hardening history (what each entry changed)

- **Entry 40** — external review cycle D1–D5, owner spot-check then PASS ACCEPTED.
  D1: verifier-key binding enforced (`_bound()` + registry refusal string,
  `"no verifier_registry configured"` kept compatible with `test_shred_intent.py`).
  D2: `MAX_ERA = 1024` with bool/type/value guards in `era_kdf`.
- **Entry 41 (P6/E11)** — `rng_policy.py` + `test_rng_policy.py`: CSPRNG-only key
  generation, refuse-on-failure, resurrection refusal; shredded suites permanently
  un-adoptable.
- **Entry 42** — whole-codebase validation on 8020/8021: ratchet cost measured at run
  time ≈5.02 s vs 15 s charter budget (never assumed); T8 embedding-LB health 200/200
  after batch; chaos T5/T6 rc=0.
- **Entry 43** — 25× soak: 25/25 on both guests (43,952 / 44,902 ms); next-phase plan
  written (Phase A items A1–A4).
- **Entry 44 (A2)** — real hybrid: ML-DSA-65 AND Ed25519 enforcement in
  `sign_binding.py`; cross-scheme replay impossible both directions; `hybrid_sig`
  corpus family (11 vectors); I10 gate demonstrated live on .171 host (cryptography
  41.0.7, no PQC) → FAIL rc=2, refusal rather than silent degradation.
- **Entry 45 (B1/TA+TB)** — official NIST CAVP KAT ingested offline
  (usnistgov/ACVP-Server @ `c719d09b…`, provenance disclosed to owner as a deviation;
  `KAT_CAVP_DIR` accepts owner-supplied copies): ML-DSA-65 keyGen pk **25/25**,
  ML-KEM-768 ek **25/25** (seed d+z), sigVer pure/mu **15/15** across 3 toolchains.
  Adversarial corpus **57/57** with automated tamper negative+positive controls.
  Machine-checked unreachable set: ML-DSA `sk` (4032 B expected vs 32 B seed / 54 B
  PKCS8), ML-KEM `dk` (2400 B vs 64/86 B), encapDecap both directions
  (`encapsulate()` takes no arguments), sigVer tgId 4/10 TRUE cases 52/55/58 +
  136/137/144.
- **Entry 46 (B2/TC+TD)** — TC: LD_PRELOAD CSPRNG fault injection, real OS-level
  fault with child-process isolation, **5/5 OK on 8020, 8021 and .171-venv**;
  mode 1 (OpenSSL `RAND_bytes`/`RAND_priv_bytes` → 0) does NOT reach cryptography's
  Rust `getrandom(2)` keygen entropy — documented and pinned by test, never worked
  around; mode 2 (`getrandom` EIO) → Rust `PanicException` = absolute refusal.
  TD: deterministic fuzz (frozen seeds, crash=FAIL `Violation` contract) — **6/6 OK on
  five surfaces** (local 3.14.7/50.0.1, 8020, 8021, .171-venv 51.0.1, .171-host
  41.0.7): 250 hostile calls, 0 violations, identical frozen-seed digests on every
  surface (era_kdf `7a800581…`, shred_intent `5fa9da12…`, migration_window `fb23ff6a…`,
  suite_registry `21e52935…`, destroy_order `8d5cf472…`), mutant runtime+shape
  controls detected. `destroy_order` raising-runner escape documented as caller
  misuse (module untouched); out-of-domain non-container arguments deliberately not
  fuzzed (recorded in harness docstring).

## 3. Benchmark scorecard — standing 26/32

Scores move only on new evidence; every score cites transcripts (rubric in
bubble-nsa-grade-testing-plan.md §2).

| Dim | Score | Basis |
|---|---|---|
| D1 Primitive correctness vs EXTERNAL vectors | 3/4 | official CAVP KAT reproduced ×3 toolchains (entry 45) |
| D2 Hybrid composition soundness | 4/4 | genuine ML-DSA-65 AND-enforcement; replay impossible both ways (entry 44) |
| D3 Key lifecycle | 4/4 | CSPRNG-only + refuse-on-failure + OS-level injection automated ×3 units (entry 46) |
| D4 Migration agility | 3/4 | ratchet measured ≈5.02 s < 15 s; era-gated close (T7 transcripts) |
| D5 Adversarial resilience | 4/4 | 57/57 adversarial + TD fuzz 250 hostile calls 0 violations ×5 surfaces (entries 45–46) |
| D6 Evidence integrity | 4/4 | 46-entry hash chain verified; fresh namespaces; live negative control |
| D7 Independent review | 2/4 | one external cycle + owner spot-check; single reviewer (TH pending owner decision) |
| D8 Operational readiness posture | 3/4 | Stage 4 HOLD documented; no live wiring |

**OUT-OF-SCOPE-BY-CONSTRUCTION (never scored, never claimed): FIPS 140-3/CAVP
certification, side-channel/timing resistance, hardware root of trust, formally
proved code.** Baseline was 22/32; B1 +2, B2 +2.

## 4. Validation results per surface

| Surface | Stack | Result |
|---|---|---|
| Local freeze (Windows) | Python 3.14.7 / cryptography 50.0.1 | B1: 218 tests OK + conform 86/86. B2: TD 6/6 rc=0 |
| VM 8020 (AI1) | Ubuntu / python 3.12.3 / cryptography 50.0.1 | parity 12/12 (B1); B2: TC 5/5, TD 6/6, T8 200/200 |
| VM 8021 (AI2) | Ubuntu / python 3.12.3 / cryptography 50.0.1 | B2: TC 5/5, TD 6/6, T8 200/200; all artefact hashes identical to 8020 |
| .171 venv | `/tmp/c1venv` / cryptography 51.0.1 | B1 parity 11/11 green; B2: TC 5/5, TD rc=0 |
| .171 host | system python3 / cryptography 41.0.7 (no PQC) | I10 gate FAIL rc=2 demonstrated (refusal by design); B2 TD host run rc=0 |
| Soak | 25 consecutive runs | 25/25 on both guests (43,952 / 44,902 ms) |
| Ratchet cost (T7) | measured, never assumed | ≈5.02 s vs 15 s budget |
| Chaos T5/T6 | fault paths | rc=0 |
| T8 embedding LB | 10.10.10.251/.252 :11434 | 200/200 after every batch (production co-hosts; short-burst load only) |

Exit-code contract: 0 = pass, 1 = fail, 2 = gate refuse. Rule 4: replayed crashes are
FAIL, never skips.

## 5. Deployed artefact inventory (sha256, collected live 2026-12-05)

All code files below are byte-identical across 8020, 8021 and .171 (verified by
`sha256sum` on all three the same day).

**Model modules (10):** era_kdf `ef142235…beded` · rng_policy `879bce80…c58db` ·
shred_intent `a12e7737…418fc10` · sign_binding `efbb0458…313a2d` ·
migration_window `2e38add8…8e672b4c` · suite_registry `21df452c…06c04fc` ·
canary `9b30a886…27ccd31c6` · destroy_order `e7b9f6c4…29fa6c` ·
exposure_report `c80e2bdb…5c4815e1` · bubble_merge `4a329cc7…95c1a0c62`

**Harnesses:** bubble_conform `90f16cb9…1d678b` · bubble_kat `acf72a1f…6262bcce0` ·
make_bubble_vectors `702c0e90…4b077b2a` · t7_cost `39b4ea9e…861f6a0c7a0` ·
chaos_t5 `127bef18…6e600edc` ·
chaos_t6 `ab0693eb…3c5feb2ed`

**Corpora:** v0 `5c989920…726b52bc`→`5c989920c114ae94a41662f789fec6829fb213ce809b7ca22a6d20fc996b2f78` ·
v1 `1e1abf2d…906ce664be0e8` · v2 `78f68f44…6566595323f` · **v3 (default) `469f98e7…fedf2c553e0`**

**Test modules (15):** test_adversarial `800b0f07…2cea2056a72` · test_bubble_conform
`15ef4a20…700d7ba` ·
test_canary `fed8936b…4f91d9d3b5375420c9` · test_destroy_order `df49d499…44047e08ddc4` ·
test_era_kdf `b73cb3a0…7ca619` ·
test_exposure_report `aa4a2957…2a093494` ·
test_fuzz `3d4732d5…3dfd84c557` · test_hybrid_sig `1d2d0ca9…262019beddd0fa` ·
test_kat `a7e25ba7…364bebdd64` · test_migration_window `a96f4da2…3e82a47c592b` ·
test_rng_policy `34e6bea4…ddde04df0326` · test_shred_intent `9e1e6603…63bb4796f8fae01bb7abbf295` ·
test_sign_binding `ff38e318…c1e12f5a73046` · test_suite_registry `48d1f40b…71dca1592a3b88127` ·
test_tc_csprng `62bba9a9…ffea8b48b835ee0a`

**B2 quintet:** test_tc_csprng `62bba9a9…` · csprng_fail_shim.c `5bac8e13…ada93bf98a74` ·
battery_tc.sh `85a20f18…4bbc1925c0069` · test_fuzz `3d4732d5…` · battery_td.sh `90d1f1a4…3987857b7be`

**Batteries:** battery_a2 `a50effb1…726b52bc` ·
battery_adv `bc3c424f…9c172a6` · battery_par `f2bf9066…1d678b` · battery_r3 `6d22e625…eb9d8aa95fc` · battery_val `0535f8cb…01990ab` · soak_val `b144c341…00fb148` ·
run_conform `7fab2a79…4fadd5` ·
run_py `908d9de4…098c7e4660537129d9fde15` · run_unittest `1d6e67ed…62222e0518cc6c2f76`

Full per-file listings (both guests + .171) were collected same-day; the raw dump is
available on request and every hash above was re-read from the collection output, not
retyped from memory.

## 6. Evidence transcript index (key items, live hashes)

| Transcript | 8020 | 8021 | .171 |
|---|---|---|---|
| T-TC-csprng (B2) | `8c4a8de5…e04c4e` | `20e3c628…77da9e0f` | `c0f2b623…44e0f8f536` (venv) |
| T-TD-fuzz (B2) | `e86e720c…c09f35015` | `d241a129…3d37bc826` | venv `c0121ac2…c6f151`, host `0ee5d0a1…b8c24b8ee` |
| T1-adv / T2-adv / T8-adv / T-kat-adv (B1) | on guest in `evidence/` | on guest in `evidence/` | stage3 evidence dirs |
| soak-val, T7-*, T5/T6-* | on guest in `evidence/` | on guest in `evidence/` | `/srv/weekend/evidence/S3-*` |

Locations: guests `/srv/bubble-test/evidence/`; .171 `/srv/weekend/b2/evidence/` (B2),
`/srv/weekend/evidence/{1b,1c,A2,A3,B1,B2,B3,C1,S1-*,S2-conform,S3-*}` (historical phases).

## 7. Documented limitations (honest ceilings — do not work around, do not claim past)

1. FIPS 140-3/CAVP certification, side-channel/timing resistance, hardware root of
   trust, formal proof — out of scope by construction.
2. ML-DSA `sk` / ML-KEM `dk` byte-equivalence and encapDecap: unreachable through the
   public API (machine-checked, `DOCUMENTED_UNREACHABLE` in `bubble_kat.py`).
3. sigVer tgId 4/10 TRUE cases (52/55/58, 136/137/144): 12/15 across all 13 routes;
   never frozen as passing.
4. TC mode 1: OpenSSL-RAND injection cannot reach Rust keygen entropy — pinned by test.
5. TD: out-of-domain non-container arguments not fuzzed; `destroy_order` raising-runner
   escape is caller misuse (documented in harness, module untouched).
6. ML-DSA signatures are randomized → frozen as seed→pk bytes + verdicts only (Rule 3).
7. KAT provenance: web-sourced once from official NIST repo and frozen offline
   (disclosed deviation); owner may substitute their own copies via `KAT_CAVP_DIR`.

## 8. Server documentation map

| Path (on .171 unless noted) | Content |
|---|---|
| `/srv/handover/HANDOVER-REGISTER.md` + `.chain` | authoritative append-only register (46 entries); verifier `/srv/handover/drafts/handover-verify.py` |
| `/srv/weekend/docs/BUBBLE-STATUS.md` | **this document** |
| `/srv/weekend/docs/bubble-framework-charter-v0.2.md` | invariants + honest-ceiling rule |
| `/srv/weekend/docs/bubble-nsa-grade-testing-plan.md` | benchmark rubric, scorecard, phasing B1–B4 |
| `/srv/weekend/docs/bubble-stage0-annex-v2.md` | Stage-0 annex (current) |
| `/srv/weekend/docs/bubble-stage4-decision-brief.md` | Stage 4 = HOLD, owner-minted approval only |
| `/srv/weekend/docs/bubble-next-phase-plan.md` | Phase A items A1–A4 |
| `/srv/weekend/weekend-log.md` | append-only event log |
| `/srv/weekend/stage3/` | A2/B1 code bundle + `cavp/` KAT fixtures |
| `/srv/weekend/b2/` | B2 bundle + `evidence/` |
| guests 8020/8021 `/srv/bubble-test/` | full test surface + `evidence/` + copy of this status doc |

## 9. What remains

- **B3** (planned): TE exhaustive bounded sweeps (era 0..1024 KDF binding matrix,
  grace_days 0..365, MAX_FIELD_LEN boundaries; runtime measured per I6) + TF hybrid
  compromise matrix (classical-only / PQC-only / both compromised / mid-protocol
  substitution / AND-bypass type confusion — each must fail closed).
- **B4** (planned): TH independent review — owner decision on second reviewer
  (Christine remains permission-removed); full scorecard re-score.
- **A1** (Phase A): S5 evidence-survival automation.
- **Stage 4**: HOLD — issuance is owner-only.