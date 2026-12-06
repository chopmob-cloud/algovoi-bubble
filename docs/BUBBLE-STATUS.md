# Bubble — Current Build / Hardening / Benchmark / Validation Status

Authoritative single-page status for the Bubble framework (sandbox reference models only;
no live wiring; no destructive capability granted). Compiled 2026-12-05 from LIVE hash
collections taken the same day from VM 8020, VM 8021 and host .171 (all outputs re-read,
nothing quoted from memory). Companion to: bubble-nsa-grade-testing-plan.md (rubric +
phasing), bubble-framework-charter-v0.2.md (invariants), bubble-stage4-decision-brief.md
(HOLD), bubble-next-phase-plan.md.

Register state (updated 2026-12-06 after the review fix and GitHub push, entry 76): **76 chained entries verified, head
`78d3a42a8557189ae247d2dcabdac588c7445b510a2a2145eb313087b4edbe06`**
(`handover-verify.py` → "OK: 76 chained entries verified; pre-chain portion matches genesis").

---

## 1. Build / edition lineage

| Layer | Editions | Current |
|---|---|---|
| Charter | v0.1 → v0.2 | v0.2 (invariants I1–I10; honest-ceiling rule) |
| Conformance corpus | v0 → v1 (103→121 after Stage-3 fixes) → v2 (75) → v3 | **v3 = 86 vectors** (v2's 75 + 11 `hybrid_sig`); raw sha `469f98e7…`, canonical `db1b5352…` |
| Test suite | 11 modules / 149 tests (A2) → 13 modules / 218 tests (B1) → 15 modules (B2) → 17 (B3) | **20 modules / 367 tests** after A1 + mutation pass + I1 merge port + review-fix (+`test_sweeps.py` 11, +`test_compromise.py` 9, +`test_evidence_survival.py` 9, +`test_grace_bounds.py` 4, +`test_bubble_merge.py` 18 ported from dot239/sats) |
| Hybrid signature | classical stand-in → real hybrid (A2) | **ML-DSA-65 AND Ed25519** in `sign_binding.py`, backward-compatible; I10 refuses (FAIL rc=2) on toolchains without PQC |
| Register | entries 30–76 | 76 entries, hash-chained, verified after every append |

Key register heads (chain of custody): 40 `0ed095e65c3b` (external review D1–D5, owner PASS ACCEPTED) ·
41 `3a0108232549` (P6/E11 CSPRNG conformance) · 42 `ad63b543a446…` (whole-codebase validation) ·
43 `767ff40b23af25c8…` (25× soak) · 44 `9dfedf2a0487…` (A2 real hybrid) · 45 `24b2eb23e822…` (B1 KAT+adversarial) ·
46 `95035fb2aa75…` (B2 TC+TD) · 47 `18d429606d96…` (B3 TE+TF) ·
48 `3171fa0623a7…` (A1 S5 evidence-survival) · 49 `ab07b436ad53…` (Phase B Stage-4 prep docs) ·
50 `952d1e8cd605…` (mutation-testing falsification pass) ·
51 `feab5036ed3f…` (I1 merge-invariant tests published; ported from dot239/sats, 18/18 on five surfaces) ·
52 `9f50567bfbbd…` (KAT mu-unreachable docs mirrored from repo commit 2648da8; mu 15/15 on ≥49 surfaces, I10 refusal rc=2 on .171 host).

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
- **Entry 47 (B3/TE+TF)** — TE: exhaustive bounded sweeps on 8020+8021 (owner-named
  acceptance surfaces): era **0..1024 full range** (determinism, adjacent-era
  distinctness, 5-field binding-flip matrix — every single-field flip changes the
  key), era boundaries (−1/1025 → ValueError; bool/str/float/None/list → TypeError),
  MAX_FIELD_LEN 65536 (exactly-max accepts, max+1 refuses), grace_days **0..365 all
  366 EXECUTE** + exact refusal strings, grace-window timing boundaries, structural
  no-inverse check. **11/11 OK** on local freeze + both guests; measured
  0.003–0.135 s vs 15 s I6 budget (never assumed). TF: A2 hybrid compromise matrix —
  S1 classical-only / S2 PQC-only / S3 both-compromised (context substitution +
  cross-scheme slot swap) / S4 mid-protocol key substitution / S5 AND-bypass type
  confusion: **every scenario fail-closed False**, never crash, never True; documented
  trust-anchor ceiling pinned by test (caller-supplied key object in wrong role → True;
  registry/caller responsibility, never worked around). **9/9 OK** on local freeze +
  both guests; 500 hybrid verifications 0.112–0.154 s. Positive controls: legitimate
  bundle True inside S1–S4; quorum shred intent EXECUTE. T8 200/200 after batch.
- **Entry 48 (A1/S5)** — S5 "evidence outlives keys" automated: real evidence file
  byte-identical (sha256) across COMPLETE destroy; canary proof REFUSED + key-absent
  after destroy; multi-era `prove_all_destroyed` 4/4; register-style hash chain
  recomputed from receipts post-destroy; INCOMPLETE destroy (runner raises once) also
  preserves evidence — `destroy_order` untouched per TD finding, harness adapted
  (2 receipts destroyed+INCOMPLETE, `completed_steps=[STEP_STORE]`); no restore API
  (`has_restore_api` False, `Store.restore` raises PermissionError); Rule-5 controls
  both directions (tamper detected; pre-destroy live state observable). **9/9 OK on
  four units**: local freeze 0.015 s, 8020 0.002 s, 8021 0.004 s, .171 venv rc=0,
  .171 host rc=0 — vs 15 s budget. T8 200/200. Scorecard unchanged 27/32 (S5 is an
  annex flag, not a scored dimension; D6 already 4/4).
- **Entry 50 (mutation pass)** — mutation-testing falsification pass on `shred_intent`: does the
  suite KILL seeded logic breakage or pass by accepting everything? `mutation_harness.py`:
  control-first (unmutated copy must pass rc==0, else harness exits rc=1 without judging mutants),
  then 13 seeded single-point mutants, each a uniqueness-asserted single string replacement
  (non-applying = harness ERROR rc=1, never a silent survivor). **12/13 KILLED, 92.3%, 0 errors**
  — identical on local freeze + 8020 + 8021. Sole survivor M04-verdict-string-flip = equivalent
  mutant (`FAIL_VERDICT` used symmetrically by producer+checker, unkillable by behavioural tests;
  documented, not force-killed). M02 (GRACE_DAYS_DEFAULT 7→0) / M03 (MAX_GRACE_DAYS 365→100000)
  were genuine coverage gaps, closed by new `test_grace_bounds.py` (+4 tests, suite 103→107).
  T8 200/200. Scorecard unchanged 27/32 (measures suite falsification strength, not a charter
  dimension; no promotion).
- **Entry 51 (I1)** — merge-invariant tests published: `test_bubble_merge.py` (18 tests) ported from
  dot239/sats; green on five surfaces (local freeze, .171 venv+host, 8020, 8021); `bubble_merge.py`
  untouched (`4a329cc7…` byte-identical everywhere).
- **Entry 52** — KAT mu-unreachable documentation mirrored from repo commit 2648da8:
  `DOCUMENTED_UNREACHABLE` gains `mldsa_sigver_mu: {122, 127, 133}`. On ≥49 toolchains `verify_mu`
  exists, so the entry is inert (mu 15/15 on every estate surface); on <49 it converts three TRUE
  cases from silent fail to documented unreachable. .171 host (41.0.7, no mldsa) still refuses
  rc=2 (I10). Repo/server test divergence recorded: repo `tests/test_kat.py` pins 12/15 (<49
  publishing toolchain); server `test_kat.py` expects 15/0 (≥49) — copying the repo test onto the
  server would fail the freeze, so it was not copied.
- **Entries 66–76 (2026-12-06)** — code-and-security review of the published tree, then the fix and
  revalidation. The review (38 files / 8,088 lines) found 1 HIGH, 5 MEDIUM, 10 LOW; all fixed in
  commits `e8aa7ba` (fail-closed on empty/absent input, hybrid same-key refusal) and `cc31a4e`
  (canary era/batch input validation, honest refusal-signal wording), with `675dc37` restating the
  README validation state. Revalidated on the clean room and the server flat tree: suite 367/367,
  conform 86/86, KAT 7/7 families, mutation harness 12/13 (M04 documented survivor) and a second
  server-side harness 30/30 (SB06 seed-length survivor killed). Gitleaks 16 attributed baseline
  hits, planted control fired exactly once. Independent review: Mistral calibrated (blocks both
  planted controls) and clean on the final bytes; Claude clean on the final sign_binding, its fresh
  canary pass not obtainable (credit exhausted, disclosed in register entry 74). GitHub `main`
  pushed 526ba1e → 675dc37 (fast-forward, no history rewrite). The consolidated handover
  `bubble-HANDOVER-CONSOLIDATED-2026-12-06.md` §9 records the sibling lane's independent
  reproduction: all claims reproduce, PASS.

## 3. Benchmark scorecard — standing 28/32 (D7 moved 2/4->3/4 on owner ratification 2026-12-06)

Scores move only on new evidence; every score cites transcripts (rubric in
bubble-nsa-grade-testing-plan.md §2).

| Dim | Score | Basis |
|---|---|---|
| D1 Primitive correctness vs EXTERNAL vectors | 3/4 | official CAVP KAT reproduced ×3 toolchains (entry 45) |
| D2 Hybrid composition soundness | 4/4 | genuine ML-DSA-65 AND-enforcement; replay impossible both ways (entry 44) |
| D3 Key lifecycle | 4/4 | CSPRNG-only + refuse-on-failure + OS-level injection automated ×3 units (entry 46) |
| D4 Migration agility | 4/4 | ratchet ≈5.02 s < 15 s; TE swept era 0..1024 + grace 0..365 full-range green on both owner-named guests, measured 0.003–0.135 s (entry 47) |
| D5 Adversarial resilience | 4/4 | 57/57 adversarial + TD fuzz 250 hostile calls 0 violations ×5 surfaces (entries 45–46) |
| D6 Evidence integrity | 4/4 | 48-entry hash chain verified; fresh namespaces; live negative control; S5 evidence-survival automated (entry 48) |
| D7 Independent review | 3/4 | independent second cycle completed 2026-12-06 (register entry 69; verdict doc on server); owner-ratified same day; adversarial re-attack run same day broke no claim (1 LOW input finding RT-1); 4/4 criteria met on evidence, final move awaits owner confirmation |
| D8 Operational readiness posture | 3/4 | Stage 4 HOLD documented; no live wiring |

**OUT-OF-SCOPE-BY-CONSTRUCTION (never scored, never claimed): FIPS 140-3/CAVP
certification, side-channel/timing resistance, hardware root of trust, formally
proved code.** Baseline was 22/32; B1 +2, B2 +2, B3 +1 (D4 on pre-registered criterion).

## 4. Validation results per surface

| Surface | Stack | Result |
|---|---|---|
| Local freeze (Windows) | Python 3.14.7 / cryptography 50.0.1 | B1: 218 tests OK + conform 86/86. B2: TD 6/6 rc=0. B3: TE 11/11 + TF 9/9 rc=0. A1: S5 9/9 rc=0 (0.015 s) |
| VM 8020 (AI1) | Ubuntu / python 3.12.3 / cryptography 50.0.1 | parity 12/12 (B1); B2: TC 5/5, TD 6/6; B3: parity 3/3, TE 11/11 + TF 9/9 rc=0 (wall 377 ms), T8 200/200. A1: parity 2/2, S5 9/9 rc=0 (0.002 s), second pass green |
| VM 8021 (AI2) | Ubuntu / python 3.12.3 / cryptography 50.0.1 | B2: TC 5/5, TD 6/6; B3: parity 3/3, TE 11/11 + TF 9/9 rc=0 (wall 444 ms), T8 200/200; all artefact hashes identical to 8020. A1: parity 2/2, S5 9/9 rc=0 (0.004 s), second pass green |
| .171 venv | `/tmp/c1venv` / cryptography 51.0.1 | B1 parity 11/11 green; B2: TC 5/5, TD rc=0. A1: S5 9/9 rc=0 |
| .171 host | system python3 / cryptography 41.0.7 (no PQC) | I10 gate FAIL rc=2 demonstrated (refusal by design); B2 TD host run rc=0. A1: S5 9/9 rc=0 (no PQC needed) |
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

**Harnesses:** bubble_conform `90f16cb9…1d678b` · bubble_kat `dc643719…2649c01` (post-2648da8 mu mirror, entry 52) ·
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

**B3 trio (parity-verified on 8020 + 8021):** test_sweeps.py `91edc0f2611731f2ea1e02c55fd28e24f91d4105c74253145b9c7e8fafa2b817` ·
test_compromise.py `8eb7528ae694418a0ba6a4a1dc2a18a2345dfbdad8a0ac981f14fc6eefce563d` ·
battery_b3.sh `36585a899cb879ddb246ee8976165df95ab3bdfd5d52ed063b7787aa08c211ef`

**A1 pair (parity-verified on 8020 + 8021 + .171):** test_evidence_survival.py
`8549b4ec1845e0a0af15ff7daa9c491565140c575cffbd59deedf6030d830de5` ·
battery_a1.sh `95416ff1cbe70e2a666205ce4d1cbb521fa3e61d8879810ad3ee447bf2b9c676`

**Mutation pair (parity-verified on 8020 + 8021):** mutation_harness.py
`a8a3458f9e82cbd30eb905ffd294c8b57dc78a380b8151b4da355872c3943169` ·
test_grace_bounds.py `88e687ded1093ecfa0d24c3e84a3f689c98c31f19af689947d86f529a2455c3d`

**I1 pair (parity-verified on 8020 + 8021 + .171 venv/host):** test_bubble_merge.py
`42547348ec585bdf1a9862f915dcb81e91b99db474e6012e710b5a1384cf0243` (8,780 B, 18 tests, no crypto
dependency) · bubble_merge.py `4a329cc7…` (model modules above, untouched).

**Batteries:** battery_a2 `a50effb1…726b52bc` ·
battery_adv `bc3c424f…9c172a6` · battery_par `f2bf9066…1d678b` ·
battery_r3 `6d22e625…eb9d8aa95fc` · battery_val `0535f8cb…01990ab` · soak_val `b144c341…00fb148` ·
run_conform `7fab2a79…4fadd5` ·
run_py `908d9de4…098c7e4660537129d9fde15` · run_unittest `1d6e67ed…62222e0518cc6c2f76`

Full per-file listings (both guests + .171) were collected same-day; the raw dump is
available on request and every hash above was re-read from the collection output, not
retyped from memory.

## 6. Evidence transcript index (key items, live hashes)

| Transcript | 8020 | 8021 | .171 |
|---|---|---|---|
| T-TC-csprng (B2) | `8c4a8de5…e04c4e` | `20e3c628…77da9e0f` | `c0f2b623…44e0f8f536` (venv) |
| T-TE-sweep (B3) | `cee871fa312231533023e258094522a67d7a6a4cbca3f3a3dd62cb90570b32f1` | `f2a7bb14b2498ea14e673c750ff49971a6da2d815063677f95b5e9c1ef66f007` | n/a (follow-up) |
| T-TF-compromise (B3) | `9a5026dbb23a47244d7d0526025a4b033fb9684a12c298324e0b6144979103a3` | `c3f405fe52cc6b74d434e4fe4cee8eef2e74e45be0097da0b5171924464f0b1e` | n/a (follow-up) |
| T-A1-survival (A1) | `b7f6cdbb04a62434c145b31ad20bbff9c7605cf4374674115f02fc58aa03c7ff` | `23591911f6aee44e9abbd1be54a60b9c471b337c6867dbdaeeedca3f3a994469` | venv `0957d568d0173de22e7453d82db9dee94ca78e35acb7c2c75c33a9c8e6cfd15b`, host `822d934642b4f5de4a5961cd27d2bb5466c6bdd34928f87cdcc8dfc6f2749d6e` |
| T-MUT-shredintent (mutation) | `afe01ee666a158c447ea07e443f1b847a0d82d39d8b29f1956405692d275bdb9` | `27a2ce5fb5bcb51eecb60cd69a3f14427f4a4a9a4e0cc92b74975977ab5eb76d` | n/a — freeze transcript stored `/srv/weekend/evidence/T-MUT-local-freeze.txt` `50eeb898c61302ae5685b65c39d49ac2ef637eda3e0c90b579a89d6191b05277` |
| T-MERGE (I1 merge tests) | `08a4e47f…` | `ff3d2216…` | venv `b3d9d221…`, host `c9405fb8…`; local-freeze `af5e99d3…` (all five in `/srv/weekend/evidence/`) |
| T-KATMU (entry 52, KAT mu mirror) | `c38e8f37…` | `36aaa76e…` | venv `5c834e63…` rc=0 mu 15/15, host `e526d7e7…` rc=2 I10 refusal |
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
8. Hybrid trust anchor: `sign_binding.verify()` dispatches on the caller-supplied key
   object — a caller who supplies an Ed25519 key in the PQC role with a matching
   signature gets True. Pinned by test (`test_s5_documented_trust_anchor_ceiling`),
   never worked around; production registries must pin key identity AND scheme per
   role (same class as the D1 verifier_registry mandate).
9. ML-DSA sigVer mu (tgId=9) TRUE cases 122/127/133: unreachable on toolchains with
   cryptography <49 (`verify_mu`/`MLDSAMuHasher` absent) — documented, never silently passed
   (repo commit 2648da8; server mirror entry 52). On ≥49 toolchains mu verifies 15/15. The <49
   behaviour is documented from the publishing toolchain's measurement; no 48.x-with-mldsa
   surface exists on this estate to re-prove it.

## 8. Server documentation map

| Path (on .171 unless noted) | Content |
|---|---|
| `/srv/handover/HANDOVER-REGISTER.md` + `.chain` | authoritative append-only register (76 entries); verifier `/srv/handover/drafts/handover-verify.py` |
| `/srv/weekend/docs/BUBBLE-STATUS.md` | **this document** |
| `/srv/weekend/docs/bubble-framework-charter-v0.2.md` | invariants + honest-ceiling rule |
| `/srv/weekend/docs/bubble-nsa-grade-testing-plan.md` | benchmark rubric, scorecard, phasing B1–B4 |
| `/srv/weekend/docs/bubble-stage0-annex-v2.md` | Stage-0 annex (current) |
| `/srv/weekend/docs/bubble-stage4-decision-brief.md` | Stage 4 = HOLD, owner-minted approval only |
| `/srv/weekend/docs/bubble-next-phase-plan.md` | Phase A items A1–A4 (all executed) |
| `/srv/weekend/docs/bubble-stage4-strand-plans.md` | Stage-4 per-strand execution plans + rollback (paper only, entry 49) |
| `/srv/weekend/docs/bubble-approval-manifest.md` | exact HMAC-signed manifest shape for control-plane issuance (paper only, entry 49) |
| `/srv/weekend/weekend-log.md` | append-only event log |
| `/srv/weekend/stage3/` | A2/B1 code bundle + `cavp/` KAT fixtures |
| `/srv/weekend/b2/` | B2 bundle + `evidence/` |
| guests 8020/8021 `/srv/bubble-test/` | full test surface + `evidence/` + copy of this status doc |
| `/srv/weekend/docs/bubble-publishing-handover.md` (+ `.sha256` sidecar) | publishing-session handover for the GitHub publication lane (entry 53) |

## 9. What remains

- **B3** — **EXECUTED 2026-12-05** (entry 47, head `18d429606d96…`): TE + TF green on
  8020/8021 per owner instruction. Follow-up (not acceptance): .171 venv/host replay.
- **B4** (planned): TH independent review — owner decision on second reviewer
  (Christine remains permission-removed); full scorecard re-score.
- **A1** (Phase A) — **EXECUTED 2026-12-05** (entry 48, head `3171fa0623a7…`): S5
  evidence-survival automation green on four units (local freeze, 8020, 8021, .171
  venv+host). Annex flag closed; scorecard unchanged 27/32.
- **Phase A is fully consumed**: A2 hybrid (entry 44), A3 fuzz (entry 46), A4 soak (entry 43), A1 S5 (entry 48).
- **Phase B — Stage-4 prep docs WRITTEN 2026-12-05** (entry 49, head `ab07b436ad53…`, paper only):
  `bubble-stage4-strand-plans.md` sha256 `612a11e56ea5aac3c6aeea4943cc41e41a6697f54f12cfae947ae42c426715ec` +
  `bubble-approval-manifest.md` sha256 `929be3fe54bbb91da12b86cc68c890b5ea6ddb5d7e5bb91f2212d6d66d516450`.
- **Mutation-testing falsification pass** — **EXECUTED 2026-12-05** (entry 50, head `952d1e8cd605…`):
  `shred_intent` suite falsified — 13 seeded mutants, 12 KILLED (92.3%) on local freeze + 8020 + 8021;
  sole survivor M04 = equivalent mutant (documented); M02/M03 coverage gaps closed by new
  `test_grace_bounds.py`. Scorecard unchanged 27/32.
- **I1 merge-invariant tests** — **EXECUTED 2026-12-05** (entry 51, head `feab5036ed3f…`): `test_bubble_merge.py` (sha256 `42547348…`, 8,780 B, 18 tests) ported from dot239/sats; `bubble_merge.py` untouched (`4a329cc7…` byte-identical on every surface). Green on all five surfaces: local freeze 18/18 OK 0.226 s, .171 venv rc=0, .171 host rc=0, 8020 0.011 s, 8021 0.014 s; transcripts `/srv/weekend/evidence/T-MERGE-{local,venv,host,8020,8021}.txt`; T8 200/200 after batch. Closes the 'test_bubble_merge.py missing / NOT published' gap. Scorecard unchanged 27/32.
- **KAT mu-unreachable docs** — **EXECUTED 2026-12-05** (entry 52, head `9f50567bfbbd…`): repo
  commit 2648da8 mirrored to `bubble_kat.py` (sha256 `dc643719…`, 10,572 B) on .171 + both guests;
  mu 15/15 on every ≥49 surface, .171 host I10 refusal rc=2, T8 200/200; transcripts `T-KATMU-*`.
  Repo/server test divergence recorded (repo 12/15 on <49; server 15/0 on ≥49).
- **Stage 4**: HOLD — issuance is owner-only; the manifest shape above is the only issuance route (chat text never issues).
- **B4/TH second independent reviewer** — **COMPLETED 2026-12-06**: independent review cycle ran; D7 moved 2/4→3/4 on owner ratification (4/4 awaits owner confirmation).
- **Side projects A + B (published & fully tested)** — **EXECUTED 2026-12-06** (entry 54, head `418f0d31e66d…`):
  A = `suite_providers.py` (sha256 `ef5171cd…`) + `test_suite_providers.py` (`9c9c796d…`), 19/19 OK on all
  five surfaces (local 50.0.1; .171 venv 51.0.1; .171 host 41.0.7 exercising the I10 refusal path; 8020;
  8021; T8 200/200). B = `falcon_agility.py` (`770d016f…`) + `test_falcon_agility.py` (`8505e2f4…`), 6/6 OK
  on the .171 venv lane with a **real Falcon-512 round-trip** (liboqs 0.16.0 built from source on .171 —
  no OpenSSL headers, no sudo; `liboqs.so.0.16.0`, 25,778,280 B, at `/home/bubble/_oqs/lib/`; sign 0.0003 s,
  tampered/wrong-message both False), and the I10 refusal side on both guests and the local freeze
  (T8 200/200). Honest ceilings: Falcon-512 is NOT FIPS-standardised (FN-DSA / FIPS 206 in progress) — B is
  an agility-contract test, not a compliance win; liboqs is a genuine new native dependency confined to the
  .171 venv lane, and whether it enters the standard toolchain is an owner decision (pending). Evidence:
  `/srv/weekend/evidence/T-PROV-{local,venv,host,8020,8021}.txt`, `T-FALCON-{venv,guests,local,probe}.txt`.
  Scorecard unchanged 27/32.

- **Code-and-security review + fix + revalidation** — **EXECUTED 2026-12-06** (entries 66–76):
  findings (1 HIGH, 5 MEDIUM, 10 LOW) fixed in `e8aa7ba` + `cc31a4e`; README restated in `675dc37`;
  GitHub `main` pushed to `675dc37`. Suite 367/367, conform 86/86, KAT 7/7, harness 12/13 +
  server-side 30/30. Independent review: Mistral calibrated + clean; Claude clean on sign_binding
  with its fresh canary pass not obtainable (credit exhausted, disclosed in register entry 74).
