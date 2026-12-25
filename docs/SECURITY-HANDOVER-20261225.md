# AlgoVoi Bubble — Independent Security Assurance & Validation Handover

> **Repository record (2026-12-25).** Added from the external handover; repository checks at `67cdadb` confirmed the signed `v1.0.0`/`v1.0.1` tag objects, the `v1.0.1` wheel sha256 pin and matching live release asset, and that `src/`, `tests/` and `tools/` are unchanged from `v1.0.1`; tag signature authenticity remains unverified. Two wording corrections for accuracy are applied: `main` at `67cdadb` was six docs-only commits past the `v1.0.1` tag point (`c6ee5ba`), two past the validated `728a51e` snapshot; and `ReferenceCustodian` already refuses construction without `allow_insecure_sandbox=True`. The §11 prototype, probe scripts and working log are not in this repository; the handover itself is this file.

**Consolidated handover — all security properties, tests, and evidence**

| | |
|---|---|
| **Target** | `chopmob-cloud/algovoi-bubble` |
| **Code validated** | commit `728a51ea33d80cdd78638cde1f461e7472b45a66`; `src/`, `tests/` and `tools/` byte-identical to signed tag `v1.0.1` → `c6ee5ba` (see §0) |
| **Version** | v1.0.1 (custodian-bound `era_destroy`); v1.0.0 is the prior public wheel/tag; both are signed annotated tags |
| **Validator** | Independent assurance review (external) |
| **Date** | 2026-12-25 |
| **Status** | **Partial independent validation — NOT a completed audit, NOT a specialist cryptographic review, NOT a production-readiness certification.** |

> **How to read this document.** It is the single consolidated record of this review.
> It supersedes the incremental pass-by-pass report for handover purposes; that working
> log is not included in this repository. Every number is from a command re-run
> independently, not quoted from the project. §0 records the repository state checked on
> 2026-12-25; §1–§13 are the validation itself.

---

## 0. Release provenance (2026-12-25)

Repository state on 2026-12-25:

- **Signed annotated release.** `v1.0.1` and `v1.0.0` are **SSH-signed
  annotated tags** (tagger `chris@algovoi.co.uk`). The `v1.0.1` tag message **pins the
  release wheel's sha256** (`c946526a2059ad481806e6a0a938bc60236a2c6ba74536f9b3dde627b6f24147`).
- **The evidence maps to the signed release unchanged.** The full-tree diff between the
  commit validated (`728a51e`) and the `v1.0.1` tag target (`c6ee5ba`) touches **only
  `README.md` and `SECURITY.md`**; `src/`, `tests/` and `tools/` are **byte-identical**.
  So every result in §4–§6 applies to the signed `v1.0.1` release as-is.
- **`main` tip (`67cdadb`)** is six **docs-only** commits past the `v1.0.1` tag point (`c6ee5ba`), two past the validated `728a51e` snapshot (README notes +
  clean-room gate evidence); no code change.
- **This substantially closes F-SCOPE-1** (was: "validated a mutable snapshot"). One
  verification step remains and needs an external artefact: authenticate the tag's SSH
  signature against a **trusted/published** signer key (`git verify-tag v1.0.1`). A
  signature block is present, but authenticity cannot be attested without the trusted key.
  The pinned wheel sha256 matches the live v1.0.1 release asset (267,158 bytes, sha256 `c946526a2059ad481806e6a0a938bc60236a2c6ba74536f9b3dde627b6f24147`).
- **No finding-remediation branch is ahead of the release on this remote.** Every `fix/*`
  and `feat/*` branch predates the release (newest non-main: `fix/core-f4-f5`, 2026-12-22;
  release tagged 2026-12-24); `feat/hsm-custody` is stale v0.6.0 history (an HSM **signing**
  adapter, not a destroy custodian). **F-CUST-1 therefore remains open in the released
  code:** the only `EraDestroyCustodian` in `src/era_destroy.py` on `v1.0.1`/`main` is still
  `ReferenceCustodian` (the test double). No remediation was present in the repository on 2026-12-25.

**Net effect:** release provenance improved (F-SCOPE-1 largely closed);
no change to the code's validated behaviour; F-CUST-1 unchanged (still open).

---

## 1. Executive summary & verdict

AlgoVoi Bubble is a Python reference implementation of a per-era key lifecycle, sealed-box
format, crypto-shredding, threshold custody, PQC primitives (ML-KEM-768, ML-DSA-65/87 via
`cryptography` 50), and supporting PKI/CRL/SCITT overlays. This review independently
reproduced its test and mutation evidence, adversarially probed every critical security
property named in the original handover, re-broke the project's three disclosed residuals,
reviewed the remaining overlays, and prototyped the one missing piece (a hardware-backed
destruction custodian).

**Findings in one paragraph:** Every software-testable security property held under
independent adversarial probing. The 1532-test suite reproduces clean; 371 mutation
mutants were re-run with **zero survivors** (one liboqs-dependent mutant unproven); the
PKI red-team battery is 46/46 sound and fault injection shows nothing allowed. The
project's documentation enumerates its residual risks, records and corrects prior
overclaims, and states that it has **not** been independently audited and is **not** in
production. The single material gap is **not** in
the code that runs here: the **terminal-destruction guarantee rests on a real
non-exportable custodian, and the tree ships only a software test double**. This review
built and validated a PKCS#11-backed custodian prototype that addresses the *design* gap,
but the prototype is not in this repository and the *guarantee* still needs real
hardware/KMS with no restorable key backup.

**Verdict: NOT production-ready. Conditionally sound as a reference implementation within
its documented scope.** Enterprise deployment must not proceed until the open items in
§10/§13 are closed.

---

## 2. Scope, method, and limits

**Method.** (1) Reproduce the baseline suite in a correct environment. (2) Read the claims
register, invariants, three threat models, ERRATA, internal red-team report and validation
record. (3) Independently re-run every mutation / red-team / fault-injection battery. (4)
Write fresh adversarial probes that try to *violate* each critical property rather than
re-reading the tests that assert it. (5) Re-break the three disclosed residuals to confirm
they are bounded exactly as documented. (6) Prototype and validate a PKCS#11-backed
custodian. All work was compute/validate-only: **no project file was modified and nothing
was committed.**

**What this establishes:** the software-testable security surface behaves as documented,
all exercised guards fail their covering test when mutated except the single
liboqs-dependent FALCON01 mutant, which is unproven; the claims listed in §7 match the
tests and probes in §4–§6.

**What this does NOT establish:** third-party audit; formal verification; physical-hardware
HSM or FIPS/CMVP assurance (SoftHSM2 is software); live cloud-KMS validation; release
provenance beyond the signed annotated tag; a specialist cryptographic review; a production
pilot. See §13.

---

## 3. Environment & reproduction baseline

The original handover's preliminary figures (235 passed / 34 "dependency failures") were an
artefact of a **broken environment**, not the code: `cryptography>=50` and `cbor2` (both
declared dependencies) were absent. **Finding F-ENV-1:** treat dependency absence as
BLOCKED, never FAIL, and pin dependencies before any run.

Correct environment used here:

```
Python 3.13.18 · cryptography 50.0.1 · cbor2 (installed) · pytest 9.1.1
SoftHSM2 2.6.1 + python-pkcs11 0.10.1 (software PKCS#11 token) · opensc
liboqs / oqs-python: ABSENT (only the optional FALCON lane needs it;
ML-KEM/ML-DSA are provided by cryptography 50 itself)
```

---

## 4. Test inventory — the full suite

**Full suite (with the SoftHSM2 token configured): 1532 tests collected → 1528 passed, 4
skipped, 150 subtests passed.** Without the token: 1519 passed, 13 skipped (the 9 extra
skips are the PKCS#11/HSM tests). The 4 remaining skips are purely environmental:

- `test_custody.py` — case-insensitive paths (Windows property); "no archive on this host"
- `test_gate_run.py` ×2 — Windows quoting / batch-launcher semantics

**76 test files.** Largest areas by test count (full list in Appendix A):

| area | file | tests |
|---|---|---|
| Merge / fusion authority & path security | `test_bubble_merge.py` | 90 |
| Pack verification | `test_pack_verify.py` | 69 |
| PKI | `test_bubble_pki.py` | 65 |
| Chain/habitat context | `test_chain_context.py` | 63 |
| SCITT binding | `test_scitt_binding.py` | 59 |
| Cross-cutting adversarial controls | `test_adversarial.py` | 57 |
| Shred intent / I9 quorum | `test_shred_intent.py` | 48 |
| Seal / sealed-box | `test_seal.py` | 46 |
| Custodian-bound destruction | `test_era_destroy.py` | 40 |
| Lifecycle / ratchet | `test_bubble_life.py` | 38 |
| Gate logging (fail-closed) | `test_gate_run.py` | 38 |
| KEM binding | `test_kem_binding.py` | 35 |
| Epoch store (crypto-shred) | `test_epoch_store.py` | 34 |
| Perishable-habitat quorum journal | `test_era_quorum.py` | 34 |
| HSM (PKCS#11 + ML-DSA + KMS) | `test_bubble_hsm_*.py` | 26+27+13 |

Reproduce:
```bash
PYTHONPATH=src python3 -m pytest -q          # 1519 passed, 13 skipped (no token)
# with the SoftHSM2 token env set (see §12): 1528 passed, 4 skipped
```

---

## 5. Mutation, red-team & fault-injection evidence (independently re-run)

Mutation testing applies seeded single-point mutations in place, runs the covering tests,
and reports KILLED / SURVIVED / UNPROVEN with byte-identical restore. **Every battery was
re-run for this review.**

| Battery (tool) | Mutants | Result |
|---|---:|---|
| Core shipped modules (`mutation_harness.py`) | 67 | 66 killed, **1 unproven** (FALCON01, needs liboqs), 0 survived |
| Private core (`private_core_mutation_check.py`) | 84 | 84 killed, 0 survived |
| Merge gate (`merge_gate_mutation_check.py`) | 47 | 47 killed |
| PKI (`pki_mutation_check.py`) | 41 | 41 killed |
| Era quorum (`era_quorum_mutation_check.py`) | 40 | 40 killed |
| Custody (`custody_mutation_check.py`) | 17 | 17 killed |
| Era share vault (`era_share_vault_mutation_check.py`) | 17 | 17 killed |
| Era action policy (`era_action_policy_mutation_check.py`) | 16 | 16 killed |
| Composite authority (`authority_mutation_check.py`) | 14 | 14 killed |
| CRL (`crl_mutation_check.py`) | 8 | 8 killed |
| CRL fetch — incl. T5 un-revocation rollback (`crl_fetch_mutation_check.py`) | 7 | 7 killed |
| Era custody (`era_custody_mutation_check.py`) | 7 | 7 killed |
| Root custody (`root_custody_mutation_check.py`) | 6 | 6 killed |
| **Total** | **371** | **370 killed, 0 survived, 1 unproven** |

- **PKI red-team battery** (`pki_redteam_battery.py`): **46 checks, 46 sound, 0 bypass, 0
  error, 0 fail.**
- **Side-channel / fault injection** (`pki_sidechannel_fault_check.py`): certificate / CRL /
  authority-proof fault injection **0 allowed / 0 unexpected**; ML-KEM decapsulate is
  flat-timed for valid vs random ciphertext (≈31.7 µs both — constant-time on the secret-
  dependent path). `verify_chain` valid-vs-tampered timing differs only because a tampered
  chain short-circuits a *public* verification — not a secret-dependent path, so not a
  finding.
- **The one unproven mutant** (`FALCON01-verify-fail-open`) is the liboqs-dependent FALCON
  agility lane; its covering test skips without liboqs and it is never counted as a pass.
  The project reports 67/67 in its liboqs clean-room gate.

**Zero survivors across 371 mutants (370 killed, 1 unproven) means each exercised guard
fails its covering test when mutated; the liboqs-dependent FALCON01 mutant is unproven and
not counted as a pass.**

---

## 6. Independent adversarial probes (fresh, this review)

Ten probe scripts were written to *attack* each property. **~114 assertions, 0 failures.**
(The probe scripts are listed in §11; they are validation artifacts and are not in this repository.)

**6.1 Era destruction irreversibility (16 + notes).** `epoch_store`: get/put after destroy
refused, key file removed; store-dir backup + vault key reopens a destroyed era — the
*disclosed* C24/E1 limit, confirmed, not terminal. `era_destroy` custodian path: on-disk
state carries no key material; destroy → open refused; **store-dir backup/restore attack
defeated** (custodian authoritative, tombstone repaired); a wrong/empty custodian cannot
tombstone a live era. `destroy_order`: no restore API, restore trap raises, interrupted
destroy is INCOMPLETE with key-gone-first (fail-safe).

**6.2 Isolation (20).** `era_kdf`: flipping any of the 5 bound fields (suite/era/habitat/
mlkem-ct/purpose) changes the key; empty digests refused; no ratchet inverse. `bubble_life`:
wrong-era key, wrong-epoch AAD, cross-habitat open each refused.

**6.3 Threshold (part of 6.2 set).** Shamir k-of-n reconstructs; **k−1 refused**; duplicate-x
refused; tampered share caught by commitment (`combine_verified`).

**6.4 Shred quorum I9 (12) + fail-closed gate I10 (4).** Single signal refused; two labels
sharing one key ≠ quorum; unsigned / unregistered-key-signed / empty-observation / ledger-
disagreeing signals refused; open grace window refused; backwards clock suspends (never
fires early); signed owner cancellation vetoes; double-destroy refused; activation cap
enforced. I10: a missing primitive → exit 2 FAIL (never silent OK); real primitives present
→ gate OK and non-vacuous (actually keygens ML-KEM/ML-DSA/Ed25519, derives HKDF).

**6.5 Downgrade resistance & RNG fail-closed (part of 6.2 set).** Migration window: cannot
start pre-closed before conformance; close refused without conformance; after a conformant
close the old algorithm is refused. RNG: a generator failure raises, no weak fallback.

**6.6 Share vault + KEM (14).** Argon2id+AES-GCM envelope; wrong passphrase / tampered
ciphertext / AAD field-swap refused; **below-floor KDF cost refused (anti-downgrade; floor
64 MiB/3/2)**; `reconstruct_checked` recovers the exact seed; cross-split share refused
(commitment); co-located custodians refused (topology). KEM: wrapper corrects cryptography's
swapped return order (round-trip matches); wrong-length refused; tampered-valid-length gives
ML-KEM implicit-rejection (different secret, no crash, no leak); non-key refused;
deterministic seed → identical keypair.

**6.7 Action policy + root custody (13).** `policy_for("destruction")` refused — destruction
cannot be downgraded to an action-policy quorum; it keeps the I9 path. Threshold-below-min /
ttl-above-max / veto-window-on-non-vetoable refused. `revocation_rotation` is non-vetoable
(an actor cannot veto their own revocation). A vetoed cert cannot be finalised; finalize-
before-window refused. Root rotation challenge binds old-root digest + both new keys +
mandatory nonce; the same proofs are **rejected for a different rotation** (key-substitution
blocked).

**6.8 Agility / suite wiring (6).** FALCON lane refuses at bind when liboqs absent (I10, no
degrade); unknown suite refused; missing-primitive refused; single seed on a hybrid suite
refused (Rule 3); an available suite still binds.

**6.9 PKCS#11 custodian prototype (11 + note).** See §9.

---

## 7. Security-property coverage matrix

| Property (claim / invariant) | How validated | Class | Residual severity |
|---|---|---|---|
| Era destroy via store API irreversible (`epoch_store`) | probe + mutation + tests | **PASS** | — |
| Terminal destruction vs store-dir backup (custodian state machine) | probe (ref + PKCS#11) | **PASS** | — |
| Terminal destruction in a real deployment | — (needs hardware custodian) | **UNPROVEN** | **High (F-CUST-1)** |
| Destruction ordering / interruption (`destroy_order`) | probe + mutation | **PASS** | — |
| Cross-era / cross-habitat / AAD isolation | probe + mutation | **PASS** | — |
| 5-field era-KDF binding, one-way ratchet | probe + mutation | **PASS** | — |
| Shamir k-of-n threshold mechanics | probe + mutation | **PASS** | — |
| Shred quorum authorisation (I9) | probe (12) + mutation | **PASS** | — |
| Fail-closed: missing primitive (I10), RNG | probe + mutation | **PASS** | — |
| Downgrade resistance (migration window; KDF floor) | probe + mutation | **PASS** | — |
| Share-vault envelope (Argon2id+GCM, binding, topology) | probe + mutation (17) | **PASS** | — |
| KEM binding (round-trip, implicit rejection, length) | probe + mutation | **PASS** | — |
| Action-policy two-phase / veto / separation from destruction | probe + mutation (16) | **PASS** | — |
| Root-rotation co-sign challenge binding | probe + mutation (6) | **PASS** | — |
| Merge/fusion authority (lineage, content, destination) | mutation (47) + tests (90) | **PASS** | — |
| PKI / CRL / revocation (incl. T5 rollback) | tests (65+11+12) + mutation (41+8+7) + red-team (46) | **PASS** | — |
| SCITT binding (COSE Sig_structure, receipt) | tests (59) + mutation (SCITT01–07) | **PASS** | — |
| HSM/PKCS#11 **signing** custody (non-exportable) | tests (53) + probe (8) | **PASS (software-HSM)** | — |
| Hardware HSM / PKCS#11 **hardware** assurance | — (SoftHSM2 is software) | **BLOCKED** | High |
| Live cloud KMS integration | — (no live KMS) | **BLOCKED** | High |
| FALCON agility lane | mutation unproven without liboqs | **UNPROVEN** | Low (optional) |
| Release provenance | signed `v1.0.1` tag, wheel sha256 pinned and live asset hash matched, code == validated (§0) | **PARTIAL** | Medium→Low (F-SCOPE-1; tag signature unverified) |
| Independent specialist crypto review | — | **NOT DONE** | High |
| Controlled production pilot | — | **NOT DONE** | High |

---

## 8. Findings register

- **F-ENV-1 (Informational, decision-relevant).** The original handover's pass/fail numbers
  reflect a broken environment (missing `cryptography 50` + `cbor2`), not the code. Correct
  baseline: 1519/13 (1528/4 with the HSM token). *Remediation:* pin and verify dependencies;
  treat absence as BLOCKED, not FAIL.
- **F-CUST-1 (High, open).** The v1.0.1 terminal-destruction guarantee rests on a real
  non-exportable custodian; the tree ships only `ReferenceCustodian`, a software test
  double, and the PKCS#11 `Pkcs11Hsm` is a *signing* custodian, not an `EraDestroyCustodian`.
  This review prototyped and validated a PKCS#11-backed `EraDestroyCustodian` (§9), which
  addresses the design gap and is reported to defeat the store-dir restore attack through a
  real token; the prototype is not in this repository, and the finding stays **High until
  closed on real hardware/KMS with no restorable key
  backup** and the adapter is productionised (§9 handoff notes). *Remediation:* retain the existing
  guard refusing `ReferenceCustodian` without `allow_insecure_sandbox=True`; productionise + ship a
  hardware/KMS custodian; re-run the §6.1/§9 probes against it.
- **F-SCOPE-1 (Medium, largely remediated 2026-12-25 — see §0).** Validation originally used
  a mutable `main` snapshot (`728a51e`). The repository has **signed annotated
  tags** `v1.0.0`/`v1.0.1`, with `v1.0.1` pinning the wheel sha256, and the tagged tree is
  **byte-identical** (code) to what was validated, so the evidence maps to the signed
  annotated release. *Residual:* verify the tag signature against a trusted/published signer
  key. The live release asset's sha256 matches the tag pin (repository check, 2026-12-25).

**Three disclosed residuals re-broken — all confirmed exactly as disclosed, none worse,
none silently stronger:**
1. *Loopback-alias canonicalisation* — `127.1` / `2130706433` / `127.000.000.001` are not
   folded, so aliased co-located shares can pass a separation check (false independence);
   canonical/identical forms are caught. Operator-declaration risk, bounded as documented.
2. *Journal dual-file rollback* — a whole-file rollback to an earlier valid MAC-chained
   snapshot is accepted by the module alone; an external high-water checkpoint detects it.
3. *Merge authority nonce-replay* — a proof+nonce replays into an emptied/reusable
   destination (no nonce store); it cannot be retargeted, reused on an occupied destination,
   or crossed to changed content. Issue single-use nonces for reusable destinations.

**Residual-risk register (R1–R8 from `docs/claims.md`) confirmed accurate** — the ones a
deployer must carry: R1/R8 custody is the whole game (key capture, ≥k collusion, or a
lying/rollback-able custodian defeats the design; software wipes are best-effort); R3 no
freshness (replay of an old bubble is not rejected); C24 permanence is against key
*recovery*, not against the bulk cipher falling; E1 only `EpochStore.create()` keys are
shred-protected (`put`/seed-derived keys remain rederivable; store backup + vault key
reopens).

**No previously-unknown vulnerabilities were found.**

---

## 9. PKCS#11-backed destruction custodian (prototype, not in this repository)

To address F-CUST-1, a `Pkcs11EraDestroyCustodian` was written implementing the
`era_destroy.EraDestroyCustodian` contract against a real PKCS#11 token:

- One **non-exportable AES-256 key per `(store_id, era)`** in the token (`CKA_SENSITIVE=true`,
  `CKA_EXTRACTABLE=false`, token-resident, private), with a post-generate **read-back** that
  destroys any key the token failed to mark non-exportable.
- **Seal/open inside the token** (AES-256-GCM), binding the same `(store_id, era, epoch,
  habitat)` AAD as the reference custodian (byte-identical blob format).
- **Terminal destruction via `C_DestroyObject`**; tombstones kept as **token-resident
  `CKO_DATA` objects** so `status()` reports `destroyed` and `create`/`seal`/`open_` refuse
  terminally.

**End-to-end validation against SoftHSM2: 11/11 PASS + 1 note.** Wired into
`DestroyableEraStore`: create/seal/open round-trips; store dir holds no key material;
destroy removes the key object from the token; the **§6.1 store-dir backup/restore attack is
defeated through the token**; re-create refused.

**Limit:** SoftHSM2 is software; its token store is a directory on disk, so a
*token* backup taken before destroy and restored would resurrect the key. That "no
restorable backup" property belongs to the token, not the adapter, so the terminal
guarantee still requires real hardware HSM/KMS. SoftHSM2 proves the wiring and the
non-exportable / token-destroy mechanics.

**Handoff before this could ship (for the project team):** robust session lifecycle /
cross-process concurrency; full PKCS#11 error-to-custody-error mapping; behaviour on tokens
that self-generate the GCM IV; a decision on token-resident vs external authenticated
tombstones; an `EraDestroyCustodian` contract test (TCK) analogous to the custody-plugin
TCK; and validation against ≥1 hardware HSM and ≥1 cloud KMS. The prototype is a validated
design, not production code.

---

## 10. Production-readiness gates (original handover §11)

| Gate | Status |
|---|---|
| Reproduce complete baseline suite | Done (1528/4 with token; 1519/13 without) |
| Review internal red-team evidence | Done, multi-round and self-corrected |
| Complete independent adversarial testing | Partial, software surface strong (§6); HSM/KMS blocked |
| Validate production overlays individually & collectively | Partial, software yes; hardware HSM/KMS **BLOCKED** |
| Validate physical HSM & cloud KMS | Not done (SoftHSM2 is software; no live KMS) |
| Resolve/accept critical & high findings | F-CUST-1 open (prototype only, hardware pending) |
| Independent specialist cryptographic review | Not done |
| Reproducible release evidence | Signed `v1.0.1` tag, pinned wheel hash matched to live asset, code validated (§0); tag signature unverified |
| Controlled production pilot | Not done |

**Recommendation: NOT production-ready.** Conditionally sound as a reference implementation
within its stated scope.

---

## 11. Validation artifacts described by this review

Validation artifacts only. The prototype and probe scripts are not part of this
repository, and no repository files were modified or committed.

| File | Purpose |
|---|---|
| `docs/SECURITY-HANDOVER-20261225.md` | This consolidated handover (this file) |
| `INDEPENDENT-VALIDATION-REPORT.md` | Working log (Passes 1–4, chronological detail) |
| `pkcs11_era_destroy_custodian.py` | PKCS#11-backed `EraDestroyCustodian` prototype (§9) |
| `probe_destruction.py` | Era-destruction irreversibility probes (§6.1) |
| `probe_properties.py` | Isolation / threshold / downgrade / RNG probes (§6.2–6.5) |
| `probe_quorum_gate.py` | Shred quorum I9 + fail-closed gate I10 probes (§6.4) |
| `probe_hsm.py` | PKCS#11 signing-custody probes (§6; software-HSM) |
| `probe_residuals.py` | Re-break of residuals R2/R3 (§8) |
| `probe_merge_nonce.py` | Re-break of the merge nonce-replay residual (§8) |
| `probe_overlays1.py` | Share-vault + KEM probes (§6.6) |
| `probe_overlays2.py` | Action-policy + root-custody probes (§6.7) |
| `probe_agility.py` | Agility / suite-wiring probes (§6.8) |
| `probe_pkcs11_custodian.py` | End-to-end custodian validation (§9) |

---

## 12. Full reproduction

```bash
# 1. dependencies
python3 -m venv .venv && . .venv/bin/activate     # Python 3.12+ (3.13.18 used)
pip install 'cryptography>=50' 'cbor2>=5' 'pytest>=8' python-pkcs11
sudo apt-get install -y softhsm2 opensc

# 2. SoftHSM2 token
export SOFTHSM2_CONF=$PWD/softhsm2.conf   # directories.tokendir=<dir>; objectstore.backend=file
# SoftHSM2 PINs 1234/5678 are throwaway local test values, not credentials.
softhsm2-util --init-token --free --label bubble-hsm-test --pin 1234 --so-pin 5678
export BUBBLE_HSM_PKCS11_MODULE=/usr/lib/softhsm/libsofthsm2.so
export BUBBLE_HSM_TOKEN_LABEL=bubble-hsm-test BUBBLE_HSM_USER_PIN=1234

# 3. baseline + mutation + red-team (all re-run independently)
PYTHONPATH=src python3 -m pytest -q                       # 1528 passed, 4 skipped
PYTHONPATH=src python3 mutation_harness.py                # 66 killed, 0 survived, 1 unproven
for t in private_core merge_gate pki era_quorum custody era_share_vault \
         era_action_policy authority crl crl_fetch era_custody root_custody; do
  PYTHONPATH=src python3 tools/${t}_mutation_check.py
done                                                      # all caught, 0 survivors
PYTHONPATH=src python3 tools/pki_redteam_battery.py       # 46/46 sound
PYTHONPATH=src python3 tools/pki_sidechannel_fault_check.py  # 0 allowed / 0 unexpected

# 4. independent adversarial probes (this review; scripts in §11, not in this repository)
for p in probe_destruction probe_properties probe_quorum_gate probe_hsm \
         probe_residuals probe_merge_nonce probe_overlays1 probe_overlays2 \
         probe_agility probe_pkcs11_custodian; do
  PYTHONPATH=src python3 $p.py
done                                                      # ~114 assertions, 0 failures
```

---

## 13. Open items / what remains (priority order)

1. **Close F-CUST-1 on real hardware (High).** Productionise the PKCS#11 custodian (§9
   handoff notes), add an `EraDestroyCustodian` TCK, and validate against a hardware HSM and
   a cloud KMS with no restorable key backup. Retain the existing guard refusing
   `ReferenceCustodian` without `allow_insecure_sandbox=True`.
2. **Finish F-SCOPE-1 (Medium→Low, largely done, §0):** signed tags and the pinned wheel
   hash exist, the live release asset matches the pin, and the code matches what was
   validated; still verify the tag signature against a trusted key.
3. **Obtain an independent specialist cryptographic review (High)** — this review is not
   that.
4. **Validate live cloud-KMS integration (High)** — currently BLOCKED.
5. **Run a controlled production pilot (High)** before any enterprise deployment.
6. **Minor/bounded:** fold loopback-alias spellings in topology canonicalisation (or
   document the operator responsibility); issue single-use merge nonces for reusable
   destinations; carry an external checkpoint against journal dual-file rollback.

---

## Appendix A — full test-file inventory (76 files, 1532 tests)

Counts from `pytest --collect-only` on snapshot `728a51e` with the SoftHSM2 token live.
Largest files are tabulated in §4; the complete set of `tests/test_*.py` (plus top-level
`test_sats.py`) covers: adversarial, bubble_conform, bubble_crl, bubble_custody(+broker,
+plugins), bubble_hsm(+kms,+mldsa,+pkcs11), bubble_life, bubble_merge, bubble_pki,
bubble_sign, canary, canon, chain_context, composite_authority, compromise, crl_fetch,
crypto_agility, custody, destroy_order, domain_sep, domain_wiring, epoch_store,
era_action_policy, era_custody, era_destroy, era_kdf, era_pending_intent, era_quorum,
era_share_vault, era_verify, exposure(+report), gate_run, hybrid_sig, kat, kem_binding,
ledger_key, limits(+wiring), migration_window, pack_verify, private_core_mutation_tool,
repro, root_custody, sats, scitt_binding, scrapi_adapter, seal, shamir_split, sign_binding,
suite_providers, suite_registry, sweeps, verify_all_blocks, x448_agility. 4 skip in this
environment (Windows/no-archive); all others pass.

---

*End of handover. Prepared compute/validate-only; no repository files were modified and no
commits were made. The terminal-destruction guarantee and the hardware/KMS, release-
provenance, and specialist-review gates remain open and must be closed before enterprise
deployment.*
