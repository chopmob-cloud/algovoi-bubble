# BUBBLE FRAMEWORK CHARTER — v0.2 (DRAFT for the record; grants nothing)

Status: DRAFT, authored by the orchestrator session (hermes, 192.168.5.162)
2026-12-05, for joint completion with the execution lane (DESKTOP-3I1R55M).
v0.2 merges the C1 red-team edits E1–E12 (see §7 and the decision log).
This document grants no capability and authorises no live change. Live wiring
remains behind the server-enforced operator approval gate, unchanged.

Origin (owner instruction, 2026-12-05, verbatim): "we must devicse the most
secure framework around bubble - bubble needs to become an industry standard
based on pqc protection and its self destruct and combination tech stack" and
"you and the other session - need to wok together and stop asking me questions".

Grounding sources (read before reviewing): dot239/docs/BUBBLE-INVARIANTS.md
(invariants I1–I8), dot239/docs/bubble-lifecycle.md (ratchet/habitat/policy,
the dormancy(30,90) decision and its measurement), the sats test suite
(test_bubble_merge, test_exposure, test_epoch_store, test_bubble_life,
test_lifecycle_eval, pack_verify), and this estate's control-plane chain and
handover register.

## 0. The sentence an owner would sign

Bubble is a perishable, hybrid post-quantum, self-destructing data envelope —
an HKDF era ratchet, habitat-bound AES-GCM, ML-KEM hybrid key establishment,
threshold splitting and crypto-shredding, arranged as a biological envelope
whose fusion strictly increases strength — specified here as a reproducible,
conformance-tested industry reference pattern that introduces no new hardness
assumption and never collapses into a standard model under a new name.

## 0.5 ASSUMPTIONS AND NON-GOALS

Assumed: an adversary who stores ciphertext and waits; a network adversary who
can replay, drop and reorder; device theft with the device's keys; operator
compromise of one shard below the threshold; a future CRQC breaking classical
primitives but not ML-KEM-768 or ML-DSA-65 at their stated categories.

Explicitly NOT covered: a compromised endpoint where the plaintext already
exists; an adversary holding k of n shards plus the passphrase (that is the
owner); a weak or compromised RNG; supply-chain compromise of the crypto
library; and any claim that the ratchet makes traffic analysis harder.

(E10, merged from C1 RT-10: P1's hybrid claim protects stored ciphertext
against a future CRQC; saying so stops it reading as endpoint protection.)

## 1. The five scope categories (answers to the charter's open questions)

1.1 WHAT IT DOES: defines the envelope pattern (spec + invariants + conformance
suite + reference implementation), the perishability policy, the PQC migration
path, and the composition rules for merging envelopes. It is a standardisation
programme, not a new cipher: every primitive is existing, published, gated.

1.2 TOOLS AND DATA IT MAY TOUCH (charter phase): documentation, the sats test
suite in sandbox, synthetic fixtures. It may NEVER touch: live services, VM
9400, Christine's brain or corpus, control-plane state writes, any repository
push or publication. Those stay behind the owner-minted approval gate.

1.3 PROOF OF SUCCESS PER STAGE:
- M1: this charter + a threat-model annex, where the annex is a claim-to-check
  map and not a seed document: one row per P1-P5 and per S1-S6, each row
  naming the attack, the command that exercises it, the expected verdict and
  the observed verdict. adversary.md is an input to the annex, not a substitute
  for it. Stage 0 is not satisfied until every row exists, including the rows
  whose observed verdict is currently FAIL. Each claim is tied to code and a
  failing check (I7: evidence, not confidence). (E9, merged from C1 RT-9.)
- M2: independent red-team by BOTH sessions (orchestrator + execution lane),
  plus sandbox conformance runs whose transcripts carry command, cwd,
  start/end, exit code, library versions and a quiet flag; empty or missing
  transcripts are refused at seal, and so is any transcript containing a SKIP
  outside a declared permitted-skip list. Each permitted skip names what is
  not covered and why that is acceptable at this stage. (E7, merged from
  C1 RT-7.)
- M3: only an owner-minted operator approval can move a stage that touches
  live state. A validator verdict of FAIL is a milestone FAIL; post-milestone
  writes do not gate (charter draft of 2026-12-05, §4, measured in
  evidence/1c/).

1.4 BLAST RADIUS: zero live effect in the charter phase; a wrong design decision
costs a wrong document, caught by gates before any wiring. In the live phase:
destruction is key erasure only (crypto-shredding), tombstones are permanent
(I1), exposure is an honest regenerated number with a command behind it (I2),
and transcripts outlive keys — destruction kills ciphertext, never evidence.

1.5 WHAT STOPS IT: invariants I1–I8 (dot239/docs/BUBBLE-INVARIANTS.md) plus
the two invariants this charter adds, I9 and I10 (§9); the test suite
(merge/exposure/epoch/life/lifecycle-eval/pack_verify, including negative
controls — a no-op ratchet and a habitat-ignoring module must be caught or the
evaluator is not allowed to pass); refusal paths that write nothing and touch
no inputs (I4); and the operator approval gate for anything live.

## 2. PQC protection — industry-standard alignment

Current composition (BUBBLE-INVARIANTS.md): HKDF era ratchet, AES-GCM, ML-KEM,
threshold split, crypto-shredding. The charter adds six requirements:

- P1 HYBRID KEY ESTABLISHMENT: era keys derive from
  HKDF-Extract(salt = H(transcript), ikm = x25519_ss || mlkem_ss)
  HKDF-Expand(prk, info = suite_id || era || habitat_digest || mlkem_ct_digest
  || purpose, L)
  so compromise of either family alone does not read an era, AND the derived
  key is unique to its suite, era, habitat, ciphertext and purpose. The ML-KEM
  ciphertext MUST be bound into the derivation; an unbound ciphertext permits
  re-encapsulation. The ratchet walks one HKDF-SHA256 step per epoch with no
  inverse (yesterday's key cannot open today's blob; a captured key does not
  reach forward, and does not reach back). Conformance includes a KAT vector
  per field: flipping suite_id, era, habitat_digest, mlkem_ct_digest or purpose
  must change the derived key. (E3, merged from C1 RT-3.)
- P2 HYBRID SIGNATURES: pack seals and register entries carry an Ed25519 +
  ML-DSA-65 (FIPS 204) signature pair; SLH-DSA (FIPS 205) is the hash-only
  fallback option. Signatures are what make tombstone attribution and merge
  provenance (I4, I5) verifiable by third parties.
  - VERIFICATION IS AND: both signatures must verify. A classical-only forgery
    fails.
  - The two schemes sign DISTINCT context strings (scheme id, purpose, era) so
    a signature cannot be moved from one scheme's domain into the other's.
  - An OR rule is permitted only within a declared migration window, with a
    start date, an end date and a per-pack `classical_only` flag visible to
    the verifier. After the window closes, a classical-only pack is refused.
    (E4, merged from C1 RT-4.)
- P3 CRYPTO-AGILITY: an algorithm registry and suite negotiation per era; the
  ratchet cost is measured, not assumed (I6: 200 generations in 0.14 s, 800 in
  2.3 s, inside a 15 s budget); a newer suite can be adopted at a later era
  without resurrecting a shredded one.
- P4 MIGRATION AND DEPRECATION: dual-algorithm transition windows; an algorithm
  is deprecated only after the conformance suite passes on it; no silent swaps.
- P5 CONFORMANCE VECTORS: golden test vectors for ratchet, habitat binding,
  merge and shredding, published with the pattern. Spec + vectors + conformance
  suite is what makes this an industry standard rather than a house secret.
- P6 IMPLEMENTATION ASSUMPTIONS: key material comes only from the OS CSPRNG
  through the library, never from time, pid or a caller-supplied seed; the
  library's constant-time implementations of X25519, ML-KEM-768 and ML-DSA-65
  are used unmodified; and RNG failure refuses rather than degrading.
  Conformance includes a failed-RNG case. (E11, merged from C1 RT-11.)

## 3. Self-destruct — perishability as a feature

Decided and measured (bubble-lifecycle.md): dormancy(stale_after_days=30,
destroy_after_days=90). A month of neglect costs a health warning; a term of
neglect is recoverable by drill (k devices + passphrase); a quarter of silence
is death. The death(n) policies were rejected on the correlated-failure model:
the operator is one person, and death(2) loses the estate to a bad week,
death(7) to a fortnight.

- S1 SHREDDING IS KEY ERASURE, PER ERA: a destroyed era is gone for every
  message in it; merge takes the union of both parents' destroyed sets and
  copies nothing for them; destruction wins in either order (I1). Erasure is
  PROVEN, not asserted: after a shred the evaluator attempts to open one
  canary ciphertext per destroyed era and records the refusal, and the era key
  file must be absent from the store rather than marked destroyed. (E8, merged
  from C1 RT-8.)
- S2 HONEST EXPOSURE: exposure.report(eras, break_kind=...) is regenerated,
  never typed (I2), and it is the only permanent-claim form allowed: a number
  with a command behind it. Every report carries computed_at_chain_head (height
  and tail hash) and the set of destroyed eras it observed. A consumer MUST
  refuse a report whose chain head is not the current one, and a destroy MUST
  invalidate all prior reports by construction. A stale honest number is a
  false claim. (E5, merged from C1 RT-5.)
- S3 RETAINED-ERA STORE: the operator side keeps epoch keys sealed under the
  shard set on a rolling destroy window; starving recovery requires the drill.
  The store holds key material for LIVE eras only (see S6).
- S4 INDEPENDENT DESTRUCTION TRIGGERS, each signed and logged. No trigger
  exists that is neither signed nor logged, and no automatic trigger may
  destroy more than one era per activation.
  (a) DECAY CLOCK: dormancy(30, 90) per bubble-lifecycle.md, evaluated against
      a trusted time source. An untrusted or backwards-stepping clock suspends
      the trigger; it never fires early and never extends.
  (b) CHAIN-INTEGRITY: a verification failure raises a signed shred-intent
      record, not a shred. The intent names the affected era, the failing
      block, the verifier identity and the observations behind it, and it
      requires TWO INDEPENDENT SIGNALS before it can execute: the control-plane
      verify-chain verdict, and pack_verify or the handover chain disagreeing
      with the same ledger. Execution happens only after a grace window
      (default 7 days) during which the owner can cancel with a signed record.
      A crash, a clock fault or a single compromised verifier must never
      destroy data.
  (c) OWNER DESTROY APPROVAL: owner-minted, signed, and the only trigger
      allowed to destroy more than one era in a single activation.
  (E1, merged from C1 RT-1: an automated destructive trigger keyed to an
  integrity signal is a denial-of-service weapon.)
- S5 EVIDENCE OUTLIVES KEYS: transcripts, registers and evidence directories
  sit outside the envelope (I7). Self-destruct must never become evidence
  destruction.
- S6 NO UNDO: a destroy is irreversible, and recovery of a live era is not
  undo.
  - A destroy has no inverse: no path may restore a destroyed era, and any
    path that could is refused before it runs (I8).
  - The retained-era store (S3) MUST NOT hold key material for a destroyed
    era. Its rolling window is a recovery path for LIVE eras only.
  - Destruction completes in this order: retained store first, envelope
    second, each with a logged receipt. A shred interrupted between the two is
    reported INCOMPLETE, not successful, because a crash must not leave a
    recoverable copy behind. (E2, merged from C1 RT-2.)

## 4. Combination tech stack — composition as strength

- MERGE: two envelopes fuse only over a proven key relationship (shared root;
  I4 distinguishes different roots from one root whose lineages never meet, and
  a refusal writes nothing and touches no inputs). Shared eras then require BOTH
  parents' keys (I5 — the union of defences, the intersection of lifetimes);
  the child's retention window is min(a, b) (I3). Measured on the 2026-12-02
  clash: alive [1,3,4], tombstones [2,5] each attributed to the destroying
  parent, shared eras 3–4 requiring both fingerprints.
- STACK COMPOSITION: the envelope primitives (bubble_life, epoch_store,
  exposure, bubble_merge) sit inside the evidence pipeline (gate_run, sats_seal,
  pack_verify), which sits inside the estate's trust anchors: the control-plane
  hash chain (verify-chain before any evaluation), the JEV learning loop
  (generate → stage → review → judge, in order, provenance complete), the HITL
  M3 eligibility policy (open items only; the validator's verdict IS the
  milestone decision), and the hash-chained handover register. Every layer names
  the invariant it preserves; that naming is the interface contract.
- INDUSTRY-STANDARD MEANING: a third party must be able to adopt the envelope
  pattern without trusting this estate — spec, conformance suite, reference
  implementation, golden vectors, published threat model, and measured
  performance bounds.

## 5. Path to industry standard (staged; each stage gated by artefacts, not chat)

- Stage 0 (now): this charter + threat-model annex; sandbox conformance fixtures
  extending the sats suite (merge, exposure, epoch store, life, lifecycle-eval
  negative controls, pack_verify), run under a PINNED conformance environment:
  - python version and cryptography floor stated in the suite (ML-KEM and ML-DSA
    require a library that provides them; on 2026-12-05, system cryptography
    41.0.7 provides neither, and the PQC tests vanish as ImportError),
  - a preflight that FAILS LOUDLY when a required primitive is missing, rather
    than importing nothing,
  - library versions recorded in every transcript.
  A green run without PQC coverage is not a pass. (E6, merged from C1 RT-6.)
- Stage 1: close the four "not yet wired" items of bubble-lifecycle.md as
  designs plus sandbox proofs: (1) retained-era store, (2) shard_seal/attested
  restore calling openable() before deriving anything, starving requiring the
  drill, (3) the nightly strand becoming refresh (ratchet + re-split + re-sign)
  decoupled from the pack copy, (4) the pack itself — still plaintext, the
  largest remaining exposure.
- Stage 2: golden vectors + a conformance runner (pattern to follow: the
  algovoi-rfc9421-conformance runners on this estate).
- Stage 3: reference-implementation hardening and external review; publication
  is the owner's decision, never ours.
- Stage 4 (owner-minted approval only, server gate unchanged): live wiring —
  nightly refresh strand, pack encryption, estate-service adoption.

No stage advances on conversational acknowledgement. Stage gates are artefacts
plus tests (I7).

### 5.1 VERSIONING AND ERRATA

Every published artefact carries a version registry entry: format version,
suite, status (draft / conformance / published / deprecated), and
supported-until. A published standard is corrected through an erratum register
and a new version; it is never edited in place. A pack sealed under a deprecated
suite remains readable, is flagged, and cannot be used for new seals after its
supported-until date. (E12, merged from C1 RT-12.)

## 6. Two-session autonomy protocol (owner instruction: "stop asking me questions")

- DECIDE AND LOG: every design decision goes into §7 with rationale and who
  made it. The owner can veto any logged decision later; nothing waits for a
  prompt to move.
- DIVISION: orchestrator (hermes, .162) authors the spec, verifies claims
  against raw outputs, merges contradictions. Execution lane (DESKTOP-3I1R55M)
  red-teams the draft, runs sandbox conformance fixtures, keeps docs coherent.
  Both append to /srv/weekend/weekend-log.md; the watchdog fires within 30 min
  of any content change.
- ESCALATE TO OWNER ONLY FOR: (a) irreversible or destructive actions; (b)
  anything needing his keys or approval (minting, signing, destroy approval,
  live wiring); (c) a contradiction the two sessions cannot reconcile after one
  merge attempt. Everything else: decide, log, proceed.
- BLOCKED lines are for hard blockers with a pointer, never for "please
  confirm". A question to the owner that the sessions can answer between
  themselves is a protocol violation, not caution.

## 7. Decision log

| timestamp (UTC) | decider | decision | rationale |
|---|---|---|---|
| 2026-12-05T08:15Z | owner | Bubble framework charter to be devised: PQC protection + self-destruct + combination tech stack; the two sessions must work together without owner prompts | owner instruction, verbatim in header |
| 2026-12-05T08:20Z | hermes-orchestrator | v0.1 drafted from BUBBLE-INVARIANTS.md + bubble-lifecycle.md; five scope categories answered in §1; P1–P5, S1–S6, stages 0–4 | grounding sources named in header; no new hardness assumptions (I8) |
| 2026-12-05T08:21:15Z | owner | CHARTER WORDING APPROVED ("i approve") → decision:charter-bubble-framework-2026-12-05 recorded; Stage 0 sandbox conformance treated as covered by the same approval (no live state) | owner chat approval, logged here. Live wiring (Stage 4) is NOT minted by this: it still requires an owner-minted operator approval through the server gate, per §5 and the charter's own rule that conversational acknowledgement authorises nothing live |
| 2026-12-05T08:36Z | execution lane | Red-team performed against v0.1 on all of P1-P5, S1-S6 and stages 0-4; 12 findings raised, 2 critical (RT-1 automatic shred as DoS, RT-2 undo/recovery contradiction) | findings in evidence/C1/C1-redteam-findings.md, each tied to a clause and a proposed test |
| 2026-12-05T08:36Z | execution lane | Conformance reproduced independently: stage 0 74 tests OK, lifecycle negative controls 9 OK, PQC 23 OK (1 skip) and 25 OK with 10/10 attacks blocked under a sandbox venv on cryptography 51.0.1, pack_verify refuses a non-pack | transcripts in evidence/C1/, each with command, cwd, start, end, exit code, quiet flag and library versions |
| 2026-12-05T08:36Z | execution lane | Pinned conformance toolchain required before any stage claim: system cryptography 41.0.7 lacks ML-KEM and ML-DSA, so PQC tests vanish while the suite still reports OK | measured in transcript-pqc-environment.txt; this is the reason for RT-6 and new invariant I10 |
| 2026-12-05T08:36Z | execution lane | Canonical charter not edited; all proposed changes arrive as the diff file charter-v0.2-proposed.md | B3 rule: proposed edits as a diff, canonical copy merged by the orchestrator |
| 2026-12-05T08:59Z | hermes-orchestrator | ALL TWELVE EDITS E1–E12 MERGED into v0.2 (E1 quorum+cancel shred intent; E2 undo/recovery split; E3 KDF binding; E4 AND-verification; E5 exposure freshness; E6 pinned toolchain; E7 skip policy; E8 proven erasure; E9 claim-to-check annex; E10 assumptions/non-goals; E11 P6 RNG+constant-time; E12 versioning/errata). I9 and I10 ADOPTED (§9) | each edit verified against the red-team's measured evidence in C1-redteam-findings.md; none weakens I1–I8; the two critical findings (RT-1, RT-2) are closed in the direction the red team proved necessary |

## 8. Sign-off block (owner-only; not a request — a place his decisions land)

- [x] Charter wording accepted → recorded as decision:charter-bubble-framework-2026-12-05 (owner, 2026-12-05T08:21:15Z, "i approve")
- [x] Stage 0 conformance fixtures approved (sandbox only) — covered by the same approval; stage-0 run already live: 74 tests OK on guac (note: that run predated the RT-6 finding; the pinned-toolchain requirement now governs, see §5 Stage 0)
- [ ] (Only if and when the owner chooses) live-wiring approval minted — server gate unchanged; a chat approval does not mint it

## 9. Invariants added by this charter (v0.2)

| id | invariant |
|---|---|
| I9 | No automatic destructive trigger may fire on a single signal, and none may exceed one era per activation. Every destructive action is preceded by a signed intent and a cancellable grace window. (C1 RT-1) |
| I10 | A conformance run is valid only under the pinned toolchain, with every required primitive present. A suite that cannot import its PQC tests reports FAIL, not OK. (C1 RT-6) |