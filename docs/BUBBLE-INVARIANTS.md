# Bubble invariants

Bubble is a *composition* of existing primitives — an HKDF era ratchet, AES-GCM, ML-KEM, a threshold
split and crypto-shredding — arranged as a biological envelope rather than as a single ciphertext with
one key and one lifetime. Nothing here introduces a new hardness assumption, and nothing here is
allowed to quietly become a standard model with a different name.

Bubble is described as a biological envelope. An era is the unit of risk, a
habitat is a digest of the chain a key belongs to, the envelope evolves by
ratchet, and fusion requires a proven shared root. The origin framing is in
[`BUBBLE-CHARTER.md` §0.1](BUBBLE-CHARTER.md#01-origin-and-vocabulary); the
invariants below are the normative text.

These are the properties that must survive every change. Each names the code that enforces it and the
check that fails if it is removed.

> **Scope.** As of v0.8.0 the modules named below ship in `src/` with their tests
> in `tests/`: `bubble_merge.py`, `bubble_conform.py`, `bubble_kat.py`,
> `epoch_store.py`, `bubble_life.py`, `gate_run.py`, `sats_seal.py`,
> `pack_verify.py`, `exposure.py`, `exposure_report.py`, `x448_agility.py` and
> `shamir_split.py`. The commands in this document can be run from a repository
> clone. Stage 4 live wiring is not part of this edition and is adopter-owned under the adopter's own governance.

## I1 — The era is the unit of risk, and a destroyed era is refused and not resurrected by storage or merge

Risk is carried per era, not per message. Destroying an era destroys every message in it through the normal
store and merge paths, and no later store or merge operation may resurrect a destroyed era. For keys made by
`EpochStore.create()` the stored copy is the only copy and a retained root seed cannot rederive it; for a
legacy derived key a retained root seed can still rederive the era key, and `EpochStore.put()` imports a
caller-supplied key without provenance; see `docs/ERA-VS-KEYS.md`.

* Enforced: `epoch_store.EpochStore` keeps a `destroyed` index and excludes those eras from `eras()`;
  `bubble_merge.merge` takes the union of both parents' destroyed sets and copies **nothing** for them.
* Checked: `test_bubble_merge.StrengthTests::test_an_era_destroyed_on_either_side_stays_destroyed`,
  `test_destruction_wins_in_either_order`, `test_a_merge_cannot_resurrect_an_era`.

## I2 — The store exposes only retained eras; legacy derived keys are not bounded by that store

The exposure report states what an adversary holding the retained eras can read from the store. It is a
store-path measure only: under legacy derivation, a retained root seed or an earlier era key can still
derive later eras, so no one-era cryptographic bound exists for those keys; `EpochStore.create()`
keys are random and independent. See `docs/ERA-VS-KEYS.md` and `tests/test_era_characterisation.py`.

* Enforced: `exposure_report.make_report` computes `exposed = eras - destroyed` (owner ruling F-3), so a destroyed era is never counted as exposed.
* Checked: `test_exposure*` in the suite; the live figure is regenerated, never typed.

## I3 — Fusion never extends a lifetime

When two bubbles fuse, the child's retention window is the shorter of the two.

* Enforced: `bubble_merge.merge` writes `window = min(a, b)`.
* Checked: `test_retention_takes_the_shorter_window`.

## I4 — Fusion requires a proven key relationship

Two bubbles may fuse only if their lineages share a root. An unrelated bubble is refused, and the
refusal distinguishes the two ways that can happen — different roots, or one root with lineages that
never meet — because those are different facts about the estate.

* Enforced: `bubble_merge.clash` / `merge`; a refusal writes nothing and does not touch its inputs.
* Checked: `RelationshipTests::test_the_two_kinds_of_no_read_differently`,
  `RefusalTests::test_a_refused_merge_writes_nothing`, `test_a_refused_merge_does_not_touch_its_inputs`.

## I5 — A shared era needs both parents' keys

This is why a merge makes the envelope **stronger**, and it is the property to protect. After fusion,
an era that both parents held is recorded as requiring both lineages' keys: breaking one parent alone
reads nothing that is shared. The union of defences, the intersection of lifetimes.

* Enforced: `bubble_merge.merge` writes `requires[era] = [parent-a fingerprint, parent-b fingerprint]`
  for shared eras (one fingerprint only when both parents carry the same full lineage path: it is
  the same key, so a shared leaf spelling between distinct lineages keeps both), and `single_parent`
  for eras only one side held (keyed by path end; a same-lineage merge combines both sides' eras
  under that key, and two distinct lineages that share a leaf spelling are keyed by their
  JSON-encoded full paths so neither side is overwritten).
* Checked: `StrengthTests::test_a_shared_era_needs_both_parents`, `ProvenanceTests::test_a_one_sided_era_is_named_as_such`,
  `MergeBindingAuthorityTests::test_same_lineage_summary_keeps_both_sides_and_one_fingerprint`,
  `::test_distinct_lineages_sharing_a_leaf_name_stay_two_parents`.

A merge therefore takes the union of the two destroyed sets, attributes each tombstone to the parent
that destroyed it, and records both fingerprints against every shared era (one only when both parents
carry the same full lineage path). A bubble with a different
root is refused with `different roots: … — these bubbles descend from different keys and cannot merge`,
and the refusal creates no output directory and does not touch its inputs.

The retention rule is the minimum of the two parents' windows (I3). Where both parents carry the same
window the child carries that window; the test suite exercises the unequal case as well.

## I6 — The envelope evolves; it is not a fixed algorithm

Each era's key comes from a ratchet, and the ratchet cost is measured rather than assumed. Deriving
era 200 from a fresh seed is 199 ratchet operations: the committed run in
`evidence/bench-bubble-20261204.json` records 3.9865 µs per step and a scaling ratio of 4.13 for 4x
the depth, inside the asserted band (2.5, 6.5). Evolution is what keeps the design a living envelope
instead of a static scheme whose compromise is permanent.

* Enforced: `bubble_life.ratchet` / `key_at` / `advance`.
* Checked: `bench_bubble` records the numbers; `test_bench_bubble` asserts the linear band and the
  exact work count, not a machine-specific timing. `test_benchmarks_doc` asserts that the figures
  quoted in `docs/BENCHMARKS.md` still equal that JSON.

## I7 — Evidence, not confidence

A stage is not passed because a tool was invoked. Every stage log carries its command, working
directory, start and end timestamps, exit code and an explicit `quiet` flag; an empty or missing
transcript is refused at seal time.

* Enforced: `gate_run.run_gate`, `sats_seal.add_stage`, `pack_verify` (`EMPTY_FILE`, `REPRO_UNHASHED`).
* Checked: `test_gate_run` and `test_pack_verify`, both inside the shipped v0.5.0 suite
  reported in `evidence/cleanroom-v0.5.0-20261217.txt`. The errata record they exercise
  was kept in the earlier private source tree and is not part of this repository.

## I8 — Do not collapse bubble into the standard model

The standard model fails in exactly the way this design exists to survive: one key, one lifetime, one
catastrophic event. Any change that moves bubble's security onto "the standard primitive holds" —
a fixed algorithm with a single long-lived key, a retention window that only grows, a merge that
fuses unrelated bubbles to gain access, a shredding path that can be undone — is refused, however
convenient it looks.

* Enforced by review, not by code: this document, and `referenced_files` keeping claims tied to
  artefacts that exist.
* Checked: every change to `bubble_life`, `epoch_store`, `exposure` or `bubble_merge` cites the
  invariant it preserves, in the commit message and in the gate.

## I9 — Destruction is deliberate, quorum-gated, and never automated by a single signal

An era's destruction is a signed intent naming exactly one era, and it executes only when every one
of the following holds: the intent carries a valid signer signature; it names exactly one era; it
carries at least two signals from *distinct, registered* verifier keys that all name the same failed
ledger (quorum, closing RT-1 automated shred as a denial-of-service weapon); the grace window has
elapsed on a clock that never runs backwards; no signed owner cancellation is recorded; and the era
is not already destroyed. Anything missing is refused with a reason, and a refusal writes nothing and
touches no input.

* Enforced: `shred_intent.py` — `evaluate()` applies the checks in order and refuses on the first
  unmet one; `_signal_ok()` checks a signal's shape (fail verdict, non-empty verifier id, non-empty
  observation digest), and `_bound()` separately verifies the signal's signature under the key
  registered for its verifier id, so an unsigned self-declared identity never counts.
* Checked: `test_shred_intent.py`, `test_shred_quorum_keys.py` and `test_grace_bounds.py`, all in
  the shipped suite. The `mutation_harness.py` mutant `M04-verdict-string-flip` proves the verdict
  literal is load-bearing (the suite fails when `FAIL_VERDICT` no longer equals `LEDGER_FAIL`).

## I10 — A host without the primitive refuses; it does not pass quietly

A run is valid only when every required primitive is importable and usable. A toolchain that
cannot provide ML-DSA or ML-KEM reports FAIL with exit 2, never OK and never a skip, so a green
gate cannot be bought by installing less.

* Enforced: `bubble_conform.py` (exit 2 on a missing or unusable primitive, naming what is
  missing) and `bubble_kat.py` (an absent fixture set is refused with exit 2 rather than
  reported as zero failures).
* Checked: `test_bubble_conform.test_missing_primitive_fails_not_skips` and
  `test_kat.test_missing_fixtures_gate_refuses`, both in the shipped suite.

## Verifying the whole set

These commands run from the repository root against the shipped suite. The v0.5.0
clean-room record is `evidence/cleanroom-v0.5.0-20261217.txt`.

    PYTHONPATH=src python -m pytest -q tests test_sats.py
    PYTHONPATH=src python -m unittest discover -s tests
    PYTHONPATH=src python tools/private_core_mutation_check.py
