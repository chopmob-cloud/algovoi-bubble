# Bubble invariants

Bubble is a *composition* of existing primitives — an HKDF era ratchet, AES-GCM, ML-KEM, a threshold
split and crypto-shredding — arranged as a biological envelope rather than as a single ciphertext with
one key and one lifetime. Nothing here introduces a new hardness assumption, and nothing here is
allowed to quietly become a standard model with a different name.

These are the properties that must survive every change. Each names the code that enforces it and the
check that fails if it is removed.

## I1 — The era is the unit of risk, and a shredded era never returns

Risk is carried per era, not per message. Destroying an era destroys every message in it, and no later
operation may resurrect one.

* Enforced: `epoch_store.EpochStore` keeps a `destroyed` index and excludes those eras from `eras()`;
  `bubble_merge.merge` takes the union of both parents' destroyed sets and copies **nothing** for them.
* Checked: `test_bubble_merge.StrengthTests::test_an_era_destroyed_on_either_side_stays_destroyed`,
  `test_destruction_wins_in_either_order`, `test_a_merge_cannot_resurrect_an_era`.

## I2 — Exposure is bounded by the eras still retained

The exposure report states what an adversary holding the retained eras can read. It is the only honest
form of a permanence claim: a number with a command behind it.

* Enforced: `exposure.report(eras, break_kind=...)`.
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
  for shared eras, and `single_parent` for eras only one side held.
* Checked: `StrengthTests::test_a_shared_era_needs_both_parents`, `ProvenanceTests::test_a_one_sided_era_is_named_as_such`.

Measured on a two-bubble clash (2026-12-02): sibling bubbles from a shared root, eras 1–4 and 3–5 with
2 and 5 shredded → merged bubble alive `[1, 3, 4]`, tombstones `[2, 5]` each attributed to the parent
that destroyed them, shared eras 3 and 4 requiring both fingerprints, window 30 (both parents were 30 in this
sample; the rule is the minimum, and `test_retention_takes_the_shorter_window` holds it at 30 vs 7).
A stranger with a different root was refused with `different roots: … — these bubbles descend from
different keys and cannot merge`, and no output directory was created.

## I6 — The envelope evolves; it is not a fixed algorithm

Each era's key comes from a ratchet, and the ratchet cost is measured rather than assumed. Deriving
era 200 from a fresh seed is 199 ratchet operations: the committed run in
`evidence/bench-bubble-20261204.json` records 2.9640 µs per step and a scaling ratio of 3.7 for 4x
the depth, inside the asserted band (2.5, 6.5). Evolution is what keeps the design a living envelope
instead of a static scheme whose compromise is permanent.

* Enforced: `bubble_life.ratchet` / `key_at` / `advance`.
* Checked: `bench_bubble` records the numbers; `test_bench_bubble` asserts the linear band and the
  exact work count, not a machine-specific timing. `test_benchmarks_doc` asserts that the figures
  quoted in `docs/BENCHMARKS.md` still equal that JSON, and that every document attributing a
  per-step figure or a scaling ratio to that JSON quotes its real value.

## I7 — Evidence, not confidence

A stage is not passed because a tool was invoked. Every stage log carries its command, working
directory, start and end timestamps, exit code and an explicit `quiet` flag; an empty or missing
transcript is refused at seal time.

* Enforced: `gate_run.run_gate`, `sats_seal.add_stage`, `pack_verify` (`EMPTY_FILE`, `REPRO_UNHASHED`).
* Checked: `test_gate_run` (20 tests), `test_pack_verify` (32 tests), and the live errata in
  `archive/2026-12-01-errata/PACK-ERRATA.md`.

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

## Verifying the whole set

    cd sats
    python -W ignore -m unittest test_bubble_merge test_exposure test_epoch_store test_bubble_life
    python -W ignore -m unittest discover -p "test_*.py"
    python pack_verify.py ../archive/2026-12-01
