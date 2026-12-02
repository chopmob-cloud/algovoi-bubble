# Pipeline plan — plan / build / validate / security across .239 and lanes 8020, 8021

Date: 2026-12-02. Owner directive: run the four stages across the .239 model host and both worker
lanes, with evidence at each gate. Every stage below names the artefact, who builds it, the gate that
decides it, and what "accepted" means. Nothing is accepted on a claim.

## Stage 1 — PLAN (me, this document)

Deliverable: this plan plus three written contracts (`jobs/review/*.md`) and three gates
(`jobs/review/test_*.py`). The gates are written before any lane runs, so the lane builds against a
fixed acceptance, not against a description.

| job | lane | artefact | gate | why the estate needs it |
|---|---|---|---|---|
| `merge-cli` | 8020 | `sats/merge_cli.py` | `test_merge_cli` (7) | the fusion rules exist as a library; an operator cannot ask a question or fuse two bubbles without writing Python |
| `stage-manifest` | 8021 | `sats/stage_manifest.py` | `test_stage_manifest` (10) | a ledger records stages; nothing reads it back and says which stage has no evidence behind it |
| `security-suite` | 8020 | `sats/security_suite.py` | `test_security_suite` (11) | red-team suites are run by hand; a silent or test-less suite currently looks like a pass |

Acceptance for the plan stage: the three gates exist, fail against an empty `sats/`, and each gate's
contract is reproducible from its `.md` alone.

## Stage 2 — BUILD (.239 via lanes 8020 and 8021)

Each job is dispatched to its lane with its gate attached and up to 2 repairs; the lane writes one
file. `run.py` promotes a job's output into `sats/` **only** through `promotion.promote`, which runs
the gate against the installed candidate and rolls back byte-for-byte on refusal. A gate that prints
nothing, or runs no tests, is a refusal.

Acceptance: three `PROMOTED` lines, three gates green in `sats/`, no `.pre-promote` residue.

## Stage 3 — VALIDATE (me, on the whole estate)

1. `python -W ignore -m unittest discover -p "test_*.py"` in `sats/` — the full suite, twice.
2. `python sats/referenced_files.py --exceptions docs/REFERENCED-FILES.md . docs/*.md` — every file a
   doc names exists.
3. `python sats/pack_verify.py ../archive/2026-12-01` — the day pack still verifies, with the security
   stage now correctly reported as unevidenced (see below).
4. `python sats/stage_manifest.py ../archive/2026-12-01/ledger.jsonl` — the new read-back view.

Acceptance: suite green twice; citation check exits 0; pack verdict unchanged from the errata; the
stage view names the one stage that has no transcript.

## Stage 4 — SECURITY (lanes' tool, my judgement)

1. `python sats/security_suite.py` — both red-team suites, with per-suite counts.
2. `python sats/security_suite.py "merged-only=python -m unittest test_bubble_merge"` — must return
   INCONCLUSIVE, proving "nothing measured" cannot pass.
3. Fusion refusals re-proved through the CLI: different roots, divergent paths, no output directory.

Acceptance: `PASS — 10 attack(s) blocked`; the unmeasured run exits 1 and says so; both refusal kinds
keep their own sentence.

## What this pipeline does not do

No signed seal (needs the operator key), no pack rebuild (that is a separate transaction), and no
writes outside `sats/`, `docs/`, `jobs/`, `work/`. Retention and autonomy are untouched.
