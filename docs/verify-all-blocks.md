# The unenforced tail, and how fuzzing found it

Everything in Phase D so far was gated by attack lists I wrote by hand. This round replaced the list
with a generator — and the generator immediately found a hole that every hand-written attack missed.

## What the fuzz harness found in 40 cases

`sats_seal.verify` decides:

```python
overall_ok = (risk <= tau) and all(chk["ok"] for chk in checks) and (stage_order_seen == REQUIRED_STAGES)
if require_reproductions:
    overall_ok = overall_ok and not reasons
```

`checks` is appended **only** inside the `kind == "stage"` branch. Reproduction blocks never reach it.
Reproductions are appended after the stage sequence, so they are the tail of every ledger — and
`verify_bubble` calls `verify(..., require_reproductions=False)`, so `reasons` were ignored too.

Measured on a 14-block ledger (7 stages, 7 reproductions):

| mutation on the final block | verdict | internal reasons |
|---|---|---|
| `host` → `attacker` | `ok: True` | `block_hash mismatch at index 13; signature verification failed at index 13` |
| `ts` → `"…-x"` | `ok: True` | same |
| `residual_risk` → `0.9` | `ok: True` | same |
| `block_hash` → flipped first digit | `ok: True` | `block_hash mismatch at index 13` |

The verifier reported the failure and returned success in the same object. The ledger root — the last
block's `block_hash`, which the manifest pins — was rewritable at will, and any bubble built on such a
ledger still verified.

Earlier rounds missed it for a structural reason: every hand-written attack mutated a **stage** block
or a file, and every fixture ledger I wrote put the interesting blocks first.

## The fix

- one `checks` entry per block, whatever its kind: `{"index", "kind", "stage", "ok"}`;
- `reasons` is authoritative — a non-empty `reasons` list means `overall_ok` is false, whether or not
  `require_reproductions` is set;
- `require_reproductions` keeps governing the reproduction *count* policy only, never whether an
  integrity failure is enforced.

Two fixture builders had been interleaving stages and reproductions (`stage, repro, stage, repro…`),
which the old code silently tolerated because the ordering reason was never enforced. They now build
`stages → reproductions`, like the live pipeline does. The real archive was already in that shape and
still verifies — the fix does not invalidate any existing evidence.

## The harness itself

`fuzz_verify.py` runs `cases` seeded cases, each: build a signed ledger → assert pristine verifies →
apply one mutation → assert the verdict flips. Mutations rotate across field mutation, stage-sequence
truncation and byte corruption. `verifier=` is injectable, which is how the gate proves the harness
isn't vacuous: point it at a function that always returns `ok: True` and the report must be a failure;
point it at one that always refuses and the failures must include the pristine direction.

Deliberate non-assertion: dropping trailing reproduction blocks is only detectable against a pinned
ledger root, so the harness does not claim `verify` should catch it. A harness that asserts things the
code cannot see is as dishonest as one that asserts nothing.

## Evidence

| item | local | 8020 | 8021 |
|---|---|---|---|
| `test_verify_all_blocks` | 10/10 | 10/10 | 10/10 |
| `test_fuzz_verify` | 10/10 | 10/10 | 10/10 |
| full suite | 189/189 | 189/189 | 189/189 |
| real archive | `PASS` | `PASS` | — |
| fuzz, 60 cases, seed 2026 | `ok`, 60 distinct ledgers, 12.1 s | | |

Controls that failed as designed: checks appended only for stage blocks (6 failures); `overall_ok`
computed without `reasons` (the same 6); a truncated module (syntax error, rejected by the dispatch
gate); a harness with an always-true verifier (gate red).

## Ordering of the work

The fuzz harness was gated and dispatched **after** the verifier fix it discovered, not before: the
gate for `fuzz_verify.py` requires it to be honest, and honesty is only demonstrable against a
verifier that does its job. The first dispatch of the verifier fix failed three repairs because the
accept ran all 46 supplied modules and the lane kept truncating the 800-line module; narrowing the job
to `sats_seal.py` plus its gate produced a passing fix first attempt. Full-tree validation stayed with
the orchestrator.
