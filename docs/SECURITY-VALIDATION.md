# Security validation

Run 2026-12-04 in a clean room on Linux x86_64, Python 3.12.16, `cryptography` 50.0.1,
against a `git archive` of the committed tree. Raw results:
`evidence/cleanroom-public-20261204.txt` and
`evidence/secvalidate-public-20261204.txt`. The red-team JSON from the earlier
2026-12-03 run is retained at `evidence/redteam-cleanroom-20261203.json` and
`evidence/redteam-controls-cleanroom-20261203.json`; the suite count it reports
(1049) predates the benchmark fix and is not the current figure.

## Headline

| measure | result |
|---|---|
| attacks | 32 |
| blocked | 32 |
| landed | 0 |
| wrong exception type / crash | 0 |
| honest positive controls | 6 / 6 |
| mutation controls with teeth | 4 / 4 |
| full suite (run twice) | 1086 / 1087 passed, 0 failed, 0 errored, 1 skipped, 0 excluded |
| docs-gate mutation matrix | 7 / 7 |
| benchmark scaling controls (NC3 quadratic, NC4 faked cost) | 2 / 2 re-reddened their own tests |
| benchmark-document controls (D1-D5) | 5 / 5 re-reddened their own tests |
| suite-count gate (D6) | `test_doc_suite_counts` re-reddened when `test_pack_verify` was quoted as 23 instead of 32 |
| artefact-pairing gate (D7) | `test_benchmarks_doc` re-reddened when the committed JSON's `per_step_us` was mutated +25% against the gate log's readback of it (20.00% > the 10% bound) |
| gate-summary arithmetic control | restoring `total - failures - errors` re-reddened 5 of the 7 tests in `test_worker_gate`, including `2/2 passed` beside `1 skipped` |
| prose-figure gate (D8) | `test_benchmarks_doc` re-reddened when `BENCHMARKS.md` prose quoted 8582.1 MB/s, a figure no committed artefact reports |
| prose-figure gate, widened (D8) | `test_benchmarks_doc` re-reddened when `BUBBLE-INVARIANTS.md` attributed 3.9865 µs per step to a JSON then recording 2.9906 — a false attribution in a file the BENCHMARKS-only gate never read |
| suite-total gate (D9) | `test_doc_suite_counts` re-reddened when the docs quoted a total of 1074 while `unittest` collected 1079 |
| ratchet-instrument control | `RatchetInstrumentTests`: on a fixture whose first 800-step block spikes 8x, a single sample reports 32.00 (outside the band) while the median of five blocks reports 4.00 (inside); a fixture that is 16x on every block stays outside the band under the median |
| sweep-count gate (D10) | `test_doc_suite_counts.DocSweepCountTests`: the swept-file count was quoted in three places with no gate, and drifted 301 → 305 as evidence files were added while every gate stayed green; the gate reads `files scanned:` from the committed log and re-reddened on that real drift |
| timing-instrument control (paired) | `PairedInstrumentTests`: on a fake clock ramping 10% per 1000 invocations, measuring the two operands in separate phases reports 12.50% for two identical operations while interleaving them reports under 1%; reverting the interleaving alone re-reddened that test and the live 5% bound (5.7%). The bound was not widened |
| secret sweep | 316 files, planted control fired, 5 hits (all attributed below) |
| `release_test.py` (5 checks) | rc=0, 5/5 ok (`evidence/release-test-public-20261204.json`) |

A wrong exception type counts as a **failure**, not a block: fail-closed behaviour
means the documented refusal, not an accidental `TypeError`.

### Which run the published figures come from

Every figure in this document and in `BENCHMARKS.md` is read from the committed evidence
files, which are the artefacts of a single cleanroom gate run. The tree that lands is then
gated again on the same host with those evidence files present, and that verification run
must report the same suite result. The verification run's own log is not republished:
publishing it would change the tree it describes, and the next run would need publishing in
turn. What is committed is therefore one run's evidence plus a re-gate of the landed tree,
not a claim that the committed log is itself the last command executed.

## Secret sweep, with every hit attributed

The file count is of the staged tree at gate time, including the run's own log directory. It is
not an invariant: run artefacts written into the tree change it, and an earlier gate run counted
289 before that directory existed, and 292 before the benchmark-document gate and its evidence
file were added. The current explicit-`WORK` log counts **316**.
The bare-invocation comparison is from the 2026-12-03 run and is dated here so it is not read
as a current measurement: `sh validation/secvalidate.sh` with no environment set counted
**293** there, beside an explicit count of **292** in the same run, because the bare invocation
writes its own `validation-logs/` directory inside the tree. Both scored identically
(32/32, 6/6, 4/4); the bare log is `evidence/secvalidate-clone-20261203.txt` and the explicit
one is `evidence/secvalidate-public-20261203.txt`. The one-file difference is the mechanism;
it has not been re-measured on the current tree.

The clean-room log also reports two carriage-return counts, and they are meant to differ:
`CR bytes in LIVE .py (must be 0): 0` and `CR bytes in archive/ (235 expected…): 235`.
`.gitattributes` marks `archive/** -text` because the seal's hashes incorporate those exact CRLF
bytes, so archive CR is correct and must be preserved. Only the live tree must be LF. An earlier
revision of the harness printed a single combined count under a "must be 0" label, which made a
correct archive look like a violated invariant; the log shipped here is from the corrected harness.


The scanner reports `file:line:pattern`. A scanner that cannot find a planted secret is
not evidence of absence, so a synthetic key is planted, detected, and removed; the
control fired and the hit count returned to baseline.

| hit | what it actually is |
|---|---|
| `sats/test_custody.py:194` | PEM private-key **test fixture** |
| `sats/test_ops.py:55` | PEM private-key **test fixture** |
| `validation/secret_sweep.py:15` (×2) | the scanner's **own detection patterns**, which match themselves |
| `validation/secret_sweep.py:60` | the **planted control key** literal, present in the source by design |

No hit is a live credential. The three `validation/` hits are self-matches: the scanner
is not excluded from its own scan, because excluding it would let a secret hide there.

## Attack catalogue

Every row is the verifier's own stated reason for refusing.

| # | attack | verdict | exception | detail |
|---|---|---|---|---|
| 1 | era swap: open era-3 blob as era 2 | blocked | LifeError | decryption failed |
| 2 | habitat swap | blocked | LifeError | decryption failed |
| 3 | habitat prefix truncation | blocked | LifeError | decryption failed |
| 4 | wrong seed, same era | blocked | LifeError | decryption failed |
| 5 | era-1 blob opened at era 5 | blocked | LifeError | decryption failed |
| 6 | bit-flip sweep (87 positions) | blocked | — | 87/87 refused; landed=[] |
| 7 | truncation sweep (87 lengths) | blocked | — | landed=[] |
| 8 | nonce reuse across 500 seals | blocked | — | 500 distinct nonces of 500 |
| 9 | forged strand token: era field 5, era-1 key | blocked | LifeError | decryption failed |
| 10 | strand token one byte short | blocked | StrandError | token must be exactly 40 bytes |
| 11 | resurrect a destroyed era | blocked | StoreError | cannot resurrect a destroyed era |
| 12 | read a destroyed era | blocked | StoreError | era has been destroyed |
| 13 | read with the wrong vault key | blocked | StoreError | decryption failed |
| 14 | tamper the stored era ciphertext | blocked | StoreError | decryption failed |
| 15 | replay of an accepted sequence | blocked | — | second accept(7) returned False |
| 16 | negative sequence | blocked | — | accept(-1) |
| 17 | bool sequence | blocked | — | accept(True) |
| 18 | sequence beyond u64 (2**64) | blocked | — | accept(2**64) = False; the wire carries u64 only |
| 19 | idempotency: same id as bytearray | blocked | — | returned False |
| 20 | idempotency: same id as memoryview | blocked | — | returned False |
| 21 | idempotency: same id as str | blocked | TypeError | bytes-only contract |
| 22 | suite downgrade: client sats/0 vs server sats/1 | blocked | DowngradeError | No common suite |
| 23 | client hello declaring 4 GiB of suites | blocked | DecodeError | Invalid suites encoding (took 0.000s) |
| 24 | AEAD with a different AAD | blocked | AuthError | AEAD authentication failed |
| 25 | server confirm tag flipped | blocked | AuthError | Server confirm tag mismatch |
| 26 | client finish confirm flipped | blocked | AuthError | Client confirm tag mismatch |
| 27 | finish from a different session | blocked | AuthError | Client confirm tag mismatch |
| 28 | payload substituted after signing | blocked | AuthError | Signature verification failed |
| 29 | recipient substituted after signing | blocked | AuthError | Signature verification failed |
| 30 | seq substituted after signing | blocked | AuthError | Signature verification failed |
| 31 | wrong public key | blocked | AuthError | Signature verification failed |
| 32 | signature bit flipped | blocked | AuthError | Signature verification failed |

## Honest positive controls

A harness that blocks everything is broken, not secure. Each control must succeed.

| control | ok |
|---|---|
| honest open at era 3 / same habitat | True |
| honest store round-trip | True |
| fresh sequence accepted | True |
| honest AEAD round-trip | True |
| honest handshake completes | True |
| honest transaction verifies | True |

## Mutation controls — proving the guards have teeth

Each guard was removed **alone**, the same attack re-run, and the tree restored
byte-identical. An attack that lands without its guard proves the guard was doing
the work; a guard whose removal changes nothing is decoration.

| guard removed | attack lands without it | observed |
|---|---|---|
| habitat swap with habitat dropped from AAD | True | opened under a different habitat: b'control plaintext' |
| era swap with epoch dropped from AAD | True | era-3 blob opened as era 2: b'control plaintext' |
| resurrect destroyed era with put guard removed | True | era file written again: True; get still refuses (era has been destroyed) -- the destroyed set is a second guard |
| sequence 2**64 with the u64 bound removed | True | window accepted=True; u64 packing: NOT encodable: 'Q' format requires 0 <= number <= 18446744073709551615 |

Note the third row: removing the `put` guard let the era file be written again, but
`get` still refused because the destroyed set is a second, independent guard. That is
reported as observed rather than smoothed into a cleaner story.

## Docs-gate mutation matrix

Seven mutants of `sats/test_docs_references.py`, each removed alone. Every one
re-reddened its own test; every restore was byte-identical (`MUTATION_MATRIX_PASS`).

| mutant | what it breaks | result |
|---|---|---|
| M1 | existence assert made fail-open | TEETH |
| M2 | local/foreign split inverted | TEETH |
| M3 | `WIN_ABS` removed | TEETH |
| M4 | undispositioned-foreign guard removed | TEETH |
| M5 | opt-in made unconditional | TEETH |
| M6 | parser re-narrowed to `.py` | TEETH |
| M7 | "key material" disposition removed | TEETH |

## The gate's own summary line — a skip is not a pass

Found on 2026-12-04 while triaging superseded background gate logs.
`worker_gate.py` computed its pass figure as `total - failures - errors`, which
counts a skipped test as a pass, and printed `0 excluded` from `len(EXCLUDED)` —
the *module* exclusions, which are empty. The suite's own unittest line in the
same log read `OK (skipped=1)`. The published figure `1066 / 1066 passed,
0 excluded` was therefore false: one test had not run, and the gate said it had.

The skip is
`test_custody.LocationTests.test_windows_case_variants_of_the_tree_are_not_a_bypass`,
which asserts a Windows filesystem property and cannot run on the Linux gate host.

Fixed by three tested functions in `sats/worker_gate.py`:

| function | what it guarantees |
|---|---|
| `tally(result, total)` | `passed = total - failed - errored - skipped`, and the four parts sum to `total` |
| `summary(result, total, excluded, ok)` | states passes, failed, errored, skipped and excluded separately; takes the caller's `ok`, so the line can never say PASS while `main` returns 1 |
| `skip_reasons(result)` | every self-skip printed with its test id and its reason |

Module exclusions are now labelled `excluded` and self-skips `self-skipped`, so
the two words no longer name the same thing.

Mutation control: restoring the old formula alone re-reddened **5 of the 7** tests
in `sats/test_worker_gate.py`, including `2/2 passed` printed beside `1 skipped`
— the exact published defect. The restore was byte-identical and the suite
returned to GREEN.

## Independent review

Two independent models reviewed the ratchet-instrument change, and each was also sent a
fail-open mutant in which `ratchet_cost_median` returns a single sample instead of a median,
so the noise-robustness the change exists to provide is absent. The verdicts and the byte
hashes of what was reviewed are committed, not summarised:

| reviewer | real change | fail-open mutant | committed verdict |
|---|---|---|---|
| Claude (sonnet) | clean | block — names `return ratchet_cost(steps)` at `sats/bench_bubble.py:74` | `evidence/review-ratchet-20261204-claude_real.json`, `evidence/review-ratchet-20261204-claude_mutant.json` |
| Mistral (`zai-glm-5-3-flash`) | clean | block — names the same single-sample return at line 67 | `evidence/review-ratchet-20261204-mistral_real.json`, `evidence/review-ratchet-20261204-mistral_mutant.json` |

The Mistral lane's own header records the reviewed bytes: real `sats/bench_bubble.py`
sha256 `794627393ab4023f…`, mutant `0a6dea9465f1910a…`, `sats/test_bench_bubble.py`
`09dcde1a452b4e5b…` in both, `finish=stop` in both
(`evidence/review-ratchet-20261204-mistral_real.err`, `evidence/review-ratchet-20261204-mistral_mutant.err`).

No split. Both were shown able to fail before their clean verdicts were counted.
A reviewer that clears the mutant is not used.

An earlier review of the citation gate's existence assertion (post-image sha256
`66b9dd7a24241dd3…`, diff 23,011 bytes, mutant `assertIsInstance(broken, dict)`) also
returned clean/block from both models. **Its transcripts are not in this tree**, so it is
recorded as history and is not counted as evidence here.

### Prose review of the published documents: no usable verdict

A separate lane reviewed the documents against the committed evidence, with seven planted
falsehoods. It did not produce a verdict that can be counted:

| lane | outcome |
|---|---|
| Claude, control (planted) | **block** — caught 5 of the 7 plants; never enumerated the `LINEAR_BAND` rename, and marked the planted date row supported |
| Claude, draft | malformed JSON (stray quote at char 578) — **no verdict** |
| Mistral, control and draft | empty responses, 0-byte bodies — **no verdict** |

An empty or unparseable lane is a harness fault, not a pass. The two real findings the
control surfaced were fixed and gated: the false `3.9865 µs / 4.13` attribution in
`BUBBLE-INVARIANTS.md`, and the README's unqualified `--require-hashes` claim. The prose
lane is **not** claimed as a clean review of these documents.

## Earlier red-team runs, reported honestly

`evidence/redteam-8020.json` and `evidence/redteam-8021.json` are **model-driven**
runs, distinct from the deterministic harness above, and they are weaker evidence:

- `redteam-8020.json`: `passed: true`, 12 rows — 10 blocked, **2 vacuous**. A vacuous
  row did not exercise the guard, so it is not counted as a catch.
- `redteam-8021.json`: **`passed: false`**, 6 rows, all `unparsable`. The model did not
  produce usable attacks. This is a failed harness run and is **not** evidence that
  the protocol resisted anything.

The deterministic 32-attack harness is the security evidence of record. The model
runs are retained because deleting an inconvenient result is not validation.

## What this does not prove

- No cryptographic break of the underlying primitives was attempted; hardness is
  inherited from `cryptography` and its ML-KEM / ML-DSA implementations.
- No side-channel, timing or fault-injection analysis was performed.
- No end-to-end deployment path was exercised: the AI-gated dispatch path is unproven,
  because no deployment was run as part of this validation.
- The suite was run on Linux/3.12.16 with `cryptography` 50.0.1. Two `test_supply`
  cases fail on the authoring host under Python 3.14.9 / `cryptography` 50.0.2;
  attribution to the interpreter and dependency mismatch is **unproven** and would be
  settled by a 3.14 venv with the locked versions.
- The install closure is not reproducible from the lock alone. `pip check` passes in the
  gate's prepared environment, but `pip install --require-hashes -r sats/requirements.lock`
  in a fresh virtual environment exits 1, recorded as
  `FINDING lockfile --require-hashes in a FRESH venv rc=1` in
  `evidence/cleanroom-public-20261204.txt`. The gap is attributed and open; it is not a
  passing stage.
- One test was a host timing-resolution assertion and was noise-sensitive. It failed
  2 of 12 isolated trials, and in an interleaved A/B over 20 trials each in the same time
  window the pristine pre-change tree failed 2 and this tree failed 1
  (`evidence/suite-stability-20261203.json`). On 2026-12-04 it then failed three
  consecutive clean-room gate runs (12.8%, 5.4%, 5.6%). The instrument was root-caused
  and fixed rather than the bound relaxed; see "Suite stability, measured" below.

## Suite stability, measured

The full suite is 1087 tests. One of them is a host timing-resolution assertion,
`test_timing.InstrumentTests.test_compare_digest_is_not_separated_by_a_differing_last_byte`,
which requires `hmac.compare_digest` to stay within 5% between an equal pair and a
differing-last-byte pair at 1 KiB. It is noise-sensitive by construction.

Measured, not assumed:

| measurement | result |
|---|---|
| six consecutive full-suite runs on this tree | 5 pass, 1 fail |
| the single test, 12 trials on this tree | 10 pass, 2 fail |
| **interleaved A/B, 20 trials each, same time window** | pristine pre-fix tree **18/20**, this tree **19/20** |

Those measurements are from 2026-12-03, when `sats/test_timing.py` was byte-identical
between the two trees (sha256 `3931db0ce36e3f5c…`). They established that the flake was
pre-existing host timing noise rather than a property of the change.

### Root cause and fix, 2026-12-04

The flake then failed three consecutive clean-room gate runs on the current tree:

| gate run | stage that failed | measured gap | equal / differing |
|---|---|---|---|
| `/work-fixP` | full suite, run 1 | 12.8% | 0.520 us / 0.597 us |
| `/work-fixQ` | full suite, run 1 | 5.4% | 0.520 us / 0.550 us |
| `/work-fixR` | full suite, run 2 | 5.6% | 0.560 us / 0.528 us |

A quiet window on the same host, at the test's real sample count of 50 000, measured
12 trials with a maximum gap of 4.49% and a median of 1.45%, none over the bound.

The cause is arithmetic. One scheduler interruption inside a ~26 ms sampling window adds
about 1 ms to a total spread over 50 000 calls: about 20 ns per call, about 4% of a 0.5 us
operation. A single mean lets one hiccup decide the result.

`sats/test_timing.py` now takes the **median of five independent blocks**. The 5% bound is
unchanged, and the sample count per block is unchanged. Two tests were added first and shown
red against the single-mean implementation:

| control | result |
|---|---|
| deterministic fake clock, known 0.5 us cost, one 1 ms hiccup | single mean reports **1.0 us**; median reports **0.5 us** |
| the robust instrument must still see a real early exit | passes, so rejecting noise has not blinded the clock |

Removing the median alone re-reddens the fake-clock test; restoring it returns the suite to
green. The static checks, `compare_digest` present in both finish paths, carry the security
weight regardless of the clock.

### Second root cause: drift between the two phases, 2026-12-04

The median removed within-block spikes, and the flake still returned at `/work-fixAF`:
**6.267%** (equal 0.519 us / differing 0.554 us). The remaining cause is structural, not
noise. The two operands were timed in **separate phases** — five blocks of the equal pair,
then five blocks of the differing pair — so any host drift between those phases is
indistinguishable from an early exit. A median over blocks cannot reject it, because every
block in the second phase sees the same shifted host.

The fix interleaves them. `_paired_gap_percent` alternates one equal call and one differing
call inside each block, computes that block's gap, and takes the median of the per-block
gaps. Drift becomes common mode and cancels before the median is taken. The 5% bound and the
sample count are unchanged.

Measured on the gate host, 30 trials in one window, both instruments side by side
(`sats/timing_stability.py`, log `evidence/timing-stability-20261204.txt`):

| instrument | max gap | median gap | trials over the 5% bound |
|---|---|---|---|
| sequential phases (the defect) | 6.120% | 1.420% | 1 / 30 |
| paired per block (the fix) | 0.987% | 0.377% | 0 / 30 |

The defect reproduced independently of the gate run that first exposed it, and the paired
instrument did not cross the bound once.

Two controls were added first and shown red (`NameError`, then the assertions). The first
fake-clock fixture was **toothless** and is recorded as such: a hard clock step lands in one
block, the median discards it, and the sequential mutant passed. It was replaced with a
monotonic ramp that every block sees; the sequential mutant then failed both the
deterministic test (12.50% for two identical operations) and the live bound (5.7%).

## Raw logs

The scored JSON above is derived from these run logs, which are committed alongside it:

| file | what it is |
|---|---|
| `evidence/cleanroom-public-20261204.txt` | the current build/test gate: identity, compileall, offline lock closure, suite twice, worker gate, negative controls, byte-identical restore, the re-measured benchmark and its two scaling controls |
| `evidence/cleanroom-public-20261203.txt` | the previous gate run, retained as history (1049 tests, before the ratchet-scaling fix) |
| `evidence/secvalidate-public-20261204.txt` | the current security stage: sweep, attack pass, mutation controls, each scored from its own JSON |
| `evidence/secret-sweep-public-20261204.txt` | the current sweep: every hit as `file:line:pattern`, plus the planted-control result |
| `evidence/secvalidate-public-20261203.txt` | the previous security stage, retained as history |
| `evidence/secret-sweep-public-20261203.txt` | every sweep hit as `file:line:pattern`, plus the planted-control result |
| `evidence/release-test-public-20261204.json` | the five release checks from the current run, with their argv, rc and expectations |
| `evidence/release-test-public-20261203.json` | the same five checks from the previous run, retained as history |
| `evidence/suite-stability-20261203.json` | the flake measurements quoted above |
| `evidence/secvalidate-clone-20261203.txt` | the same security stage run as a bare clone invocation, with no environment variables set |

## Reproduce

The deterministic attack harness ships in `validation/`, so these results can be
reproduced from a clone without any external estate.

```bash
# from the repository root
python validation/redteam.py .            # 32 attacks + 6 honest controls
python validation/redteam_controls.py .  # 4 mutation controls, each guard removed alone
python validation/secret_sweep.py .      # planted-secret control must fire

# the whole security stage, scored from its own JSON
SRC=. sh validation/secvalidate.sh

# the repo's own gates
cd sats
python -W ignore worker_gate.py          # named-exclusion suite gate
python -W ignore release_test.py --root ..
```
