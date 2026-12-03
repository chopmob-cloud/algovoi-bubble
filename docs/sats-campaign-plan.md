# SATS hardening campaign — orchestration plan

**Rule of the campaign:** .239 builds, 8020/8021 prove. Nothing is accepted on a local run alone,
and nothing enters the seal without a reproduction transcript from both workers.

## Pipeline (every item, no exceptions)

1. **I write the gate first** — the acceptance test is authored before the artifact, includes at
   least one positive control (the gate must fail when the property is deliberately broken), and
   `make_job --check-red` must show rc=1 with no deliverable.
2. **.239 builds** on the `gpt-oss:120b` lane, one file or a tight set, no repairs unless the brief
   was wrong (then fix the brief, not the model's output).
3. **I verify the artifact myself** — diff it, read the risky lines, run the gate locally.
4. **Dispatch to 8020 and 8021** — identical sha256 on both hosts before any gate runs; the gate
   runs there, its transcript is written to `sats/logs/`, and a non-zero rc is a FAIL, never a retry
   with a softer gate.
5. **Seal** — stage block on `cg66`, reproduction block per worker, `strict k=2` must pass.
6. **Fail closed** — if a worker is unreachable, the item is BLOCKED, not PASS. If the ledger fails
   to verify, the item does not land.

## Coverage matrix

| # | Angle | Artifact | Gate (what must fail before it can pass) | Evidence |
|---|---|---|---|---|
| T1 | Portability | `sats_seal.py` v1.3 | ledger moved to another directory still verifies; legacy absolute paths still work; a missing transcript fails | strict verify on 8020/8021 |
| T2 | Wire conformance | `sats_vectors.py` | golden envelopes rejected on any field byte flip; encode/decode byte-exact over 200 generated envelopes | both workers |
| T3 | Differential parsing | `sats_refparse.py` (independent parser from the spec) | 5 000 mutations: core and reference must agree on accept/reject, or the case is flagged | both workers |
| T4 | State machine | `test_state.py` | replay, out-of-order finish, duplicate finish, stale session, concurrent sessions all rejected with the right error class | both workers |
| T11 result | **DONE, with a caveat** (2026-12-03) | `redteam_models.py` + `test_redteam_models.py` 11/11. phi3:latest on 8020: 12 attempts, 10 blocked, 2 vacuous, **0 breaches**. bonsai-2:9b on 8021: 6 attempts at `num_predict=900` all exhausted the budget inside `thinking`; a single 4096-token probe returned one vacuous mutation after 325 s. Attack generation is real but not useful at that cost, so the matrix is met for one model and honestly unmet for the other. Two harness bugs were found doing this (reading only `response`; scoring padded JSON `unknown`) and both are now pinned by tests. |
| T4 result | **DONE** (2026-12-03) | `test_state.py` 10/10 on host and both workers (847 OK). Scoped to the state that exists — `ReplayWindow` and `IdempotencyStore`; no session object, so the session wording is dropped rather than a type invented to satisfy it. Two real defects found and fixed in `sats_core.py`: a negative sequence entered the window as fresh (the wire is u64, so the value cannot occur but the object should not accept what it cannot represent), and `IdempotencyStore` stored a `str` key alongside bytes, so the same transaction id in two forms would both be accepted. Both read-modify-writes now hold a lock: 'only once' was GIL luck, not a guarantee. |
| T5 | Resource bounds | `test_bounds.py` | 1 MiB+ payload, 4 GiB length prefix, 100-deep nesting, 10k-suite hello: each rejected in < 50 ms with bounded allocation | both workers |
| T6 | Known-answer tests | `sats_kat.py` | HKDF-SHA256, SHA-256/512, AES-256-GCM and ML-KEM/ML-DSA vectors from the standards must match exactly — proves the primitives are unmodified | both workers |
| T7 | Domain separation | `test_kdf.py` | different labels must never yield the same key; confirm tag must not equal any derived key | both workers |
| T8 | Downgrade matrix | `test_downgrade.py` | every suite-preference inversion raises `DowngradeError`; no silent fallback | both workers |
| T9 | Timing side channel | `bench_timing.py` | 20 000 samples of confirm-tag compare: |mean(ok) − mean(bad)| < 5 %; a deliberately non-constant-time variant must be detected | both workers |
| T10 | Supply chain | `test_supply.py` | installed `cryptography` wheel hash matches the pin; a tampered pin file fails; reproduced build yields the same artifact sha256 on all three hosts | both workers |
| T11 | Model-diverse red team | `redteam_<model>.py` | `phi3` and `bonsai-2:9b` on the workers each attempt the 8 protocol attacks; the gate counts blocked vs succeeded, and any success is a FAIL | both workers |
| T12 | Operations | `campaign.py` | worker down → BLOCKED; deploy hash mismatch → BLOCKED; seal failure → no landing | — |

## Order and rationale

T1 first (it is what makes every later ledger verifiable *on the workers*, not just here).
Then correctness (T2, T3, T4), then hostile-input bounds (T5), then crypto evidence (T6, T7, T8),
then side channels (T9), then process integrity (T10, T11), then the runner (T12).

T9 is statistical: it reports a number and a threshold, not a proof of constant time; the honest
statement stays "no measurable timing dependence at this sample size".

## Status

Measured 2026-12-02 against the tree, not against the plan. Every "DONE" below names the gate that
was run and its count; every "PARTIAL" names what the gate does **not** cover. 853 tests green,
`release_test` VERDICT PASS (5/5).

| Tranche | State | Evidence |
|---|---|---|
| T1 portability | **DONE** (2026-12-01) | v1.3 (`c900ced5a8b0d48f`); ledger built here verifies on 8020 and 8021 from a tarball with `ok=True risk=0.0442 checks=7 reasons=[]`; `test_seal test_repro test_port` = 27 tests PASS on both workers |
| T12 runner | **DONE, with a caveat found by T10** | `campaign.py` at the repo root — deploy (hash-gated), gate (transcript per host, fail closed), seal (strict k=2). Until 2026-12-03 it could not be **imported** on this edition: `import pve_deploy` at module level named a helper that only exists on the Proxmox host, so `python campaign.py` died with `ModuleNotFoundError` before parsing an argument, and the row above claimed DONE anyway. Now the import is lazy and the deploy path exits with a message naming the two workers. The deploy and gate paths themselves are still only verified where `pve_deploy` exists — that is unproven here, not proven |
| T13 red team | **DONE** | `test_redteam.py` 5/5: 10/10 attacks blocked, positive controls break under a weakened AEAD and under a replay window that accepts twice |
| T7 domain separation | **DONE** | `test_domain_sep.py` 10/10 (tags distinct, every cross-kind transplant fails, framing unambiguous, unknown kind raises) + `test_domain_wiring.py` 8/8 (a legacy signature cannot be relabelled as domain-signed; each artefact type has its own tag) |
| T14 operational exposure | **DONE** | `test_ops.py` 10/10 + `ops_audit.py`: no listener, no key material, no dynamic exec in the tree; each is proven by planting the defect and seeing it caught, plus `test_real_tree_if_present` against this tree |
| T6 known-answer tests | **DONE** (2026-12-03) | `test_kat_primitives.py` 12/12 on the host and both workers, with vectors from outside the tree: HKDF-SHA256 A.1/A.2/A.3 quoted from RFC 5869 (text cached, PRK and OKM pinned separately), SHA-256/512 FIPS 180-2 digests re-derived with `openssl dgst` (3.5.5), AES-256-GCM pinned to the GCM spec's zero-key case plus a non-zero case corroborated against node's OpenSSL GCM. ML-KEM/ML-DSA remain **not** vector-pinned - no official file is in-tree - so they are tested for round-trip, signature rejection and size stability, and a test fails the day a vector file appears so this row cannot drift. |
| T3 differential parser | **DONE** (2026-12-02) | `test_refparse.py` 7/7. `sats_refparse.py` (206 lines, written from the format with `memoryview` and its own bounds) must not import the codec — enforced by AST over the module *and* over `parse()` alone, which also bars a dynamic `__import__`. Over 5 000 seeded 1–3 byte mutations of the pinned set: 3 787 accepted by both with equal fields, 1 213 refused by both, **0 one-sided verdicts, 0 field mismatches**. A 4 GiB length prefix refused. Worker `gpt-oss:120b`; first job failed because its bookkeeping counted differing exception *classes* as disagreement (both sides had refused), corrected spec, 1 attempt, 21.6 s |
| T9 timing side channel | **DONE** (2026-12-03) | `test_timing.py` 6/6, six consecutive runs. The control is **static**: both finish paths must call `hmac.compare_digest` and no confirm tag may be compared with `==`/`!=` anywhere in `sats_core.py` (AST, `len()` checks exempt). The matrix's 5 % clock bound is not reproducible on this host and the gate says so with numbers: 48-byte tags separated by 6.1/0.1/0.3/1.1 % across four runs of 20 000 samples, and a naive `==` at 1 KiB by 0.1/10.1/4.4/2.3/1.9 % — the signal is the size of the noise, and one repeat of the same measurement moved from 0.6 % to 46 %. What is asserted is a factor, not a fraction: `compare_digest` within 3x, a hand-written early-exit loop caught by over 2x. Worker `gpt-oss:120b`; my spec gave the wrong envelope fields and cost one failed job before the numbers arrived |
| T10 supply | **DONE** (2026-12-03) | `test_supply.py` 9/9 + `sats_supply.py` (214 lines). `sats/requirements.lock` had pinned `cryptography==50.0.1` with nine hashes since the tree was built and **nothing had ever read it**; now every third-party import must be pinned, every pin must carry a hash, and the interpreter's version must equal the lock or the audit exits non-zero. Three tamper cases prove the reporting (wrong version, hashless entry, undeclared import). It also found two real defects the moment it ran: `campaign.py` imported `pve_deploy`, which exists only on the Proxmox host, so **the runner could not even be imported on this edition** (now lazy with a clear refusal), and `bench_timing` was an import with no module |
| bench (ops ceiling) | **DONE** (2026-12-03) | `bench_timing.py` (175 lines) + `test_bench_timing.py` 10/10, and it is **not** the T9 side-channel gate — it is the regression ceiling the ops tranche lacked. Real numbers on this host: handshake 2.36 ms median (p95 22.8 ms), envelope encode 2.7 µs, decode 3.2 µs, AEAD seal 6.1 µs, all far under loose ceilings (2000/20/20/50 ms). It takes an injectable op map so the gate can feed it a 50 ms sleep against a 10 ms ceiling and a raising op, and requires both to be reported — a harness that cannot go red is a decoration |
| T4, T11 | **SUPERSEDED** — both built 2026-12-03, see the T4 result and T11 rows | no `test_state.py`, `redteam_<model>.py` on disk. T11's model-diverse half in particular: `test_redteam.py` runs the attacks in-process, not through `phi3` and `bonsai-2:9b` as the matrix states. T4 is the one that needs a decision before a build: there is no session object in the tree to script, only `ReplayWindow` and `IdempotencyStore` |
| T8 downgrade | **DONE** (2026-12-02) | `test_downgrade.py` 9/9, and **no code change was needed** — this tranche was a proof, not a fix. Selection: only a suite both sides offered can be chosen; no overlap raises `DowngradeError` instead of defaulting; nine near-miss strings (`SATS/1`, `sats/1 `, `sats/1\u00a0`, `sats/1-legacy`, …) all fail to match `sats/1`. Binding: the suite vector is inside the transcript, so stripping the strong suite from a real hello makes the server negotiate the weak one and the *original* client reject its confirm with `AuthError`, while the unstripped handshake completes (positive control). Both halves were proved to have teeth: removing `ch_blob` from the transcript turns the gate red, and case-folding `select_suite` turns `test_matching_is_exact` red. Residual recorded as **T40**: the client's order decides, and there is no server-side floor |
| T5 resource bounds | **DONE** (2026-12-02) | `test_bounds.py` 7/7 + `test_limits.py` 14/14. Three wire cases already held and are now proven rather than assumed: a 4 GiB length prefix is refused before slicing (0.01 ms), a payload over 1 MiB is refused on its declared length (0.3 ms), 100-deep nesting is opaque so depth costs nothing (0.05 ms). The fourth did **not** hold: `server_hello` accepted a hello naming 10 000 suites (2 ms of parse work an unauthenticated peer chose). Fixed by `MAX_SUITES = 32` refused in `client_hello` and `_parse_client_hello` before key generation, gate red first (3 failures), worker `gpt-oss:120b` on .239, 1 attempt, 40.8 s |
| T2 wire conformance | **DONE** (2026-12-02) | `test_vectors.py` 9/9. Eight pinned envelopes (empty payload, 1-byte, 4096-byte, 1-byte sig, 8192-byte sig, seq 0, seq 2^64-1, suite 1/32 chars) each still decode to the fields they were pinned for and re-encode to the same bytes; 200 generated envelopes round-trip byte-exact; **12 951 single-bit mutations, 0 keep the original fields**; truncations and a version byte of 2 refused. Worker `gpt-oss:120b`, 1 attempt, 28.7 s, after a first job that failed on my own spec error (I told it the codec accepts non-16-byte txn_ids; it does not) |

### The defect this table had

As written in the plan, T14 was "next" and T2–T11 were "queued", while `test_ops.py`,
`test_domain_sep.py` and `test_domain_wiring.py` had been in the tree and green for some time. This
is the same failure the citations registry had: the document and the runnable evidence spoke
different languages, and the document was believed because it was the only thing read. A status row
now carries the command that proves it, and a row that cannot name one is `NOT BUILT`.

### Next, in this order

1. **T4 state machine** — needs a decision before a build. The matrix asks for out-of-order finish,
   duplicate finish, stale session and concurrent sessions, but the tree has no session object to
   script: only `ReplayWindow(capacity)` and `IdempotencyStore`. Either T4 gates those two objects and
   drops the session language, or a session type is designed first. I would gate the two objects.
2. **T11 model-diverse red team** — blocked on models, not effort: only `gpt-oss:120b` answers on
   .239:11434 today, so `phi3` and `bonsai-2:9b` are not there to run the 10 attacks through.
3. **T6 primitive vectors** — blocked on vendoring: standards vectors for HKDF/SHA/GCM have to be
   written into the tree, and ML-KEM/ML-DSA key generation is only reproducible if `cryptography`
   exposes seeding. Until then, pin the dependency version and hash rather than pretend a KAT exists —
   T10 now enforces that pin.
4. **T5 residual — measured, tooled, not wired** (2026-12-03). `byte_budget.py` (built by the .239 lane
   against a 16-test gate, 16/16) encodes the vector as `>I` prefix + joined UTF-8 and refuses on budget.
   `test_budget_wiring.py` pins it byte-for-byte to what `client_hello` actually writes, and shows the gap
   with a **real handshake**: 32 suites — legal by count — of ~60 KB each produce a 1.9 MB vector, and
   `server_hello` completes. `MAX_SUITES` counts entries and nothing counts bytes. Wiring `enforce()` into
   the decode path is the next tightening; it changes what hellos are accepted, so it is a decision.
5. **T40 residual — policy built, deliberately unwired** (2026-12-03). `suite_floor.py` (same lane, same
   shape, 16/16) ranks `sats/0 < sats/1` and refuses a selection below an operator-set floor — with
   `floor=None` proved indistinguishable from `sats_core.select_suite` over six offer pairs, so adopting it
   changes nothing until a floor is set. `test_budget_wiring.py` shows a legacy-only client still completes
   against a server offering both, and that the floor *would* have refused it. Setting a floor refuses
   legacy clients outright: product decision, left to the operator with both sides proved.
6. **The stateful strand — built and validated, still not called by `nightly.py`** (2026-12-03).
   `strand.py` (lane, 17/17) carries the era: `advance_to` steps the estate's own `bubble_life.ratchet`
   once per era crossed, `export`/`resume` is a 40-byte era||key token, and a rollback is refused.
   `test_strand_wired.py` (10/10) is the validation that matters: thirty nightly runs cost **30** ratchet
   steps instead of **435** (measured by counting real calls, not a self-reported counter), and the
   central promise is tested end to end — a blob sealed in era 1 raises `LifeError` in era 5, with the
   positive control opening, and it stays shut after a `resume` so a restart cannot resurrect an old era.
   `nightly.py` still does not call it: the strand needs a seed, and where the seed comes from is the
   custody question (`epoch_store` + shard KEK), not a code question. That is the next action.
6. **T41 residual — CLOSED** (2026-12-03) by `test_installed_intact.py` 5/5 on the host and both
   workers: the installer's own `dist-info/RECORD` is recomputed (sha256 per file) and any edited or
   deleted file is named. Negative controls build a distribution whose RECORD does not match its file,
   so the checker is proven able to fail. This closes the *detection* window; `pip --require-hashes`
   still closes the install window, and nothing here replaces it.
7. **T12 caveat** — the deploy and gate paths of `campaign.py` are unverified on this edition; they
   need a run where `pve_deploy` exists, i.e. on the Proxmox host.

Note on T13: the first gate hardcoded function names the model did not have to use; the gate now
resolves attacks through `ATTACKS`, which is the contract that actually matters.

## Non-goals (stated so they are not quietly assumed)

- No claim of unbreakability; no new primitive.
- Formal verification of the handshake is out of scope.
- Multi-machine real network conditions (loss, reorder, MTU) are out of scope; the transport is
  in-process by design.
