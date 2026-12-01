# Adversary harness — nine attacks, nine integrity verdicts

Phase B. A verifier that has not been attacked is a hypothesis. This module builds a known-good
fixture, attacks a copy of it nine ways, and reports the verifier's own reason for each refusal.
The harness never grades itself: `caught` is `not verify(...)["ok"]`.

## Live evidence, 2026-12-01, both workers, identical output

    attack                   caught check
    noop                     no     -
    splice_foreign_block     YES    prev_hash mismatch at index 3
    replay_block             YES    prev_hash mismatch at index 3
    duplicate_block          YES    prev_hash mismatch at index 2
    truncate_ledger          YES    stage 'bench' has 0 independent reproduction(s); need 2
    repoint_child            YES    merged manifest signature invalid
    substitute_shard         YES    shard .../shard-0 failed commitment verification
    downgrade_k              YES    root signature verification failed
    collapse_devices         YES    shard .../shard-b device mismatch (got 8020, expected 8021)
    rewrite_audit            YES    record 1 hash mismatch
    ALL-CAUGHT True | caught=9 missed=[] | noop correctly not caught

Full suite on 8020 and 8021: **82/82**.

## The rule the gate enforces

A catch is only a catch if the thing being attacked still exists and the refusal is an integrity
verdict. Three earlier "catches" were `failed to load root: No such file or directory` — the attack
had tested nothing. The gate now fails any report whose reason looks like an I/O failure, any report
whose attacked artefact is missing, and any path that is not absolute. It also fails a harness that
claims a catch where the real verifier accepts the object, and one that reports a catch for `noop`.

## Authorship, stated plainly

This module is mine, not .239's. Six dispatches and seventeen attempts failed on it: the model
repeatedly produced fixtures with too few independent reproductions, copies that lost the stage
artifacts every block references, a `dest`-into-`dest` copy that recursed until it filled 10 GB of
disk, relative paths, and finally a call to `sats_seal.verify_audit`, which does not exist. The
fixture builder and the stager (`fixture_kit.py`) are supplied precisely because that plumbing is
where it failed; the mutations themselves it mostly got right. Shipping a validated harness beat a
seventh dispatch.

Harness fixes that came out of it, all in `dispatch.py`:

- every attempt's files are snapshotted (`work/<job>-<stamp>-attempt<N>/`), so a garbled repair can
  no longer overwrite a good attempt — the first run lost a clean attempt 0 that way;
- files that do not compile are rejected and the last compiling version restored;
- supplied files (the gate, the injected modules) are restored after every attempt, so a repair
  cannot rewrite the judge.

## Limit

These nine attacks cover the fabric's own bookkeeping. They do not cover a compromised build host
(toolchain substitution), a malicious operator key holder, or a shard device that lies while being
attacked — that last one needs the device-signed nonce challenge in Phase C.
