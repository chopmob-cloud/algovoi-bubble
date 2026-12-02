# Errata — pack 2026-12-01

This pack is not modified. The operator signing key that sealed it is not on this host
(`~/sats-custody/key.priv.pem`, the path `seal_process.operator_key_path()` names, is absent), so the
ledger cannot be re-sealed. Re-sealing would mint a new attestation and destroy the record of the
first one, which is the opposite of what this pack is for. What follows is the correction a reader
needs to interpret the pack they already have.

## Block 4 (stage `security`) records a passed stage on an empty transcript

| field | value |
|---|---|
| block | 4, stage `security` |
| gate_cmd | `python -c "import pathlib,sys; d=pathlib.Path(sys.argv[1]).read_text(encoding='utf-8').lower(); assert 'reference implementation, not production crypto' in d; assert len(d) > 1500" sats_security_review.md` |
| gate_rc | 0 |
| gate_log | `logs/security.log` — 0 bytes in the pack |
| recorded hash | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| sha256 of the empty string | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |

The recorded hash is the hash of nothing. The acceptance predicate compared the hash of the shipped
file with the hash of the empty string, found them equal, and passed the stage.

**Cause.** The gate was a `python -c` one-liner of bare `assert` statements: on success it exits 0
and prints nothing. The packer wrote stdout+stderr to the log, so a passing gate produced a 0-byte
file. Nothing in the record distinguished "ran and said nothing" from "never ran".

**What is not affected.** Blocks 0–3, 5 and 6 each carry a non-empty transcript. All 14 reproduction
blocks (7–20) carry `transcript_path` and `transcript_sha256`, and every one of those hashes was
recomputed from the packed bytes and matches:

    $ python sats/pack_verify.py archive/2026-12-01
    EMPTY_FILE  logs/security.log  block 4 records an empty transcript as a passed stage
    FAIL: 7 artifact(s) checked, 1 finding(s), ledger key key.pub.pem

    $ reproduction blocks: 14, transcript hashes match: 14, mismatch: 0, absent: 0

**What a reader should conclude about block 4.** That the security gate was run and returned 0, and
that the record does not show what it checked. It is not evidence of a security review. The artefact
that gate was guarding is `sats/sats_security_review.md` (4953 bytes), which ships in the pack.

## The gate re-run, with a transcript that proves it ran

The gate now prints its verdict, and the transcript carries the command, the working directory, the
start and end timestamps, the exit code, and an explicit `quiet` flag:

    $ python sats/gate_run.py archive/2026-12-01-errata/logs/security-rerun.log \
        python -c "..." sats_security_review.md

| field | value |
|---|---|
| rc | 0 |
| quiet | False |
| bytes | 539 |
| sha256 | `50212ff212aca7c5ffee3175eac6296bf8c9dd21df652e0d6198ccf3f044bae4` |
| started | 2026-12-02T06:05:04Z |
| ended | 2026-12-02T06:05:04Z |
| log | `logs/security-rerun.log` |
| record | `security-rerun.json` |

This is a re-run of the gate against the same artefact. It is not a re-seal of the pack, and it does
not appear in the ledger.

## Interface changes so this cannot recur

1. `sats_seal.add_stage` refuses a `gate_log_path` that is missing or 0 bytes. The shipped pack could
   not have been sealed by the current code.
2. `sats/gate_run.py` writes every stage log with a header and footer — command, cwd, timestamps, rc,
   and `quiet: true — the gate printed nothing` when the gate is silent.
3. `sats/seal_process.py` routes all seven stage gates through `gate_run`, and the security gate now
   prints `security review: disclaimer present, N chars, PASS`.
4. `gate_run` resolves a leading bare `python` to the interpreter actually running the gate. On this
   host a bare `python` in a shell exits 0 and prints nothing — measured: the same gate command run
   that way produced a 0-byte transcript with `rc 0`, which is how a stage can pass on silence.
5. `sats/pack_verify.py` reports `EMPTY_FILE` for a packed log that is 0 bytes, naming the block that
   relied on it — the check that should have refused this pack at pack time.
