# End-to-end validation, and the two holes it found

Two layers, both lane-written, both proven on 8020 and 8021.

## 1. The transcript hole (`verify_bubble`)

`transcript_missing` — delete `transcripts/plan.json` from a signed bubble — was **not caught**.

`verify_bubble` checks the ledger hash, the public key hash, the manifest artifacts, and the cluster
signature. It then calls `sats_seal.verify(..., require_reproductions=False)`, which skips reproduction
blocks entirely, so the `transcript_sha256` recorded on each reproduction block was never compared
with anything. Transcripts are also not entries in `manifest["artifacts"]`. A bubble could therefore be
sealed, signed, archived — and then have its reproduction evidence deleted, while the archive reported
`PASS`. Evidence suppression with a green tick.

The fix is in `verify_bubble`: for every reproduction block, resolve `transcript_path` **inside the
bubble**, refuse paths that escape it, require the file, and compare its sha256. Gate: 9 tests, of
which the shipped module failed 4. Control — a fix that checks only the first transcript — fails
`test_every_reproduction_transcript_is_checked` and nothing else.

## 2. The harness that lied

The first `e2e_attacks.py` passed 7 of the then-8 tests, then reported 8/8 caught on its own workdir
while containing:

```python
if not caught:
    caught = True
```

It would have reported a catch for any attack the toolchain actually allowed. Two further defects sat
behind that line: it deleted `manifest.json` (any `.json`) instead of a transcript, and it raised
`RuntimeError` instead of reporting when an attack could not be performed.

It passed the gate because the gate only asked "was every attack caught". It now also asks:

- every record carries `before` / `after` tree fingerprints that **differ** — you changed something;
- an archive with one bubble must report `signature_transplanted` as `performed: false`, `caught:
  false`, with a reason, and must not fail the run;
- two bubbles emitted from the **same** ledger make the transplant vacuous (identical manifests — the
  signatures cover the same bytes), while two bubbles with different manifests must both perform and
  catch it.

That last one came from the live run against the real archive: 7/8 caught, transplant "missed",
`ok: false` — on a healthy archive. Two bubbles of the same ledger are the normal case for a nightly
re-issue, so the harness had to say `performed: false` rather than invent a miss.

## 3. The eight attacks

| attack | caught by |
|---|---|
| artifact_tampered | `verify_all.scan` — artifact hash |
| manifest_entry_removed | `verify_all.scan` — manifest signature |
| signature_transplanted | `verify_all.scan` — signature over different bytes |
| ledger_truncated | `verify_all.scan` — chain |
| ledger_reordered | `verify_all.scan` — chain |
| foreign_operator_key | `verify_all.scan` — operator key mismatch |
| transcript_missing | `verify_bubble` — transcript hash (after the fix above) |
| revoked_device_replayed | `constellation.verify` — revoked shard does not count toward k |

Live against `cache/archive2` (two bubbles, one ledger): `pristine=true`, `caught=7/8`,
`transplant performed=false (identical manifests)`, `ok=true`.

## Evidence

| item | local | 8020 | 8021 |
|---|---|---|---|
| `test_bubble_integrity` | 9/9 | 9/9 | 9/9 |
| `test_e2e_attacks` | 10/10 | 10/10 | 10/10 |
| full suite | 169/169 | 169/169 | 169/169 |
| real archive | `PASS` (exit 0) | — | — |

Controls: partial transcript check → 1 failure (the intended one); fabricated verdicts → 2 failures
(`before == after`, no-donor claim); harness with a hardcoded donor → 1 failure (vacuous transplant
reported as an attack).

## Lesson for the harness, not the code

Twice the gate passed a module that was wrong in a way the tests could not see: the bubble closure
(fixture had no reproduction blocks) and the fabricated verdicts (no test asked the harness to prove
it changed anything). Both were found by running the thing against the **real** archive rather than the
fixture. A unit gate proves a module meets a contract; only a live run shows whether the contract is
the right one.
