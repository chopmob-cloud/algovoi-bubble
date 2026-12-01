# LEDGER-EVIDENCE — which key sealed `ledger.jsonl`, and what it proves

Written 2026-12-01 after the operator key rotation, from the artefacts in this directory.
Every figure below was produced by a command in the last section on host `DESKTOP-3I1R55M`
(Python 3.14.9, `cryptography` 50.0.2; the pin in `requirements.lock` is 50.0.1).

This file exists because the shipped ledger and the shipped live key belong to different
epochs, and nothing in the bundle said so. A verifier who reaches for `keys/key.pub.pem`
(the obvious key, the live one) is told that all twenty-one blocks were forged. That
conclusion is wrong, and it was reachable by anyone reading the pack.

## 1. The two keys

| role | file | DER fingerprint (SHA-256 of SubjectPublicKeyInfo) |
|---|---|---|
| epoch 1, the sealing key | `custody-chain/v1/operator.pub.pem` (also `custody-chain/v2/operator.prev.pub.pem`) | `a20dc3eccf7996b1a9165a7837d9620ece611840c2556b7490689354ccfbfe06` |
| epoch 2, the live key | `keys/key.pub.pem` (also `custody-chain/v2/operator.pub.pem`) | `1a06f904b2e3443faed4991b20aa5997804b60bb2026bb474b348730f1959c9f` |

Fingerprints are DER, not PEM text, because the same key written on Windows and on a POSIX
host differs in the PEM file and not in the key (see `docs/rotation.md`, finding 1).

## 2. The ordering that produced the confusion

| time (UTC) | event | artefact |
|---|---|---|
| 2026-12-01T01:14:34Z to 01:14:41Z | the seven stages and fourteen reproductions are sealed into `ledger.jsonl` | block `ts` fields |
| 2026-12-01T17:49:07Z | the operator key is rotated to epoch 2; the epoch-1 private key is destroyed | `custody-chain/v2/root.json` `rotated_at` |
| after the rotation | the pack is rebuilt and shipped, with `keys/key.pub.pem` following the live key | `docs/rotation.md`, step 8 |

The ledger predates the rotation by about sixteen hours, and a ledger cannot be re-signed:
its hashes are committed to the archive, and the private key that could sign it again was
destroyed on purpose. So the ledger is still epoch-1 evidence travelling inside an epoch-2
bundle, which is correct behaviour. What was missing was a statement of that fact.

## 3. How to verify it correctly

```bash
cd sats
python -c "import json,ledger_key as LK; print(LK.resolve('ledger.jsonl','custody-chain').describe())"
```

Expected output:

```
sealed by custody-chain epoch 1 (fingerprint a20dc3eccf7996b1): 21/21 block signatures verify; ledger FAIL
```

Every one of the twenty-one blocks verifies under the epoch-1 key, including the fourteen
reproduction blocks, because the workers sealed reproductions with the operator key they
were given. So the signatures are intact and the ledger still fails: the failure comes from
the transcript hashes in section 4, not from the signatures.

Verification against the live key alone is the wrong path and now says why:

```bash
python -c "import sats_seal as S; r=S.verify('ledger.jsonl', S.load_pub('keys/key.pub.pem')); print(len([x for x in r['reasons'] if 'signature' in x]), 'signature failures;', [x for x in r['reasons'] if 'empty' in x])"
```

## 4. What the ledger does not prove from this bundle

Three findings, each measured here rather than read from a note. All three are defects in
the shipped evidence, not in the resolver.

### 4.1 Two reproduction transcripts no longer hash to their recorded values

`SATS-SEAL.md` section 6 states 7 stages on `cg66`, reproduced on both workers, k=2, PASS.
Two of the fourteen reproduction blocks fail their transcript hash on the shipped bytes:

| stage | host | recorded `transcript_sha256` | on-disk `logs/repro-test-*.log` | size |
|---|---|---|---|---|
| test | 8020 | `81a164e5ec9cf8cd…` | `56d21ccea026eb67…` | 118 B |
| test | 8021 | `14828188cd62f968…` | `db75fde06d276ba2…` | 118 B |

The difference is not a line-ending artefact: hashing the file raw, with LF to CRLF, with
CRLF to LF, with CR stripped, and with a trailing newline added all miss the recorded value.
The on-disk content is fourteen dots and `Ran 14 tests in 0.457s / OK`; the recorded value
belongs to a transcript that was not shipped.

Consequence: `verify(..., require_reproductions=True, min_reproductions=2)` returns False
with `stage 'test' has 0 independent reproduction(s); need 2`. The k=2 claim does not
re-prove from this bundle.

**It cannot be repaired here.** Repairing it needs either the original transcripts, which we
do not have, or a re-seal of the ledger, which needs the epoch-1 private key, which was
destroyed by design. The honest options are to record the gap (this file) or to rebuild the
evidence ledger from a fresh run on a live host, which produces new evidence rather than
repairing the old.

### 4.2 The security stage's transcript is a zero-byte file

`logs/security.log` is 0 bytes, so its SHA-256 is the hash of the empty string,
`e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`. The block records
`gate_rc = 0` and that hash, and the acceptance predicate checked the hash, found it equal,
and passed the stage. A stage whose transcript contains nothing was counted as a stage that
passed.

`sats_seal.verify` now refuses a recorded-but-empty gate log by name:

```
gate log is empty at index 4 (stage 'security')
```

A stage that records no log at all (`gate_log_path = null`) is a different case and remains
allowed, since that is an explicit refusal to claim a transcript rather than a false one.
This means the shipped ledger now fails on this ground as well, under either key. That is
the correct verdict: it is what the bytes say.

### 4.3 The failure was invisible because the failure message was wrong

Before this change, the only signal was twenty-one "signature verification failed" lines.
A reader had two rational conclusions available, forgery or the wrong key, and nothing in
the ledger distinguished them. `ledger_key` removes that ambiguity by measuring which chain
key verifies the blocks, and by reporting the sealing epoch even when the ledger fails for
an unrelated reason. "Sealed by epoch 1, and the test transcripts do not re-hash" are two
facts; reporting only the second one is what kept the first one hidden.

## 5. Residual risk, stated

- The selector trusts the custody chain directory as its source of keys. A chain that has
  been edited to drop the sealing key produces a refusal naming the fingerprints it tried,
  not a wrong attribution, which is the failure mode we want; but a chain edited to *add* an
  attacker key would be selected if that key verified more blocks, which means the chain
  itself must be authenticated. `key_rotation.verify_chain_of_custody` does that, and the
  live chain reports `{"ok": true, "epochs": [1, 2], "versions": [1, 2]}`.
- Resolution measures signatures only. It does not tell you the ledger is true, only whose
  key it carries, which is the same boundary `docs/claims.md` already draws for bubbles.
- The selector counts verified signatures, so a ledger that mixes blocks from two epochs
  resolves to whichever key covers more of it, not to both. Such a ledger is a defect worth
  refusing outright; `resolve` reports the count so the mismatch is visible
  (`signatures_verified` against `blocks_total`) rather than silently rounded.

## 6. Commands used for every figure here

```bash
cd sats
python -c "import sats_seal as S; print(S.verify('ledger.jsonl', S.load_pub('keys/key.pub.pem'))['reasons'][:3])"
python -c "import sats_seal as S; print(S.verify('ledger.jsonl', S.load_pub('custody-chain/v1/operator.pub.pem'))['reasons'])"
python -c "import key_rotation as K; print(K._fingerprint_pub('keys/key.pub.pem'), K._fingerprint_pub('custody-chain/v1/operator.pub.pem'))"
python -c "import key_rotation as K, json; print(json.dumps(K.verify_chain_of_custody('custody-chain')))"
python -m unittest test_ledger_key test_empty_gate_log -v
```
