# Sealing emits a bubble

Phase C, c2. `seal_bubble.py` written by the .239 lane (`gpt-oss:120b`), verified on 8020 and 8021.

## The problem

Every block in `ledger.jsonl` stores `artifact_path` and `gate_log_path` relative to the ledger, and
`sats_seal.verify` re-hashes those files where they sit. That is fine on the machine that ran the
seal and useless anywhere else: copy the ledger to hand over evidence and every reference dangles,
so the evidence can no longer be checked by the person receiving it.

## The bubble

`emit(ledger, out_dir)` copies the ledger, every referenced artifact and gate log at its **stored
relative path**, the public key, and a `manifest.json` recording sha256 for the ledger, the key and
each artifact. Stored paths are never rewritten — a rewritten path changes the signed claim and the
ledger stops verifying.

`verify_bundle`-style checking lives in `verify_bubble(out_dir)`: manifest present, ledger and key
match their hashes, every artifact present and unaltered, and the ledger itself still verifies under
the carried key.

A refused emit — missing artifact, no key beside the ledger — raises `ValueError` and writes no
manifest, so a failed seal cannot be mistaken for a finished bubble.

## Evidence

- Gate: 8 tests — the bubble verifies with `sats_seal.verify`; it carries every referenced file; it
  verifies after being moved; it verifies after the source tree is **deleted**; tampered artifact,
  missing artifact and a rewritten block are each caught; a missing artifact refuses the emit.
- Discrimination: reference **8/8**; a lone-ledger "bubble" that carries only the ledger and key
  fails **7 of 8**.
- Live: **8/8 on 8020 and 8021**; full suite **121/121** on both and locally. Lane passed on its
  first attempt once the spec was correct, 29 s.

## Two spec bugs on my side, worth recording

1. The gate first called `bubble.verify`, which validates *merged* bubbles (manifest + manifest
   signature), not a seal ledger. The gate and reference now use `sats_seal.verify`, which takes a
   **key object** — passing a path silently produces "signature verification failed at index 0".
2. The first dispatch failed three attempts because I never said where the public key lives. The
   seal writes it to `<sats>/keys/key.pub.pem` while the ledger sits at `<sats>/ledger.jsonl`; the
   lane looked only beside the ledger and correctly refused. Spelling the two locations out fixed it
   in one attempt.

## Limit

The manifest is not signed. It authenticates the *files* against the ledger's own signed block hashes,
so a forger who can rewrite the manifest can also drop an artifact — but cannot make the ledger
verify without a matching key, and the ledger's signatures still pin each artifact's hash. Signing the
manifest with the operator key is Phase D work.

## Closure fix (found by a real ledger, not by the fixture)

The first `emit` copied `artifact_path` and `gate_log_path` only. A fixture with seven plain stages
passed; the real 21-block ledger does not, because reproduction blocks also store `transcript_path`,
and `sats_seal.verify` reports `transcript file missing for stage 'plan' host '8020'` for every
reproduction. The bubble was structurally sound and still unverifiable.

`emit` now collects the value of **every** key ending in `_path`, so a future block type needs no
change here. The gate grew three tests (transcript carried, bubble verifies with transcripts,
missing transcript refuses the emit) — and the previously shipped module fails exactly those three,
which is the red state the fix was dispatched against. Re-emitting from the real ledger now yields
`b1: PASS, b2: PASS` under `verify_all`, where it previously reported 14 missing transcripts.
