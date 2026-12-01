# Signed bubble manifest

Phase D, first deliverable. `bubble_sign.py` written by the .239 lane (`gpt-oss:120b`), verified on
8020 and 8021.

## The hole

c2's manifest hashes the ledger, the key and every artifact, but nothing authenticates the manifest.
The ledger's signatures pin each artifact's hash, so an attacker cannot change an artifact — but they
can *delete* an entry from the manifest and re-hash nothing, because the manifest is the document that
is supposed to catch that. Verification then passes over the shortened list.

## The fix

`sign_manifest` signs the **exact bytes** of `manifest.json` with the operator key and writes
`manifest.sig` hex-encoded. It never rewrites the manifest — a re-serialised copy changes byte layout
and invalidates the signature it is trying to create.

`verify_manifest` refuses when there is no manifest, no signature, a signature that is not hex, or a
signature that does not verify under the supplied key. Because the signature covers the whole
document, any edit — an appended artifact, an edited block count, a different stage list — breaks it.

## Evidence

- Gate: 8 tests. Coverage: signature verifies and is hex; signing leaves both the manifest bytes and
  its mtime untouched and the bubble still verifies afterwards; unsigned refused with a reason naming
  the missing signature; an appended artifact entry and an edited block count both rejected; wrong key
  rejected; a signature transplanted onto a different manifest rejected.
- Discrimination: reference **8/8**. The control — a signature over `ledger_sha256` only, which is the
  natural shortcut — passes 6 of 8 and fails exactly `test_added_artifact_entry_is_rejected` and
  `test_raised_k_is_rejected`. That pair is the whole reason the task exists.
- Live: **8/8 on 8020 and 8021**; full suite **129/129** on both and locally. Lane passed on the first
  attempt, 14.6 s — the tightest spec so far, and the first one that needed no re-dispatch.

## Limit

The signature authenticates the manifest; it does not stop a forger presenting a *different* bubble
with its own valid signature from a different operator key. Establishing which operator key is
trusted is the caller's job — `verify_manifest` takes the key as an argument, deliberately, rather
than reading one out of the bubble it is verifying.
