# Phase E, first two packages: domain separation and a strict encoder

Both landed as new modules plus a wiring change, and both had to prove they do not invalidate the
archive that already exists. That constraint decided most of the design.

## E2 — signatures belong to one artefact type

`sats_domain.py` (lane-written, gate `test_domain_sep.py`, 10/10):

```
MAGIC "SATSD1" ‖ uint32 len ‖ tag ‖ canonical
```

Tags: `root`, `manifest`, `block`, `nonce`. Wired into the four call sites:

| site | change | legacy path |
|---|---|---|
| `sats_seal.add_stage` / `add_reproduction` | `sig_domain: "block"` inside the signed claim; `D.sign(priv,"block",…)` | pre-E2 blocks have no tag and verify the old way — their hashes are already in the archive and cannot be re-signed |
| `bubble_sign.sign_manifest` | `D.sign(priv,"manifest",…)` over the file bytes | archived `manifest.sig` files verify via the legacy path |
| `constellation.publish` | `D.sign(priv,"root",…)` | legacy fallback kept for old roots |
| `device_nonce` | `D.sign(priv,"nonce",…)`, **strict** — no legacy fallback, because an old nonce must not replay | — |

Integration gate `test_domain_wiring.py` (8 tests) exists because a perfect module protects nothing if
the call sites keep signing untagged. It checks: new blocks carry the tag; a block relabelled
`sig_domain: "manifest"` is rejected; a **pre-E2 untagged block still verifies**; an untagged signature
relabelled as domain-signed is rejected; a root signature does not verify as a block signature; a
manifest signature does not verify as a block signature.

## E3 — one strict encoder, byte-identical on the way out

`sats_canon.py` (lane-written, gate `test_canon.py`, 13/13). Strict on input (duplicate keys, `NaN`,
`Infinity`, lone surrogates, non-object top level, non-canonical layout), byte-identical on output:
`dumps(obj) == json.dumps(obj, sort_keys=True)`, because every existing block hash was computed over
that layout.

The payoff is at the parse boundary: `sats_seal.verify` now parses lines with `C.loads`, so a
duplicate-key or `NaN` line is refused with a reason instead of being silently resolved by
`json.loads` into a different value.

### Two encoders, on purpose

`_canonical_bytes` in `sats_seal` uses **compact** separators `(",", ":")` for the signed claim;
the *stored* ledger line uses `json.dumps(sort_keys=True)` with default **spaced** separators. Both
are pinned by bytes already written:
- changing `_canonical_bytes` would invalidate every existing block hash;
- changing the stored layout would do the same.

So there are two encodings, and the strict encoder validates the storage side. Verified against the
real archive (`probe_canon_archive.py`): **21/21 hash-chained lines reproduce byte-for-byte**, every
negative probe refused, exit 0.

The manifest is the exception and is documented as such: `manifest.json` is written `indent=2` and
signed as **raw file bytes**, so its layout is free for new bubbles while old ones stay verifiable.

## Evidence

| | local | 8020 | 8021 |
|---|---|---|---|
| full suite | 220/220 | 220/220 | 220/220 |
| `verify_all` on the real archive | PASS | PASS | PASS |
| `probe_canon_archive.py` | OK (21/21 byte-identical) | — | — |

Controls that failed as designed: no cross-type rejection (`test_domain_sep` 3 failures), tag ignored
while framing kept (2 failures), plain `json` module instead of the strict one (4 failures), and the
missing module (import error). Each gate was proven to discriminate before dispatch, and each was
re-checked against the lane's own file afterwards rather than trusting the accept line.

## Trap worth remembering

The ML-DSA binding is **verify-or-raise**: `pub.verify(sig, data)` returns `None` on success and raises
`InvalidSignature` on failure, so `bool(pub.verify(...))` is always `False` — including for a valid
signature. Both my first reference implementation and the gate's contract had to state this explicitly.
