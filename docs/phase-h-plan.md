# Phase H — security properties, not a cipher suite

We are not shipping a cryptographic algorithm; we are shipping a machine for **checkable claims**.
That changes what "strong" means. A visitor from a standards body would audit our primitives; a
teacher, a student and a moderator need something else: to be able to tell, without trusting us,
whether a record is what it says it is. So the design rule for phase H is:

> **Prefer mechanisms that make tampering evident over mechanisms that make tampering impossible.**

Bits of security are mostly irrelevant past a threshold here. The adversary we actually face is a
curious student with a laptop, a deadline, and the ability to copy files — not a nation state. What
must never happen is a *silent* failure: a bubble that verifies when it shouldn't, an old bubble
presented as new, a key change nobody can see.

## The properties we actually want

| id | property | plain meaning |
|---|---|---|
| P1 | **Soundness** | Nothing verifies unless it is exactly these bytes, signed by this key. No near-miss acceptance. |
| P2 | **Third-party checkability** | A pack plus the public key is enough. No access to our machine, no trust in our word. |
| P3 | **Continuity** | A change of signing key is visible, provable, and ordered. Nobody can swap keys quietly. |
| P4 | **Freshness bound** | A consumer can say "I accept nothing older than epoch N" and have that enforced. |
| P5 | **Containment** | One stolen factor must not yield the key. Compromise costs the attacker at least two independent things. |
| P6 | **Liveness** | Losing a device, a shard or a machine does not lose the archive. |
| P7 | **Legibility** | A teacher can check a result in a browser or two commands, and understand the answer. |

## What the code says today, measured

| # | observation | verified how |
|---|---|---|
| O1 | `rotation.py:rotate()` **re-shares the existing secret without re-keying** — it rotates shares, not the key. There is no key rotation. | docstring, line 19; API is `rotate`/`revoke` only |
| O2 | A device-attestation layer exists and is **not called by the recovery path**: `device_binding.verify_shards`, `device_nonce.challenge/respond/verify_proof` (ML-DSA device keys, TTL nonces) | no reference to `device_binding`/`DB.` in `shard_seal.py`, `recovery_drill.py` |
| O3 | `shard_seal.restore` = k shards + passphrase → scrypt(N=2¹⁴) → AES-GCM open. Nothing else. | `shard_seal.py:42-76, 119` |
| O4 | No freshness mechanism anywhere: zero hits for `epoch_floor`/`not_before`/`stale` outside tests | grep over `sats/*.py` |
| O5 | ML-KEM-1024 and X448 are benchmarked and margin-accounted, never used in a data path | `bench_sats.py`, `margin.py` only |
| O6 | Manifest carries `epoch`/`signer`/`issued_at` — present, but nothing consumes them as a floor | `seal_bubble.py` manifest v2 |

## Thin point → property → decision

| thin point | costs which property | what I would do | effort | verdict |
|---|---|---|---|---|
| `rotation.py` doesn't rotate | **P3** — and today's leak needs it | rename to `reshare()`; add `rotate_key()`: new keypair, `epoch+1`, `root.json` binds *previous* signer → new signer, plus `verify_chain_of_custody()` that walks epochs and refuses a gap | 1 job | **do first** |
| device layer unlinked | **P5** | call `device_binding.verify_shards` + one fresh `device_nonce` proof inside `restore()`; recovery then needs k shares **+** passphrase **+** k attested devices. No new crypto. | 1 job | **do second — best value** |
| scrypt N=2¹⁴ (16 MiB) | **P5** | blob version 2 with N=2¹⁶ (64 MiB); keep v1 readable; KAT pins both | ½ job | **do** |
| no freshness floor | **P4** | `verify_all(..., min_epoch=N)` and `verify_pack(..., min_epoch=N)`; bubble carries a monotonic seal counter | ½ job | **do** |
| no witnessed time | **P4** | publish the daily pack's manifest hash to a place we don't control (moderator-signed email, or a second host's append-only log). Backdating then shows as a mismatch. | ½ job | after the above |
| one signature, no co-signature | **P3/P7** | optional `cosigners: []` in manifest v3 — owner + teacher both sign a *published* result | 1 job | defer; product decision |
| no KEM in any data path | **P5** against a network adversary | none. Bubbles travel as files or over TLS. Adding ML-KEM without a transport that needs it is theatre. | — | **deliberately not doing** |
| passphrase in Python strings | **P5**, partially | `getpass` → bytes, `ctypes` `VirtualLock` on Windows, best-effort zeroise. Honest limit: Python cannot guarantee this. | ½ job | defer, document |

## The batch (two jobs on .239, then a decision)

**H1 — `rotate_key` + honest names.** Gate: rotating produces epoch 2; a bubble signed at epoch 1
still verifies; `verify_chain_of_custody` refuses a manifest whose `epoch` is 5 when the chain only
reaches 2; `rotate_key` on a ledger signed by a *different* key is refused; `reshare()` keeps the
current re-share behaviour and its 9 existing tests. Also: rotate the live key and re-sign today's
pack, so the leaked key is retired for real.

**H2 — device-attested restore.** Gate: `restore()` with k valid shards + right passphrase but **no**
device proofs fails; with k-1 attested devices fails; with k attested + one stale nonce (past TTL)
fails; with everything fresh succeeds and reproduces the identical PEM. Plus: the recovery drill runs
twice in a row (no nonce replay). **Status: done (H2 + H2b)** — `attested_restore.py` (13 tests) and
the attested drill path (6 tests), 420 local tests green, full suite green on 8020/8021. Evidence and
the calibration table are in `docs/attested-restore.md`; claims C16/C17, residual risk R2 rewritten.
Open remainder: nothing forces the attested path — a drill invoked without `rootdir` still restores
from vault shares.

**H3 — envelope v2 + freshness floor** (can ride in the same batch if H1/H2 land clean): scrypt
N=2¹⁶ with v1 still openable; `min_epoch` enforced in `verify_bubble` and `verify_pack`, with a test
that an epoch-1 pack is rejected under `min_epoch=2` and accepted with no floor.
**Status: done** — `test_envelope_v2.py` (21), 443 local tests green, 101 tests green on 8020/8021;
nightly pack stamps `epoch: 2` from the real custody chain and a floor of 3 refuses it. **Deviation
from the original wording:** there is no `verify_all` — the bubble verifier is
`seal_bubble.verify_bubble`, and that is where the floor went. The v2 blob also carries its own
`log2(kdf_n)`, because `hashlib.scrypt`'s 32 MiB default `maxmem` makes 2¹⁶ unsealable otherwise and
existing tests pin cheap parameters. Evidence in `docs/envelope-v2.md`; claims C18/C19. Remaining:
nothing forces a consumer to pass a floor.

## What this plan deliberately refuses

- More bits. ML-DSA-87 and AES-256 are already past the point where keys are the weak link.
- An HSM or TPM dependency before H1/H2 land — both add operational failure modes we would have to
  support for a school lab, and neither fixes the two things actually broken.
- "Unbreakable" language anywhere. `docs/claims.md` stays the ceiling on what we say.
