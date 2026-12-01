# Claims — what this system says, and what proves it

Every line here is a claim the project is allowed to make, the test that would fail if it stopped
being true, and what the claim does **not** cover. If a claim has no test, it does not belong in a
sales conversation, a README or a handover.

| # | Claim | Test that proves it | What it does not cover |
|---|---|---|---|
| C1 | A bubble is built from a ledger with content-addressed blocks; every artefact is hashed and stored once | `test_seal.py`, `test_bubble.py`, `test_bubble_integrity.py` | does not prove the ledger's *contents* are true — only that they are unmodified |
| C2 | The manifest signature covers `issued_at`, `epoch`, `signer`, `algo`, `root_sha256`; editing any of them breaks the signature | `test_manifest_attribution.py` (15) | signature says *who* and *when as asserted*; it cannot prove the clock was right |
| C3 | Bubbles from different keys, epochs or roots are distinguishable | `test_manifest_attribution.py` | does not make an old bubble stale — nothing rejects a replay (see R3) |
| C4 | The operator private key never lives inside the project tree; any key found there is refused | `test_custody.py` (21), `sats_custody.assert_operator_key` wired into 4 entry points | `os.stat` is honest; a compromised host can lie |
| C5 | File modes for private keys are `0600` with no group/world bits on POSIX | `test_custody.py` (POSIX-only tests) | ACLs on Windows are not proven by this — see R5 |
| C6 | A copied shard set alone cannot reconstruct the key: k shares yield only a wrapped blob | `test_shard_seal.py` (15) | holds only while the passphrase stays secret — passphrase + k shares = key (R2) |
| C7 | Recovery works: key destroyed, rebuilt from k shares + passphrase, bubble re-signed and verified | `test_recovery_drill.py` (8) | proves the procedure, not that the operator keeps the passphrase somewhere findable |
| C8 | A failed recovery leaves no private key behind and leaves the shard material intact | `test_recovery_drill.py` | does not test partial disk failure or a crash mid-write |
| C9 | Canonical JSON is byte-deterministic and rejects lone surrogates | `test_canon.py`, `sats_kat.py` | — |
| C10 | Domain separation: a signature made for one protocol kind does not verify for another | `test_domain_sep.py`, `test_domain_wiring.py` | — |
| C11 | Resource limits bound path depth, segment size, block count, ledger and artefact size | `test_limits.py`, `test_limits_wiring.py` | limits are enforced at the entry points tested; a new entry point must be wired |
| C12 | Primitives are pinned: a change in canonicalisation, domain framing, GF(256) or shard commitment fails the KAT | `test_sats_kat.py` | pins *behaviour*, not the third-party ML-DSA implementation |
| C13 | A nightly pack is a dated, signed, self-verifying copy of the tree | `test_pack_bubble.py` | a pack proves the tree it captured, not that the pack was run every night |
| C14 | The signing key can be rotated: the new root is signed by **both** the old and the new key, so the handover cannot be forged from one side | `test_key_rotation.py` (16), `custody-chain/v1..v2` | rotation does not re-key the envelope — the passphrase and shards are unchanged (R7) |
| C15 | A chain of roots is walkable by a stranger: gaps, edited `prev_signer`, zeroed co-signatures and non-canonical roots are each refused with a reason | `test_key_rotation.py`, live chain `{"ok": true, "epochs": [1,2]}` | the chain records what happened; it cannot prove the operator kept every backup |
| C16 | A restore can be made to require k **distinct, unrevoked, live devices**: shard bytes are taken only from directories that individually prove themselves, the proof is spent only on success, and a key that is not the root's key is refused | `test_attested_restore.py` (13) | it is a function, not a policy — a caller with write access to the root can still enrol a device the operator never approved |
| C17 | The recovery drill can be run in attested mode, and a successful attested drill consumes the device proofs (`challenge.json` → `.used`) | `test_recovery_attested.py` (6); drill unchanged when the arguments are omitted | a drill invoked without `rootdir` still restores from shares in the vault — nothing forces the attested path |
| C18 | A shard envelope states its own derivation cost, v1 material still restores, and a blob cannot be downgraded to a cheap derivation | `test_envelope_v2.py` (21); `sats_kat` pins `kdf_n=65536 / kdf_legacy_n=16384 / envelope_version=2` | the 2^16 cost is one 64 MiB guess; it is bounded by the passphrase's entropy, not a substitute for it |
| C19 | A pack or bubble can be verified against a freshness floor, and nightly packs record the epoch the custody chain vouches for | `test_envelope_v2.py` floors (bubble + pack); `test_nightly_pack.py` (6); live pack `{"epoch": 2, "verified": true}`, floor 3 refused | the epoch is only as good as the key that signed the manifest |
| C20 | The tree on 8020 and 8021 is byte-identical to the committed tree on the Windows host | 395/395 files hash-equal on both hosts, archive `2262787a…` matched on arrival, `443 tests OK` there; `docs/foreign-host-hash-pass.md` | 52 evidence PNGs (17 MB) are excluded from the stream — they are screenshots, not code |
| C21 | A bubble ages: yesterday's key cannot open today's blob, material copied out of its habitat does not decrypt, and the chosen life cycle (`dormancy(30,90)`) keeps an operator alive through a month of neglect and dead after a quarter | `test_bubble_life.py` (27) + `test_lifecycle_eval.py` (9) with two negative controls; matrix in `docs/bubble-lifecycle.md`; suite 479 OK | **the ratchet does not expire material already captured** — it bounds future exposure only, and the pack is still plaintext |
| C22 | Permanence is treated as the vulnerability: the re-seal interval is a security parameter, and a bubble past its deadline is refused rather than warned — the refusal quoting the horizon and margin it was derived from | `test_cadence.py` (15) | cadence is arithmetic, not a scheduler: nothing here proves the re-seal actually ran |
| C23 | A sealed artefact describes itself to a stranger — version, era, window, policy, habitat digest, chain anchor — parseable with no key and none of this project's code, refusing downgrade, truncation, trailing bytes and each mismatched fact by name | `test_bubble_header.py` (15) | the header is unsecret and unsigned: it states claims, it does not prove them |
| C24 | Under a break of the mathematics the loss is bounded and enumerable: destroyed eras stay secret under any compute, and every era is partitioned into permanently-safe or exposed — including the false-destruction case where a pack carried its own wrapped key | `test_exposure.py` (14); permanence table in `docs/bubble-composition.md` (365 eras: ciphertext-only 0/365, host capture 166/365, post-re-seed 1/365, destroyed 0) | says which days are lost, not how to keep them; a KEM break exposes every era whose wrapped copy still exists. The 365-era figures come from a driver (`work/permanence/permanence.py`) that is not in this bundle, so `test_exposure.py` proves the partition logic, not that table |
| C25 | A ledger can be attributed to the custody-chain epoch that sealed it, from the artefacts, and the attribution survives a key rotation: the shipped ledger (sealed at 01:14Z under epoch 1) resolves to epoch 1 and not to the live epoch-2 key, which reports all 21 signatures as failed | `test_ledger_key.py` (9); `LEDGER-EVIDENCE.md` | attribution measures signatures only, so it says whose key a ledger carries, not that its contents are true, and it does not authenticate the chain (`key_rotation.verify_chain_of_custody` does that) |
| C26 | Every python file the docs name either ships in this bundle or is registered with where it lives, and the bundle's own table of contents describes the tree it ships with — so a reader following a filename out of a doc cannot end up nowhere unexplained | `test_docs_references.py` (6) including two negative controls; `test_bundle_manifest.py` (5) including a missing file and a stale size; `docs/REFERENCED-FILES.md`; `MANIFEST.md` | proves the docs and the tree agree about *filenames and sizes*; it says nothing about whether the registered file does what the doc says, and the registry itself is a claim about another host that this bundle cannot verify |

## Residual risks — stated, not hidden

- **R1 — key capture.** Everything rests on the operator key and passphrase. An attacker who reads
  process memory on the signing host, or who obtains both factors, owns every bubble. Custody,
  modes and shard sealing raise the cost; none of them make capture impossible.
- **R2 — the passphrase is one secret.** k-of-n sharing protects against a copied shard *set*, not
  against the passphrase leaking. A second, independent factor now exists — `attested_restore`
  refuses to reconstruct anything unless k distinct devices prove themselves (C16) — but it is
  enforced only when a caller passes a root and device directories (C17). A recovery script that
  omits them is back to one factor.
- **R3 — no freshness.** Nothing rejects an old bubble replayed today. Any consumer that needs
  freshness must impose its own floor on `epoch`/`issued_at`.
- **R4 — copy is lossless.** A bubble is JSON and bytes. Copying it changes nothing; "grabbing a
  bubble without squashing it" is not a security property, it is how files work. The security
  question is always who holds the key.
- **R5 — Windows ACLs.** The key file's ACL is `admin/SYSTEM/Administrators`. That was verified by
  hand once; no test asserts it, because Windows ACL semantics do not map onto the POSIX-mode checks
  the suite can run.
- **R6 — third-party ML-DSA.** Post-quantum hardness is inherited from the `mldsa` implementation.
  This project neither verifies nor reimplements that.
- **R7 — the envelope is not rotated.** Rotating the signing key does not change the passphrase or
  the shard set. A copied shard set stays attackable at the same offline cost after a key rotation;
  only re-sealing the envelope (new passphrase, new split) closes that window.
- **R8 — the shipped ledger's reproduction claim does not re-prove.** The bundle's `sats/ledger.jsonl`
  verifies under its sealing key (epoch 1, `a20dc3ec…`) but two of its fourteen reproduction
  transcripts no longer hash to their recorded values, and one gate log records zero bytes, so the
  k=2 reproduction requirement fails on the `test` stage. It cannot be repaired without the epoch-1
  private key, which was destroyed by design. The hashes and the reasoning are in
  `sats/LEDGER-EVIDENCE.md`.

## Language that must not be used

- "quantum-proof", "unbreakable", "the bubble cannot be squashed" — C1–C13 do not support any of it.
- "harder to forge" — the signature is either valid or not; the softer framing was retired in F2.
- "k-of-n protects the key" — true only for a *copied shard set*, and only with R2 attached.
