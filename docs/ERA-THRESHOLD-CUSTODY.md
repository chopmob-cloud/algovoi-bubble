# ERA threshold custody and Perishable Habitat Quorum

Status: v0.9.0 additive overlay; sandbox reference model; Stage 4 live
issuance remains owner-approval HOLD.

This release adds two modules over the unchanged ERA core:

- `src/era_custody.py` — threshold root custody using the existing
  `shamir_split.py` GF(256) split.
- `src/era_quorum.py` — Perishable Habitat Quorum (PHQ), the quorum
  layer that makes authority perishable, habitat-bound and drifting.

`era_kdf.py`, `bubble_life.py`, `epoch_store.py`, `destroy_order.py`,
`shred_intent.py` and the seal format are not modified. No new
cryptographic primitive is introduced.

## Threshold root custody

`split_root(seed, *, threshold, shares)` accepts only a 32-byte `bytes`
seed and returns shards plus metadata. The root commitment is

```
SHA-256("bubble-era-root-v1|" || version || k || n || seed)
```

with `version`, `k` and `n` each one byte. The commitment therefore binds
the threshold parameters and the version, not just the seed.

`reconstruct_root(shards, *, metadata)` validates the metadata, combines
at least `k` distinct shares with `shamir_split.combine_verified`, and
then verifies the root commitment. A lowered `k`, a tampered share, a
mismatched commitment list, cross-split shards/metadata or malformed
metadata is refused.

`RootCustody(shards, *, metadata)` is a short-lived context manager:

- `__enter__` reconstructs the seed into an internal `bytearray`.
- `key_at`, `derive_era_key`, `seal` and `open_` work only while open.
- `__exit__` wipes the internal buffer on normal and exception exit.
- Use after exit, re-entry, nesting or a failed `__enter__` raises
  `CustodyClosedError`.
- `repr` is redacted and never contains the root or seed.
- `seal_with_shares` and `open_with_shares` are thin convenience
  wrappers.

The default recommended threshold is 3-of-5, but the API supports any
`1 <= k <= n <= 255`; callers choose the policy.

### Honest limits

- `shamir_split.combine_verified` returns immutable `bytes`, and
  `bubble_life.key_at` makes its own `bytes` copy. Python may make other
  copies. Wiping the context's internal `bytearray` is best-effort; it
  does not prove the root was erased from process memory or the
  interpreter.
- During reconstruction the root exists in process memory. A host that
  performs reconstruction can read it; software threshold custody is not
  hardware non-exportability and does not resist a compromised
  reconstruction host.
- `k` colluding share holders, or a compromised quorum operator, can
  reconstruct the root and derive every era. A subset of fewer than `k`
  shares reveals no information under the Shamir assumption.
- Re-splitting the same root with fresh randomness creates new shares but
  does not revoke old threshold shares. Revocation requires a new root
  and re-sealing.
- `EpochStore.prune` removes the stored copy and writes a tombstone;
  shares or a retained seed can still rederive the era key. Shredding is
  not proof of irreversible erasure.

## Perishable Habitat Quorum

A quorum is not a static list of standing verifier IDs. A registered
verifier counts for an era only while it holds a live `breath` signed
with both ML-DSA-65 and Ed25519 (`sign_binding.SignatureBundle`).

A breath binds, in canonical length-prefixed form:

- version, verifier ID, custody domain, key lineage and action purpose;
- suite ID and era;
- habitat digest;
- chain epoch, expiry and a monotonic counter.

The purpose is required (empty is refused) and is included in the
hybrid-signed body. `destruction_purpose` hashes length-prefixed fields
with SHA-256 under distinct prefixes (`phq-destroy-v1|…`,
`phq-drift-v1|…`), so the encoding is injective and delimiters inside
identifiers cannot collide; a destruct breath cannot be replayed as a
drift, or as a different destruction intent. A destruction purpose binds
the full signed intent payload (not just its identifiers), so a second
intent reusing the same `intent_id`/`ledger_id` cannot reuse breaths. A
breath is a strict 13-field object; unexpected extra fields are refused
by verification and by the journal. A breath
lifetime is bounded: `expiry - chain_epoch` may not exceed
`MAX_BREATH_TTL` (1000 chain epochs), and at most 256 breaths are
accepted in one call. An `add` drift purpose additionally commits to the
new entry's domain, lineage and both raw public keys, so quorum breaths
cannot be redirected to different key material for the same verifier ID.

`sign_breath` produces the breath. `verify_breath` checks the registry
entry, domain/lineage binding, suite/era/habitat/chain-epoch/purpose
binding, expiry against the supplied `now_epoch`, the lifetime bound and
the hybrid signature. If ML-DSA-65 is unavailable, signing and
verification fail closed.

`certify_breaths` requires:

- a registered verifier for every breath;
- a valid hybrid signature for every breath;
- distinct verifier IDs and distinct custody domains;
- at least `threshold` live breaths (`threshold >= 2`);
- a fresh `BreathJournal` (append-only by convention) and strictly
  increasing per-verifier counters.

The journal is append-only by convention: one JSON record per
certification, written with flush and fsync; on POSIX the containing
directory is fsync'd too. Access takes an OS file lock on a sibling
`.lock` file and re-reads the counters under that lock before appending,
so two independent `BreathJournal` instances cannot both accept the same
counter. A write error, fsync error, malformed line, torn read or
non-monotonic counter marks it stale; every later call refuses. There is
no in-memory fallback. The journal has no MAC or hash chain and is not
rollback-resistant: an actor with write or delete access to the journal
path can restore an earlier snapshot and replay a breath. Counter replay
refusal holds against non-rollback adversaries; rollback protection
requires an external checkpoint or protected storage.

`apply_drift` supports `add` and `remove` membership changes only,
requires `effective_era == current_era + 1`, and requires the breaths'
authenticated `era` to equal `current_era`; a drift is therefore
effective only at the next era and only on breaths actually live at the
current era.

- it requires a valid live quorum breath set;
- it is effective only at `current_era + 1`;
- an added verifier must have a fresh ID, custody domain, lineage and
  hybrid key material;
- a removal may not leave fewer members than the threshold.

`apply_drift` consumes the breath journal before returning the new
registry. The caller must persist the returned registry durably before
relying on the new membership; a crash after journal consumption but
before registry persistence leaves the old registry with burned
counters, which fails closed. The journal record and the returned
registry are not written in one cross-file transaction.

`evaluate_with_quorum` calls the existing `shred_intent.evaluate`
unchanged. If I9 refuses, or any quorum check refuses, no breath is
consumed. If I9 would execute, the overlay refuses any decision whose
`executed_count` is not exactly 1 or whose `eras` is not the one approved
era. It then re-binds the winning intent using the same I9 evaluator and
the same deterministic key as `shred_intent.evaluate` (parsed
`created_at`, ties by `intent_id`), including cancellation, grace, ledger
and destroyed-era checks. All of its signal identities must hold
certified live breaths, there must be at least `threshold` distinct signal
identities, and the live quorum must cover every signal. The returned
decision keeps the I9 fields and adds `quorum_verifiers` listing the
accepted breath verifiers. I9 conditions are preserved: one-era signed
intent, a valid signer signature, at least two distinct registered
verifier keys naming the same failed ledger, grace elapsed on a monotonic
clock, no valid owner cancellation, and the era not already destroyed.
The `shred_intent` module is not modified; its selection order is mirrored
and pinned by a tie-break test. The mirror is a maintenance coupling:
any future change to `shred_intent.evaluate` selection must update this
overlay or the two can diverge.

### Honest limits

- Domain and lineage are policy fields. Without hardware attestation they
  are self-reported; a shared host, a forged domain or a shared custody
  domain with `k` shares is not made safe by the quorum code.
- The threshold is a software policy. An adversary or AI that captures or
  coerces `m` live verifiers inside one freshness window can still pass.
  Breath expiry, drift and refusal codes raise cost and shorten the
  window; they are not absolute AI prevention.
- A denial of service is possible if fewer than `m` live breaths are
  available. The design fails closed, so availability is a stated cost.
- `now_epoch` and `chain_epoch` are caller-supplied integers; this
  library cannot detect a lying or skewed clock and does not verify chain
  height itself. The caller must supply the authentic chain epoch, and
  the lifetime bound limits but does not eliminate a stale-clock caller.
- Single-use is enforced per journal path against a non-rollback
  adversary. A deployment that uses separate journal files for the same
  action domain allows a breath to be accepted once per journal; persist
  one journal per policy domain. The journal has no MAC or hash chain,
  so an actor with write or delete access can roll counters back; an
  external checkpoint or protected storage is required for that threat.
- A refusal during validation consumes no counter. A failed journal
  write or fsync can leave a record in the file while the gate refuses;
  this burns counters (fail-closed availability cost) and never bypasses
  a check. "Refusal writes nothing" describes validation refusals, not
  a failed durable append.
- Ed25519 is not post-quantum. The hybrid bundle is a hybrid posture, not
  a proof that the scheme survives every future break. ML-DSA-65 absence
  fails closed.
- The public habitat digest is not a trusted receipt anchor. A real
  receipt anchor remains an external checkpoint or SCITT receipt.
- The module is a library state machine; it does not by itself execute
  on-chain destruction. Stage 4 live issuance remains owner-approval
  HOLD.

## AI and post-quantum posture

The design answers the threat model in two limited senses:

- **Shor-class quantum attacks:** Shamir's GF(256) split is
  information-theoretic for fewer than `k` shares, and SHA-256, HKDF and
  AES-256-GCM have no practical quantum break. The hybrid signatures add
  ML-DSA-65 beside Ed25519. The 32-byte root has an approximate 128-bit
  Grover bound; this is a bound, not a proof of deployment security.
- **AI-speed exploitation:** the primary controls are the biological
  lifecycle (perishable authority, habitat binding, short expiry,
  quorum-gated drift, no counter consumption when a refusal completes
  all checks, visible tombstones) rather
  than a claim that AI cannot attack cryptography. Rapid automated
  credential reuse is met by monotonic counters, chain-epoch binding and
  a fail-closed journal; operator impersonation is met by registered
  keys and hybrid signatures; prompt injection and context theft are
  outside the cryptographic layer and must be handled by the caller.

What this release does not claim: AI-proof, quantum-proof, hardware
non-exportability, tamper resistance, E2E PQC encryption, or that a
quorum prevents a compromised `m`-of-`n` set.

## Tests and mutations

- `tests/test_era_custody.py`: 23 tests covering every threshold subset,
  malformed metadata, commitment binding, cross-split refusal, API
  equivalence, seal/open negative cases, prune behaviour, zeroisation
  and context lifecycle.
- `tests/test_era_quorum.py`: 19 tests covering hybrid breath
  verification, field, purpose and signature tampering, expiry and
  lifetime bounds (sign and verify paths), unregistered and duplicate
  domains, counter replay, journal fail-closed, torn reads, second-instance
  reload, POSIX concurrency and no-OS-lock refusal, ML-DSA absence, intent
  selection with cancellation, drift quorum/next-era/unique constraints,
  signal coverage and I9 preservation.
- `tools/era_custody_mutation_check.py`: 7/7 mutants caught.
- `tools/era_quorum_mutation_check.py`: 22/22 mutants caught.

The biological-envelope framing is design motivation, not a security
proof. The mechanism is the deterministic state machine above; a hostile
reviewer can test it without accepting the metaphor.
