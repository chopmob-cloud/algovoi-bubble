# ERA threshold custody and Perishable Habitat Quorum

Status: v0.9.0 additive overlay, v0.9.1 red-team patch; sandbox reference
model; Stage 4 live issuance is outside the v1.0.0 scope and adopter-owned.

This release adds two modules over the unchanged ERA core, with v0.9.1
hardening the Perishable Habitat Quorum journal, epoch metadata, I9
winner cross-check, key-role tests and pre-verification checks:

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
- `key_at`, `derive_era_key` and `open_` work only while open.
- Since the 2026-12-22 v1.0.0 update, `seal` refuses: data sealed under a root-derived key can never be
  shredded. Seal under `EpochStore.create()` keys instead.
- `__exit__` wipes the internal buffer on normal and exception exit.
- Use after exit, re-entry, nesting or a failed `__enter__` raises
  `CustodyClosedError`.
- `repr` is redacted and never contains the root or seed.
- `open_with_shares` is a thin convenience wrapper; `seal_with_shares` refuses
  since the same update.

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
  shares or a retained seed can still rederive a legacy derived era key;
  `EpochStore.create()` keys are random and not seed-rederivable, while
  `put()`-imported derived keys are not shred-protected. Shredding is not
  proof of irreversible erasure for derived keys.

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
- a fresh `BreathJournal` (logically append-only by convention; atomic snapshot replacement) and strictly
  increasing per-verifier counters.

The journal is logically append-only by convention: one JSON record per
certification is added as a new line, and each append writes a complete
candidate snapshot to a unique sibling temporary file, flushes and fsyncs
it, then atomically moves it over the journal with `os.replace`; on POSIX
the containing directory is fsync'd too. The file is therefore rewritten
via atomic replacement, not in-place `O_APPEND`. A crash, short write or
failed fsync cannot leave a torn live journal: the previous complete
snapshot remains in place for a write or fsync failure before `os.replace`.
A failure of the parent-directory fsync after `os.replace` has already made
the new snapshot visible; the call fails closed, marks the instance stale and
refuses, and the operator must reconcile against the external checkpoint.
Each append rewrites the whole journal snapshot, so per-append memory and I/O
cost is O(journal size) and unbounded growth is a caller-managed availability
cost (rotate or archive with an external checkpoint). This guarantee is against the appending writer;
a concurrent non-cooperating writer that bypasses the lock can clobber or
replace the file, which is the disclosed residual. On POSIX `consume` returns
only after the containing directory fsync; on Windows no directory fsync is
performed. Every new journal record requires `chain_epoch` and `now_epoch`
(public `journal.consume()` rejects a call without both); legacy epoch-less
records are accepted on load but do not advance the epoch high-water mark, so
callers must supply the authentic values. The record stores the `chain_epoch` and
`now_epoch` supplied to the gate, and later appends refuse a lower
`chain_epoch` or `now_epoch` than the last record on that journal. Access
takes an in-process per-path lock and then an OS file lock on a sibling
`.lock` file, and re-reads counters and epoch metadata under those locks
before appending. The in-process lock is required because Windows
byte-range locks are process-owned: two threads in one process opening
separate handles would not exclude each other on Windows alone. The OS
lock is advisory among cooperating users of this module; a non-cooperating
writer with path access is outside that protocol
and is part of the disclosed rollback/tamper residual.

An operator can repair an unterminated trailing fragment with
`recover_torn_tail(expected_counters={...}, expected_chain_epoch=...,
expected_now_epoch=...)` under the same lock. Every call requires the
surviving counters and epoch high-water marks copied from an external
checkpoint; a missing journal is refused, recovery requires at least one
authenticated v2 record in the surviving prefix (a legacy-only torn journal
must be migrated or restored from a checkpoint rather than repaired), and recovery refuses
unless the surviving prefix values (or, when a JSON tail is explicitly
accepted, the values including that tail) match the checkpoint exactly. It
validates every complete record first, drops a
non-JSON trailing fragment, and writes the repaired file through the atomic
snapshot path. A tail that decodes to JSON is
refused by default, because a truncated write can still be valid JSON and
cannot be proved complete; `recover_torn_tail(accept_complete_tail=True,
expected_counters={...}, ...)` appends the newline only when the supplied
checkpoint values match the tail exactly, and an accepted tail must carry
explicit `chain_epoch` and `now_epoch` fields. A complete-looking
record that fails schema or monotonic validation is always refused without
modifying the file. The repair cannot restore deleted records, so rollback
protection still requires an external checkpoint or protected storage.
Malformed complete records, non-monotonic counters, rolled-back epoch
metadata, a MAC/chain failure, a failed durable append or a failed recovery
mark the journal stale; every later call refuses. There is no in-memory
fallback. v1.0.0 journal records are version 2 and carry `prev_mac` plus an
HMAC-SHA256 `mac` over a domain-separated canonical record
(`bubble-journal-record-v2\0` prefix, distinct from the legacy prefix and
legacy checkpoint labels), chained from `GENESIS_MAC` (`"0" * 64`). Writes require a caller-supplied `mac_key` of at least 32 bytes;
an empty or short key, a missing MAC, a broken `prev_mac` chain or a MAC
mismatch is refused. Legacy v1 records are refused by default. Migration requires
`allow_legacy=True`, a `mac_key`, plus a `legacy_checkpoint` built with
`make_legacy_checkpoint(mac_key, ..., legacy_records=...)` or an equivalent
external record containing the legacy `counters`, `chain_epoch`, `now_epoch`,
`prefix_sha256` and its `mac`; the checkpoint MAC is verified with the journal
key, `prefix_sha256` pins the exact canonical legacy prefix, the legacy
prefix counters/epochs must match that checkpoint exactly (and an empty or
missing journal prefix must match a checkpoint that states empty counters and
no epoch high-water marks), a legacy record
with an empty `breaths` list is refused, and the first v2 record's `prev_mac`
is anchored to the domain-separated digest of the legacy prefix rather than
`GENESIS_MAC`, so rewriting the prefix contents or order (even with the same
aggregate counters and epochs) is refused before migration and breaks the
chain after migration. The legacy checkpoint pins only the legacy prefix; it
does not provide rollback protection for the v2 suffix. Truncating a migrated
journal to an earlier valid v2 prefix still requires an external checkpoint
or protected storage, as for any v2 journal. Recovery requires at least one
authenticated v2 record in the surviving prefix; a legacy-only torn journal
must be migrated or restored from a checkpoint rather than repaired.
`make_legacy_checkpoint` must be built from a trusted offline copy or backup
of the legacy prefix, not from the live journal after an untrusted write: the
checkpoint MAC authenticates the checkpoint and the included prefix digest,
so building it from tampered bytes pins the tampered state.
Legacy records are accepted only before any
authenticated record, and a v1 record after a v2 record is refused. Recovery
refuses a journal prefix that has no authenticated v2 record. The MAC authenticates
records against a writer who does not hold the key, but it is not
rollback-resistant: an actor holding both the journal path and the `mac_key`
can delete or rewrite an earlier chain, and a delete-and-rollback to an
earlier valid prefix is not detected without an external checkpoint or
protected storage. Counter and epoch rollback refusal holds against
non-rollback adversaries; rollback protection requires an external
checkpoint or protected storage. `mac_key` is not stored in the journal; it is
a software key managed by the caller and is outside the custody ladder in
v1.0.0. The atomic-replace guarantee assumes a local filesystem with atomic
rename; network filesystems that do not provide that guarantee are outside
the claim, and on Windows the module does not fsync a directory.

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
era. It then re-binds the winning intent using the same I9 evaluator,
`shred_intent._parse` for `created_at`, and the same deterministic key as
`shred_intent.evaluate` (parsed `created_at`, ties by `intent_id`),
including cancellation, grace, ledger and destroyed-era checks. The
re-bound winner is cross-checked at runtime against the I9 activation-cap
record for every candidate ID: the activation-cap refusal string expected
for every non-winner must be present, and the winning intent's cap string
must be absent. The overlay compares exact constructed reason strings
(`intent_id` concatenated with the documented activation-cap suffix) rather
than parsing suffixes; because membership uses full-string equality, an
intent ID containing punctuation cannot be misclassified. If selection or
reason wording changes, the gate fails closed rather than certify breaths
for a different intent. The intent list and cancellation list are capped at
32 intents and 64 cancellations before I9 evaluation; this bounds counts but
not the per-candidate re-binding cost, since each of the 32 candidates re-runs
I9 and `shred_intent.evaluate` calls `verify_cancellation` twice per
cancellation (worst case 33 × 64 × 2 = 4,224 classical Ed25519 verifications
per call). Callers must rate-limit the gate. All of its signal identities
must hold certified live breaths, there must be at least `threshold`
distinct signal identities, and the live quorum must cover every signal.
The returned decision keeps the I9 fields and adds `quorum_verifiers`
listing the accepted breath verifiers. I9 conditions are preserved: one-era
signed intent, a valid signer signature, at least two distinct registered
verifier keys naming the same failed ledger, grace elapsed on a monotonic
clock, no valid owner cancellation, and the era not already destroyed.
The `shred_intent` module is not modified; its selection order is mirrored,
pinned by a tie-break test, and checked at runtime against the I9 cap
record. The mirror is a maintenance coupling: any future change to
`shred_intent.evaluate` selection or its activation-cap reason wording
must update this overlay or the gate will fail closed.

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
  library cannot detect a lying or skewed clock on first use and does not
  verify chain height itself. The journal records both values and refuses
  a lower value than the last accepted record, which blocks stale-clock
  replay after a higher epoch has been observed on that journal; a fresh
  journal, a rollback of the journal, or a caller that never presents a
  newer epoch remains dependent on the authentic chain clock. The caller
  must supply the authentic chain epoch, and the lifetime bound limits but
  does not eliminate a stale-clock caller.
- Single-use is enforced per journal path against a non-rollback
  adversary. A deployment that uses separate journal files for the same
  action domain allows a breath to be accepted once per journal; persist
  one journal per policy domain. v2 records carry an HMAC-SHA256 chain, so an
  actor with write access but without the `mac_key` cannot forge or alter a
  record; an actor holding both the path and the key, or a delete-and-rollback
  to an earlier valid prefix, still requires an external checkpoint or
  protected storage. Legacy v1 records load before an authenticated record and
  a v1 record after v2 is refused (no silent downgrade); the legacy prefix
  is checkpointed and anchored into the first v2 record, an empty breath
  list is refused, and the journal HMAC uses a domain-separation label.
  `recover_torn_tail(expected_counters={...}, expected_chain_epoch=...,
  expected_now_epoch=...)` drops only a non-JSON unterminated trailing fragment
  and refuses a missing journal, a mismatched checkpoint, or a JSON tail unless explicitly accepted with matching
  checkpoint values and explicit tail epoch fields; it cannot restore
  deleted lines or repair a malformed complete record. The lock is advisory
  among cooperating module users plus an in-process per-path lock (needed on
  Windows where byte-range locks are process-owned), atomic replacement assumes a local
  filesystem, and Windows directory fsync is not performed.
  Callers must also rate-limit; the first caller-supplied epoch accepted on
  a fresh journal can inflate the epoch high-water mark and make the journal
  refuse all lower epochs until it is restored from a protected checkpoint
  (fail-closed availability cost, not a replay bypass). The in-process lock
  is keyed by resolved path; hard-linked aliases are outside it.
- Recovery is fail-closed if the external checkpoint does not exactly match
  the surviving prefix. If the checkpoint is ahead of the journal (for
  example after a record the journal did not retain), recovery refuses;
  the operator must restore from the checkpoint or a backup rather than
  expect recovery to recreate lost records. If I9 selection or reason
  ordering changes so that single-intent candidate filtering diverges from
  the full I9 selection, the overlay refuses closed (a liveness cost, not
  a bypass) until the change is reviewed. First use accepts whatever
  authentic epoch the caller supplies; the journal refuses lower values
  but permits equal values, so first-use and same-epoch callers depend on
  the authentic chain clock and a monotonic deployment policy.
- Key roles are enforced by `isinstance` checks for `Ed25519PublicKey` and
  `MLDSA65PublicKey` in the registry and signing paths. Tests pin that an
  Ed25519 key in the PQC role and an ML-DSA key in the classical role are
  both refused, so a duck-typed refactor that collapses the hybrid posture
  fails the suite.
- A refusal during validation consumes no counter. A failed journal
  write or fsync leaves the previous complete snapshot in place (v0.9.1
  atomic snapshot append), while the calling instance becomes stale and
  refuses; a fresh instance can continue from the last durable snapshot.
  "Refusal writes nothing" describes validation refusals and failed
  durable appends; no partial record is left in the live journal.
- `certify_breaths` refuses an oversized, duplicate, unregistered or
  below-threshold request before any hybrid signature verification. Encoded
  breath objects are capped at `MAX_BREATH_BYTES` (16 KiB); the cap is also
  enforced in `verify_breath`. A caller that presents up to
  `MAX_QUORUM_BREATHS` (256) distinct, registered, validly-signed breaths
  can still force that many Ed25519 and ML-DSA-65 verifications per call,
  and the total encoded request is bounded at 256 × 16 KiB (4 MiB) of JSON
  parsing before verification; the library has no per-caller rate limiter.
  Deployments that expose the gate must authenticate callers and apply rate
  limiting; availability is a stated residual.
- Ed25519 is not post-quantum. The hybrid bundle is a hybrid posture, not
  a proof that the scheme survives every future break. ML-DSA-65 absence
  fails closed.
- The public habitat digest is not a trusted receipt anchor. A real
  receipt anchor remains an external checkpoint or SCITT receipt.
- The module is a library state machine; it does not by itself execute
  on-chain destruction. Stage 4 live issuance is outside the v1.0.0 scope and adopter-owned.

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
- `tests/test_era_quorum.py`: 34 tests covering hybrid breath
  verification, field, purpose and signature tampering, expiry and
  lifetime bounds (sign and verify paths), unregistered and duplicate
  domains, counter replay, journal fail-closed, atomic snapshot failure,
  torn tail recovery, malformed-complete-line recovery refusal, journal
  chain/now epoch rollback, second-instance reload, POSIX and Windows
  concurrency (the concurrency test runs on both; CI has a Windows job
  for the `msvcrt` path), no-OS-lock refusal, ML-DSA absence, intent
  selection with cancellation and I9 winner cross-check, drift
  quorum/next-era/unique constraints, signal coverage, exact key roles,
  pre-verification rejection and I9 preservation.
- `tools/era_custody_mutation_check.py`: 7/7 mutants caught.
- `tools/era_quorum_mutation_check.py`: 40/40 mutants caught (v1.0.0).

The biological-envelope framing is design motivation, not a security
proof. The mechanism is the deterministic state machine above; a hostile
reviewer can test it without accepting the metaphor.
