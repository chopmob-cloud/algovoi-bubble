# Changelog

All notable changes to this project are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project follows
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - updated in place 2026-12-22

One last change to v1.0: shredding now works for eras created this way.

### Added
- `EpochStore.create()` generates an independent random key per era.
- `EpochStore.destroy()` destroys one named era and keeps a tombstone.

### Changed (breaking)
- `RootCustody.seal()` and `seal_with_shares()` now refuse. A key derived from a root
  can be derived again, so data sealed under it could never be shredded. `open_()`
  still reads earlier data.
- `bubble-verify` uses a random stored key instead of a public demo seed.

### Limits
- Data already sealed under derived keys is still open to whoever holds the seed or an
  earlier key. Re-seal it under a created era key and destroy the old seed.
- A copied key, or a backup of the store together with the vault key, still opens a
  destroyed era.
- `key_at`, `ratchet` and `derive_era_key` remain for reading earlier data. Do not seal
  new data that must be shredded under them.

## [1.0.0] - 2026-12-19

Final public build of the software-ready custody ladder and external plugin
surface. v1.0.0 is the terminal public release; post-v1 providers ship as
separate packages against the frozen API v1.

Scope note: Stage 4 live issuance and live wiring are outside the v1.0.0
scope and left to adopters under their own governance. Earlier changelog
entries retain the historical "owner-approval HOLD" wording; that pending
gate does not describe the v1.0.0 position. Historical entries may also say
"independent review" or "independent red-team" for internal adversarial or
model review; none is a named independent third-party audit.
Documentation update (in-place): the README now carries an estate scope table naming
algovoi-substrate-pqc, avm-algovoi-falcon and the private substrate2 tree as separate
from Bubble v1.0.0.
Documentation update (in-place): README current evidence pointers now cite the r11
record and the IETF reference is updated to draft-av-bubble-pqc-01 (posted
2026-12-19, expires 2027-06-22); the external audit brief is refreshed to v1.0.0.

### Added

- Software custody mitigation slice for share theft and verifier coercion:
  `era_share_vault.py` (Argon2id + AES-256-GCM share envelopes with a strict
  canonical schema, KDF floor/ceiling and full AAD binding, fresh salt/nonce
  per seal, and `reconstruct_checked` topology-first reconstruction),
  `era_custody_topology.py` (declared host/domain canonicalisation, effective
  threshold calculation and separation refusal), `era_action_policy.py`
  (action-class thresholds, strict `phq-action-v1` purpose namespace and
  two-phase pending certificates with veto windows; destruction stays on the
  unchanged I9 path) and `era_pending_intent.py` (append-only HMAC-chained
  journal with an anchored head for certificates, vetoes, finalisations and
  rate records). Stage 4 live issuance is outside the v1.0.0 scope and
  adopter-owned; the controls are software layers, not hardware custody.
  `PendingJournal.recover(...)`
  (or `recover=True`) adds the fresh-process recovery path for a crash between
  journal fsync and anchor replace; normal construction still refuses a
  mismatched anchor, recovery refuses a missing anchor for a non-empty journal,
  and an empty sequence-0 anchor is written at construction for first-append
  crash recovery.
- Keyed journal authentication for `era_quorum.BreathJournal`: v2 records
  carry `prev_mac` and an HMAC-SHA256 `mac` over the canonical record, chained
  from `GENESIS_MAC`. Writes require a `mac_key` of at least 32 bytes; legacy
  v1 records load for migration but a v1 record after an authenticated record
  and every MAC, chain or key failure is refused. `recover_torn_tail` verifies
  the chain on every surviving and accepted tail record.
- `bubble_custody.KeyRef`, `CustodyPolicy`, `CustodyStatement` and
  `make_statement`: public key references, policy checks over rung, algorithm,
  operation and message size, and deterministic audit statements with no
  private material.
- `bubble_custody_plugins`: opt-in external provider plugin API v1 with
  `PluginDescriptor`, `CustodyProviderPlugin`, allowlisted entry-point
  discovery (`ALGOVOI_BUBBLE_CUSTODY_PLUGINS`, empty disables discovery),
  duplicate/name/API/capability refusals and the public `run_tck` conformance
  suite. `open_backend` falls through to an allowlisted external plugin.
- `bubble_custody_broker`: narrow JSON-compatible broker protocol v1 with
  policy and algorithm checks on every request, public capability statements
  and a local test client.
- Packaged author kit (`bubble_author_kit`) containing the API reference,
  descriptor JSON schema and template plugin, plus the `bubble-custody-tck`
  and `bubble-author-kit` commands. Example distribution under
  `examples/custody_plugin_template`.
- Documentation `docs/CUSTODY-PLUGIN-API.md` fixing API v1, the allowlist,
  broker boundary, compatibility policy and the TCK.

### Fixed

- In-place v1.0.0 hardening for `epoch_store.EpochStore`: `get`, `put`, `eras`
  and `prune` now reload the on-disk index under a per-root thread lock and an
  OS file lock (fcntl on POSIX; retrying msvcrt byte lock on Windows), so a
  stale handle cannot resurrect a destroyed era or list or decrypt a restored
  destroyed file, and concurrent puts allow exactly one writer. Private-core
  mutation coverage rises to P84-P86 (84/84). Verified by the ERA break
  harness and prolonged soak recorded in
  `evidence/cleanroom-v1.0.0-20261219-r4.txt`.
- The PKCS#11 ladder rungs now route existing ML-DSA-65 keys past the
  Ed25519/ECDSA provider when it raises `UnsupportedAlgorithm` for an
  ML-DSA key type, and the `pkcs11-software` and `pkcs11-enterprise` rung
  providers are restricted to the ladder contract algorithms `ml-dsa-65` and
  `ed25519`. Found by live software-token testing on softhsm2pqc 0.1.6;
  see `evidence/software-token-v1.0.0-20261219.md`.
- Additional hostile TCK coverage for bad signatures, unstable capabilities
  and lifecycle leaks.
- `PluginDescriptor` now refuses algorithms outside the ladder contract
  `ml-dsa-65` and `ed25519` at load time, with CUST8 mutation coverage.
- `BreathJournal` migration now verifies a MAC-authenticated legacy
  checkpoint (`make_legacy_checkpoint`), whose `prefix_sha256` pins the exact
  canonical legacy prefix contents and order (not only aggregate counters and
  epochs), enforces the checkpoint counters/epochs against an empty or
  missing journal prefix as well, refuses legacy records with an empty
  `breaths` list, tags the
  journal-record, legacy-prefix and legacy-checkpoint HMAC inputs with
  distinct domain labels, and anchors the first v2 record's `prev_mac` to the
  legacy prefix so a rewritten prefix breaks the chain. Recovery requires at
  least one authenticated v2 record in the surviving prefix; a legacy-only
  torn journal must be migrated or restored from a checkpoint.
  The legacy checkpoint pins only the legacy prefix, not rollback of the v2
  suffix; replacing the legacy prefix after migration still breaks the chain.
  ERA quorum mutation coverage rises to EQ1-EQ40 (40/40).
- Plugin discovery public APIs no longer accept caller-supplied entry points;
  the pinned entry-point value must resolve to the loaded plugin class in its
  own module; distribution-name comparison uses PEP 503 normalisation; helper
  modules are covered by the pinned-distribution trust boundary rather than
  separately verified; the
  open-time probe checks key parsing, key stability and two distinct messages;
  and the local broker client checks echoed `key_id`, `algorithm` and
  `message_sha256` on sign responses, re-verifies the signature against the
  returned public key, and checks the algorithm/parse of public keys.
  Custody mutation coverage rises to CUST1-CUST17 (17/17), including that
  both the open probe and TCK require `provider.verify` to accept a valid
  signature as a real bool, and that a plugin whose entry-point module cannot
  be traced before load is refused fail-closed.

### Changed

- Version bumped from 0.9.1 to 1.0.0; v1.0.0 is the last public build.
- Documentation and assurance clarification: the v0.9.1 and v1.0.0 red-team
  rounds are internal adversarial review, not a named independent third-party
  audit; NIST CAVP KAT fixtures are library self-tests, not CAVP validation or
  CMVP certification; v1.0.0 PKCS#11 evidence used software tokens and AWS KMS
  with a fake client, with no hardware HSM or production KMS tested; X448 + ML-KEM-768
  is a separate research profile, not the X25519MLKEM768 hybrid TLS codepoint;
  `secp256k1/ECDSA` and ECDSA P-256 are chain-specific/classical compatibility
  profiles, not PQ-authoritative keys; `BubbleCA`/`BubCert` is a custom reference
  format, not X.509 composite PKI.
- Added `docs/AGENT-PAYMENT-THREAT-MODEL.md` mapping agent-payment threats to the
  shipped controls and disclosed limits, and `evidence/internal-red-team-w7r3-20261219.md`
  recording the internal adversarial review rounds, findings and residuals.
- Documentation clarification: Stage 4 live issuance and live wiring are outside
  the v1.0.0 scope and adopter-owned; Bubble does not ship, approve, operate or
  supervise production issuance, and no pending AlgoVoi approval gate is implied.

## [0.9.1] - 2026-12-19

Patch release addressing the independent red-team findings on v0.9.0.

### Fixed

- `era_quorum.BreathJournal` now writes each certification as a complete
  candidate snapshot to a sibling temporary file, fsyncs it and atomically
  replaces the journal, so a short write, crash or failed fsync leaves the
  previous complete snapshot in place rather than a torn live journal.
  `recover_torn_tail(expected_counters={...}, expected_chain_epoch=...,
  expected_now_epoch=...)` explicitly repairs an
  unterminated non-JSON trailing fragment under the journal lock, requiring
  counters and epoch high-water marks from an external checkpoint and
  refusing a missing journal. A JSON tail is refused by default and accepted
  only with `accept_complete_tail=True` plus matching checkpoint values, and
  an accepted tail must carry explicit epoch fields; malformed
  complete-looking records are always refused. The journal is logically
  append-only by convention but is rewritten through atomic snapshot
  replacement, not in-place `O_APPEND`.
- Journal records carry `chain_epoch` and `now_epoch` and public
  `journal.consume()` requires both; appends refuse a
  lower value than the last accepted record on that journal, blocking
  stale-clock replay after a higher epoch is observed. Legacy epoch-less
  records are accepted on load without advancing the high-water mark. First use and journal
  rollback remain caller-clock and external-checkpoint dependent; recovery is
  fail-closed when the checkpoint is ahead of the surviving journal, and a
  future I9 selection or reason change may refuse closed until reviewed.
- `evaluate_with_quorum` uses `shred_intent._parse` and cross-checks the
  re-bound winner against the I9 activation-cap record by exact constructed
  reason strings (full-string equality; no suffix parsing) at runtime,
  refusing closed if selection or reason wording diverges.
- `certify_breaths` refuses oversized, duplicate, unregistered and
  below-threshold requests before hybrid signature verification; encoded
  breaths are capped at `MAX_BREATH_BYTES` (16 KiB) in preflight and
  verification. The bounded 256-breath verification cost and caller rate
  limiting remain documented availability limits.
- `evaluate_with_quorum` bounds the intent and cancellation batches at
  `MAX_INTENTS`/`MAX_CANCELLATIONS` (32 intents, 64 cancellations) before any
  I9 evaluation. The caps bound counts, not the per-candidate re-binding cost:
  each of the 32 candidates re-runs I9 and `shred_intent.evaluate` calls
  `verify_cancellation` twice per cancellation, so the worst case is
  33 × 64 × 2 = 4,224 classical Ed25519 verifications per call; callers must
  rate-limit.
- Tests pin exact key roles (Ed25519 in the PQC role and ML-DSA in the
  classical role are refused), and the journal concurrency test now runs on
  Windows (`msvcrt`) as well as POSIX (`flock`); CI adds a Windows job. A
  per-path in-process lock serializes cooperating threads on every platform
  because Windows byte-range locks are process-owned.

### Tests

- A duplicate verifier ID in one `journal.consume()` batch is refused before
  writing; `tests/test_era_quorum.py`: 27 tests (was 19).
- `tools/era_quorum_mutation_check.py`: 30/30 mutants caught (was 22/22).

## [0.9.0] - 2026-12-18

### Added

- `era_custody.py`: additive threshold root custody over the unchanged ERA
  core, wrapping `shamir_split.py` for a 32-byte root seed with a root
  commitment that binds version, k, n and the seed. `RootCustody` is a
  short-lived context with best-effort wiping of its internal bytearray,
  redacted `repr`, and `CustodyClosedError` after exit, re-entry, nesting
  or a failed enter. `era_kdf`, `bubble_life`, `EpochStore`,
  `destroy_order` and the seal format are untouched.
- `era_quorum.py`: Perishable Habitat Quorum (PHQ), where a registered
  verifier counts for an era only while it holds a valid hybrid
  ML-DSA-65 + Ed25519 breath bound to suite, era, habitat, chain epoch,
  expiry, action purpose, custody domain, key lineage and a monotonic
  counter. Breath consumption uses a locked fsync'd journal (append-only by
  convention; rollback protection requires an external checkpoint;
  directory fsync on POSIX) that re-reads counters under the lock and
  fails closed on write errors, torn reads or counter replay. Membership
  drifts only by a live quorum and only at the next era. `apply_drift`
  consumes the journal before returning the new registry; the caller
  must durably persist the registry, and a crash between the two fails
  closed with burned counters. `evaluate_with_quorum` calls the existing
  I9 `shred_intent.evaluate` unchanged, re-binds the actual I9-accepted
  winner, and adds the live-quorum precondition. Validation refusals do
  not consume journal counters; a failed journal write or fsync can leave
  a record while the gate refuses, burning counters without bypassing a
  check. The journal is append-only by convention and has no MAC or hash
  chain; rollback protection requires an external checkpoint.
- `tests/test_era_custody.py`, `tests/test_era_quorum.py`,
  `tools/era_custody_mutation_check.py` (7/7 caught) and
  `tools/era_quorum_mutation_check.py` (22/22 caught).
- `docs/ERA-THRESHOLD-CUSTODY.md` with the threat model, honest limits
  and the AI/post-quantum posture. Stage 4 live issuance remains
  owner-approval HOLD.

## [0.8.5] - 2026-12-18

### Fixed

- `AwsKmsHsm.generate_key` now schedules deletion of a key it created when
  the post-create read-back fails: after clearing the label and ARN caches
  it calls `ScheduleKeyDeletion` with the seven-day minimum pending window.
  If that cleanup call also fails, the refusal and warning report both
  failures and state that the key is orphaned. Previously the key stayed
  active with only a warning. The KMS suite covers both outcomes and
  `tools/custody_mutation_check.py` adds CUST7 (7/7).

## [0.8.4] - 2026-12-18

### Added

- `bubble_custody.py` and the `bubble-custody` console script: the
  user-selectable custody ladder for authority and issuance keys. The four
  rungs are software (sandbox), software PKCS#11, AWS KMS, and enterprise
  PKCS#11 HSM as the ultimate option. HSM custody is optional; software
  remains the default, and no rung falls back automatically.
- `bubble_hsm_kms.py`: AWS KMS `HsmProvider` for Ed25519 and ML-DSA-65,
  with the 4096-byte RAW limit, local signature verification, no software
  fallback, and the optional `.[kms]` extra. On a post-create read-back
  failure the cache is cleared and an orphaned-key warning is raised.
- `SigningHalf` support in `sign_binding.py`, `BubbleCA` and `BubCRL`:
  authority keys may be software objects or HSM/KMS signing halves, while
  raw secret bytes remain refused (F8). `BubbleCA` refuses halves that do
  not match `own_cert`; `BubCRL.issue` refuses halves that do not match
  `issuer_cert`; `RoutedHsm.capabilities()` omits ambiguous algorithms.
- `tests/test_era_characterisation.py` pins the intact ERA construction:
  earlier era keys derive later keys, a retained seed rederives an era after
  `EpochStore.prune`, `bubble-verify` uses `bubble_life.key_at` and no
  ML-KEM call, the two ERA constructions differ, and `execute_destroy`
  removes process copies without preventing rederivation from the seed.
- Mutation coverage: `tools/pki_mutation_check.py` adds the two own_cert
  key-identity guards (41/41), `tools/crl_mutation_check.py` adds the two
  issuer key-identity guards (8/8), and the new
  `tools/custody_mutation_check.py` adds six guards (6/6); sign_binding
  parity tests pin software and HSM half bundles to `bundle_for`.

### Changed

- ERA claims corrected to match the unchanged core: the docs now state the
  root seed opens every era, an earlier era key derives every later key, and
  shredding removes the stored copy without erasing a retained seed or a
  copied ciphertext. The at-rest comparison is labelled as the derivation
  model; end-to-end PQC encryption is not claimed. Module count 43 -> 45,
  test module count 63 -> 66.

## [0.8.3] - 2026-12-18

### Fixed

- Ed25519 key generation through `bubble_hsm_pkcs11.Pkcs11Hsm` now pins
  `CKA_EC_PARAMS` to the DER-encoded id-Ed25519 OID (1.3.101.112,
  `06 03 2b 65 70`) in the `EC_EDWARDS_KEY_PAIR_GEN` template. SoftHSM2-based
  PQC tokens (`effectivesecurity/softhsm2pqc:0.1.6` tested) refuse the bare
  template with `TemplateIncomplete`; the provider now generates, signs and
  verifies Ed25519 keys on that token. The ML-DSA-65 provider was also tested
  live against the same token: capability probe, key generation, signing,
  private verify and public-key verify all pass. One unit test was added in
  `tests/test_bubble_hsm_pkcs11.py` (reproduces the `TemplateIncomplete`
  refusal against the fake token and checks the pinned OID).

## [0.8.2] - 2026-12-18

### Added

- `era_verify.py` and the `bubble-verify` console script: the ERA front door.
  With no arguments it creates a temporary era store, seals a message under an
  era key, opens it while the era is present, shreds the era (zero-overwrite
  and removal through `EpochStore.prune`), and shows the same seal refused with
  `era has been destroyed`. It also accepts a seal JSON file, an era store,
  an optional vault-key file, `--shred` and `--json`, and refuses malformed
  records with `EraVerifyError`.
- 14 tests in `tests/test_era_verify.py` and five `mutation_harness.py`
  mutants (ERA01-ERA05), including a can-fail control proving the demo reports
  failure when an era is not actually destroyed. Module count 42 -> 43;
  `pyproject.toml` adds `era_verify` and the `bubble-verify` script.

## [0.8.1] - 2026-12-18

### Fixed

- `x448_agility.py`: released `memoryview` inputs now raise
  `X448ValidationError` ("must be bytes") instead of a raw `ValueError`, and a
  `suite` label containing a lone UTF-16 surrogate raises
  `X448ValidationError` ("suite must be valid UTF-8") instead of
  `UnicodeEncodeError`.
- Two new `mutation_harness.py` mutants (X44806, X44807) cover both guards and
  two tests in `tests/test_x448_agility.py` pin them (18 tests in that file).

## [0.8.0] - 2026-12-18

### Added

- `x448_agility.py`: RFC 7748 X448 key agreement with exact 56-byte key and
  shared-secret lengths, named validation refusals (malformed encodings,
  invalid and small-order peer public keys, and an explicit all-zero shared
  secret guard), CSPRNG and vector-only seeded key generation, and
  `hybrid_combine` / `hybrid_exchange` mixing X448 with ML-KEM-768 under
  HKDF-SHA256 with length-prefixed inputs and bound transcript and suite
  label. RFC 7748 section 5.2 scalar-multiplication vectors and the section
  6.2 Curve448 Diffie-Hellman vector are frozen in the tests.
- `shamir_split.py`: byte-wise Shamir threshold secret sharing over GF(2^8)
  (AES polynomial 0x11b), 1 <= threshold <= shares <= 255, strict shard
  validation (x-coordinate 0 reserved and refused, duplicate x refused across
  every supplied shard, consistent payload sizes, non-empty secret),
  domain-separated SHA-256 shard commitments with constant-time verification,
  and `combine_verified` which checks every shard against its commitment
  before interpolation. The module states that plain Shamir is a threshold,
  not a custody control: k shards reconstruct the secret.
- 33 new tests across `tests/test_x448_agility.py` (16) and
  `tests/test_shamir_split.py` (17); 11 new `mutation_harness.py` mutants
  (X44801-X44805 and SHAMIR01-SHAMIR06), all killed in the clean-room gate
  image. Module count 40 -> 42 and `pyproject.toml` py-modules updated.

### Changed

- README, NOTICE, CITATION, charter, claims, threat model, annex and design
  notes now record X448 and the Shamir threshold split as shipped primitives
  rather than unshipped; Stage 4 live issuance remains owner-approval HOLD.

## [0.7.0] - 2026-12-18

### Changed

- The clean-room gate image now builds liboqs 0.17.0 from source (tag and
  commit pinned) in a builder stage and installs `liboqs-python==0.17.0`, so
  the gate exercises the FALCON01 mutant: 45 mutants, 45 killed, 0 unproven,
  score 100.0%, and the KAT ML-KEM-768 VAL lane reports 10/55 matched with 45
  unreachable and 0 failed. GitHub CI remains without liboqs and reports 44
  killed + 1 unproven. Evidence: `evidence/cleanroom-liboqs-gate-20261218.txt`;
  the v0.7.0 release run is recorded in `evidence/cleanroom-v0.7.0-20261218.txt`.

### Fixed

- `bubble_hsm_mldsa.generate_key` now wraps the `get_mechanisms` re-query in
  `try/except` so a transient PKCS#11 token error raises the same wrapped
  `HsmUnavailable` ("could not read PKCS#11 mechanisms: ...") as
  `_probe_capabilities`, instead of leaking a raw `PKCS11Error`; one new test
  fails against the pre-fix bytes and passes after.
- `bubble_hsm_mldsa._verify_custody_attributes` and the `generate_key`
  read-back path now report destruction outcomes with the same explicit
  wording as `bubble_hsm_pkcs11.py`: the unreadable-custody path states
  "the unverified key was destroyed rather than kept" when destruction
  succeeded, and a `public_key` read-back failure after custody
  verification is wrapped in `HsmError` reporting whether the unverified
  key was destroyed or remains on the token.
- Removed the unused `_KEY_OBJECT_CLASS_NAMES` constant from
  `bubble_hsm_pkcs11.py`.
- In `bubble_hsm_pkcs11.py`, the unreadable-custody destruction message now
  uses the same explicit "the unverified key was destroyed rather than
  kept" wording as the sibling paths; a test asserts both the wording
  and the absence of the "remains on the token" phrase when destruction
  succeeded.

### Added

- The clean-room gate ships in the repository (`scripts/gate.sh`,
  `scripts/reproduce.sh`, `Dockerfile`, `.dockerignore`): `SOURCE_DATE_EPOCH`
  pins the wheel timestamps so two runs on the pinned image give the same
  wheel sha256, and an `EXPECTED_WHEEL_SHA256` mismatch fails the gate.
- `bubble_hsm_mldsa`: a PKCS#11 ML-DSA-65 provider for `bubble_hsm` with
  PKCS#11 v3.2 and vendor profiles (`MlDsaProfile`,
  `aws_cloudhsm_profile`), fail-closed capability probing, custody-template
  read-back, and honest destruction outcomes. 27 unit tests.
- The `hsm` extra now requires `python-pkcs11>=0.10.1`, which adds the typed
  ML-DSA members (`Mechanism.ML_DSA`, `Mechanism.ML_DSA_KEY_PAIR_GEN`,
  `KeyType.ML_DSA`, `Attribute.PARAMETER_SET`); on 0.9.4 the provider fails
  closed.
- Two `mutation_harness.py` mutants over the `bubble_hsm_pkcs11.py`
  custody guards: HSM01 (the `get_mechanisms` re-query wrap in
  `generate_key`) and HSM02 (the F6 describe-failure honesty outcome).
  Both are killed by their named tests.

## [0.6.3] - 2026-12-17

Patch release closing the v0.6.2 review nit and one further finding from
the third review round.

### Fixed

- `generate_key` now wraps the `get_mechanisms` re-query so a transient
  PKCS#11 token error raises the same wrapped `HsmUnavailable` ("could not
  read PKCS#11 mechanisms: ...") as `_probe_capabilities`, instead of
  leaking a raw `PKCS11Error`. One new test fails against the v0.6.2
  bytes and passes after.
- F6 (Claude review lane): when `public_key(label)` fails after the
  custody attributes verified, `generate_key` now reports honestly whether
  the unverified key was destroyed or remains on the token, instead of
  re-raising without an outcome. Two new tests fail against the pre-fix
  bytes and pass after.
- Test hygiene (Mistral review lane): removed stale line-number references
  from a live-test docstring and corrected a comment that named ML-DSA-65
  where the assertion checks ED25519.

## [0.6.2] - 2026-12-17

Honesty release: two findings from the v0.6.1 review cycle (a DeepSeek-lane
observation and a Claude Code review finding on the v0.6.1 bytes), each fixed
with a test that fails against the pre-fix code and passes after.

### Fixed

- `_verify_custody_attributes` now catches `(pkcs11.PKCS11Error, HsmError)`
  around the custody-attribute verification, attempts destruction of the
  unverified key, and raises a wrapped error whose message honestly states
  whether the key was destroyed or could not be destroyed and remains on the
  token (finding F4). Previously a `PKCS#11Error` on the attribute reads, or
  an `HsmError` (including `KeyNotFound`) from the object lookup, escaped
  unwrapped and left the unverified key on the token.
- The custody-template violation branch no longer reports a completed
  destruction when `destroy_key` refused: the outcome text varies with
  whether destruction succeeded ("destroyed rather than kept" vs "could not
  be destroyed and remains on the token") (finding F5).

### Notes

- Non-blocking nit recorded for v0.6.3 (Mistral lane): the `get_mechanisms`
  re-query in `generate_key` sits outside the `try`, unlike the identical call
  in `_probe_capabilities`.
- AI cross-validation is a strong cross-validation, not a substitute for a
  professional audit; the external audit engagement remains open.

## [0.6.1] - 2026-12-17

Hardening release: three findings from an independent security review of the
v0.6.0 bytes (two review lanes, each calibrated against a planted mutant),
each fixed with a test that fails against the pre-fix code and passes after.

### Fixed

- `destroy_key` refuses an incomplete key pair (previously it could destroy
  the visible half and report success while private key material remained on
  the token) and re-queries the label after destruction, raising if any key
  object remains (finding F1).
- The `UserAlreadyLoggedIn` login fallback matches the concrete
  `python-pkcs11` exception type instead of the class-name string, so a
  differently sourced exception that merely shares the name no longer rides
  an unvalidated existing login (finding F2).
- `generate_key` reads back `CKA_SENSITIVE`/`CKA_EXTRACTABLE` after
  generation and destroys the key if the token did not honour the custody
  template, instead of trusting the template blindly (finding F3).

### Changed

- `bubble_pki` module docstring no longer claims the distribution has no
  hardware custody; the `hsm` extra ships one. The sandbox/no-live-wiring
  statements are scoped to the PKI module itself.
- `bubble_hsm_pkcs11` docstring documents the post-generation read-back and
  records why no `CKA_EC_PARAMS` is pinned for Ed25519 generation (some
  tokens reject the template with `TemplateIncomplete`; the read path
  already enforces the 32-byte point).

## [0.6.0] - 2026-12-17

### Added
- HSM custody adapter: `bubble_hsm.py` (provider-agnostic interface, no
  `cryptography` dependency) and `bubble_hsm_pkcs11.py` (PKCS#11 reference
  implementation), bringing the distribution to 39 Python modules. Install with
  `pip install algovoi-bubble[hsm]` (adds `python-pkcs11>=0.9`).
- HSM keys are interface-compatible with `sign_binding`: they expose
  `.sign(message)` and `.public_key()`, so they work with `bundle_for`,
  `SignatureBundle.verify` and `BubbleCA` without any wire-format change.
- Generated keys are non-extractable (`CKA_EXTRACTABLE=False`) and require
  login (`CKA_PRIVATE=True`, `CKA_DERIVE=False`, `CKA_UNWRAP=False`).
- Test coverage: `tests/test_bubble_hsm.py`, `tests/test_bubble_hsm_pkcs11.py`,
  `tests/test_hsm_signing_integration.py`; examples
  `examples/softhsm_roundtrip.py`, `examples/hsm_signing_integration.py`,
  `examples/hsm_bubbleca_integration.py`.
- `docs/HSM-CUSTODY-DESIGN.md`: the custody design note (provider contract,
  PKCS#11 reference, algorithm support matrix, known limits).

### Known limits
- The PKCS#11 reference provider serves ECDSA P-256; ML-DSA-65 signing requires
  a separate PQC-capable provider and is refused, never silently fallen back.
- Ed25519 live signing depends on the token implementing `CKM_EDDSA`; SoftHSM
  2.5.0 does not, and the provider refuses rather than substituting.
- Stage 4 live issuance (wiring HSM keys into a running issuance service)
  remains on owner-approval HOLD.

## [0.5.0] - 2026-12-17

### Added
- The operational core now ships in `src/` with its tests: `bubble_life.py`,
  `bubble_sign.py`, `epoch_store.py`, `exposure.py`, `gate_run.py`, `ledger_key.py`,
  `pack_verify.py`, `sats_canon.py`, `sats_custody.py`, `sats_domain.py`,
  `sats_limits.py` and `sats_seal.py`, bringing the distribution to 37 Python modules.
- `tools/private_core_mutation_check.py`: 81 single-point mutants over the
  operational core, each anchored to a named test; the VM2 clean-room gate reports
  81 killed, 0 survived, 0 unproven.
- Regression coverage for ledger append byte accounting, canonical era names,
  empty pack manifests, path containment, gate logging and destruction behaviour
  (`tests/test_limits_wiring.py`, `tests/test_pack_verify.py`,
  `tests/test_gate_run.py`, `tests/test_epoch_store.py`, `tests/test_seal.py` and
  the other new core test modules).

### Fixed
- `sats_seal.py`: ledger append writes now force `newline="\n"`, so the byte count
  budgeted by `_check_append_limits` is exactly the number of bytes written on
  Windows as well as POSIX.
- `pack_verify.py` / `ledger_key.py`: the public-key result field and parameter are
  named `anchor` and `trusted_pub_path`; this clears the CodeQL
  `py/clear-text-logging-sensitive-data` false positive without suppression.
- Large-era enumeration and prospective append limits in `sats_seal.py` are
  bounded and canonical (`f"{era:012d}"` names).

### Security
- The `v0.1.0` tag and release were withdrawn on 2026-12-15 because v0.1.0
  published an early private-core `sats/` tree. `main` carries no files under
  `sats/`; `v0.2.0` and later are unaffected.
- Secret scanning: the 16 upstream sample-key literals in the vendored
  `.gitleaks.toml` allowlist were rewritten as equivalent character-class regexes
  and the 16 pre-existing GitHub secret-scanning alerts (raised against the
  original literals) were resolved as false positives; the README and
  `docs/SECURITY-VALIDATION.md` now disclose the scan scope (working tree 0,
  HEAD 0, full history 5 reviewed non-secrets). The redacted scan reports, API
  readbacks and a CI-run `.gitleaks.toml` allowlist check are committed under
  `evidence/` and `tools/`.
- Supply chain: every action in `.github/workflows/ci.yml` is pinned to a full
  commit SHA; `.github/dependabot.yml` adds weekly `github-actions` and `pip`
  version updates; Dependabot vulnerability alerts and automated security fixes
  are enabled on the repository.

### Fixed
- `migration_window.py`: a `MigrationWindow` constructed with
  `open_window=False` and `conformance_ok=False` now raises
  `ConformanceRequired` instead of starting closed and bypassing the P4
  conformance gate; `open_window=False` remains allowed after conformance.
  Two regression tests cover both paths and the harness adds mutant
  `MW02-closed-window-constructor-bypass`.
- `bubble_kat.py` / `kat/bubble_kat.py`: an attempted ML-KEM-768 VAL
  decapsulation that returns the wrong shared secret or raises now increments a
  `failed` counter and fails the KAT gate rather than being counted as
  documented-unreachable. `summarise` prints the failed count and `_gate_ok`
  refuses any non-zero failed count; a regression test pins the CLI exit code 1
  when a VAL decap fails, and the default fixture path is de-duplicated.
- `bubble_pki.py`: `verify_chain` checks every intermediate CA's era window
  against the epoch; a CRL must match the current epoch (F20 freshness binding);
  the `mldsa` import sits inside the I10 guard so a toolchain without ML-DSA
  reaches the gate refusal instead of an ImportError. `CRLFetcher`'s docstring
  now records that a floor or sliding-window freshness policy is fetch/cache-only
  because `verify_chain` refuses a CRL from another epoch fail-closed.
- `crl_fetch.py`: the CRL cache is keyed by issuer certificate digest rather
  than `subject_id`, so two CAs sharing a name cannot cross-serve CRLs.
- `scitt_binding.py`: `ScrapiTransport` refuses any `Location` off the
  configured origin (absolute or protocol-relative, including an https-to-http
  downgrade), so the bearer token never leaves that origin; a same-origin
  protocol-relative `Location` inherits the base scheme and is followed;
  `QueuedTransport.flush` re-queues every undelivered statement in order after
  a transport failure.
- CI: the suite step runs `pytest -q tests test_sats.py` (773 tests, including
  the 35 plain-class KEM-binding tests and the 25 root SATS tests that
  `unittest discover` did not collect); `compileall` includes the root SATS
  files; the mutation step now runs the merge-gate, CRL, CRL-fetch, root-custody,
  composite-authority and KEM-binding batteries as well as the existing four
  (the merge-gate battery runs under `sudo` for the root-only foreign-owner
  test, and checkout fetches full history so the pull_request secret-scan range
  resolves).

### Changed
- The public edition now ships the operational core; `README.md`, `NOTICE`,
  `docs/claims.md`, `docs/PRIVATE-CORE-INTERFACE.md`, `docs/BUBBLE-CHARTER.md`
  and `docs/BUBBLE-INVARIANTS.md` describe the shipped core and its tests. X448,
  the Shamir threshold split and Stage 4 live wiring remain unshipped or on HOLD.
- `README.md`: the wheel contains the 37 modules and dist-info only; the
  conformance and KAT gates require a repository clone for `vectors/` and
  `kat/cavp`; the v0.5.0 clean-room log is
  `evidence/cleanroom-v0.5.0-20261217.txt`.
- `README.md`: the clean-room citation now uses `evidence/cleanroom-public-20261215.txt`
  (tree `d2a5ddf`, commit `eab4d0a`); the 2026-12-07 log is labelled historical.
- `README.md`, `NOTICE` and the docs: the primitive list names only what `src/`
  implements (HKDF-SHA256, AES-256-GCM, ML-KEM-768, ML-DSA-65, Ed25519,
  secp256k1/ECDSA, SHA-256); X448 and the Shamir threshold split remain unshipped.
- `docs/ROOT-KEY-CUSTODY-DESIGN.md`: status updated to say the sandbox
  root-custody module and tests ship (6/6 mutation battery) and the
  crypto-agility wiring ships with F22, while live custody/HSM/Shamir remain
  unshipped.
- `docs/PKI-THREAT-MODEL.md`: corrected the Shamir grep note to match the
  rewritten README (no Shamir code in `src/`).
- `README.md`, `docs/BUBBLE-CHARTER.md` and `docs/BUBBLE-INVARIANTS.md`:
  restore the biological origin framing, including the owner's "free mass
  floating in the breeze" words, the uppercase ERA wording used in
  `src/composite_authority.py`, and the era, habitat, ratchet-evolution and
  fusion vocabulary, with the invariants kept as the normative text.

## [0.4.1] - 2026-12-15

### Added
- `tools/pki_redteam_battery.py` (46 checks: 39 refusal attacks, 1
  implicit-rejection detection, 6 honest controls, 46/46 SOUND; denial rows
  must match their expected refusal reason) and
  `tools/pki_sidechannel_fault_check.py` (honest controls, then 250 single-bit
  flips: 200 refusal exceptions + 50 ML-KEM implicit-rejection disagreements,
  0 allowed, 0 unexpected; timing smoke measurement), both run in CI; evidence in
  `evidence/pki-redteam-20261215.txt` and
  `evidence/pki-sidechannel-fault-20261215.txt`.
  `evidence/cleanroom-liboqs-20261215.txt` records the liboqs-host run that
  kills FALCON01 (42/42 mutants, 100.0%).
- `bubble_pki.py`: the Bubble PKI module — a `BubbleCA` that issues `BubCert`
  certificates over the ML-KEM + ML-DSA hybrid, with enforcement guards
  F16–F22 and G3: CA constraints (`is_ca`, `pathLen`), key-usage separation,
  certificate-chain verification, CRL revocation, crypto-agility registry-driven
  issuance, and a shredded-suite guard. These are the 2026-12-14 security fixes;
  the published v0.4.0 wheel predates them.
- `docs/BUBBLE-CHARTER.md`, `docs/BUBBLE-ANNEX.md` and
  `docs/BUBBLE-THREAT-MODEL.md` (Phase C publication): the framework charter,
  the claim-to-check map, and the threat model, scoped to the
  composition-and-test half.
- `test_scitt_binding.py` `SigStructureContext`: pins the RFC 9052
  "Signature1" context literal so a wrong context fails a test, not just a grep.

### Fixed
- `composite_authority.py` `_verify`: the refusal catch is narrowed to
  `ValueError`/`TypeError` (malformed key or signature), so an unexpected crash
  propagates instead of being scored as an invalid proof; new test
  `test_unexpected_verifier_crash_is_not_a_refusal` (fails on the pre-fix
  source, passes after; suite 726 passed, 50 subtests).
- `docs/BUBBLE-INVARIANTS.md`: the scope note listed `exposure` as unshipped;
  corrected to name `exposure_report.py` as shipped (the private `exposure`
  module is not) and to cite `exposure_report.make_report` as I2's enforcement.

## [0.4.0] - 2026-12-09

### Added
- `mutation_harness.py` now covers fifteen modules with 37 single-point mutants,
  all killed on a liboqs host; the pinned clean room kills 36 and reports FALCON01
  unproven (liboqs absent, its covering test early-returns on the refusal path)
  (`rng_policy`, `canary`, `exposure_report`, `falcon_agility`, `scitt_binding`,
  `bubble_merge`, `destroy_order`, `suite_providers`, `bubble_conform`,
  `suite_registry`, `sign_binding`, `chain_context` added to the original
  `shred_intent`, `era_kdf`, `migration_window` set). The harness mutates
  in place and restores byte-identically, purging `__pycache__` between mutants.
- `test_chain_context.py`: `TestHabitatFreeze` pins a single SHA-256 over all 116
  habitat digests as a drift canary.
- `test_make_bubble_vectors.py`: freeze-reproduce guard, regenerating the corpus and
  asserting the vector values reproduce.
- `test_gen_chain_table.py`: marker-handling tests for the chain-table generator.
- `docs/claims.md`: a Public edition mapping from each shipped module to its test.

### Changed
- `NOTICE` and `README.md` now state plainly that this repository publishes the
  composition-and-test half; the sealing, custody, ledger, envelope, rotation and
  pack modules are private and not shipped.
- `docs/BUBBLE-INVARIANTS.md`: added I9 (destruction is deliberate and
  quorum-gated); `docs/BENCHMARKS.md` notes that the shipped suite is ML-KEM-768
  while the SATS/1 rows measure ML-KEM-1024 on the private substrate.

## [0.3.0]
- SCITT statement and receipt binding with a live SCRAPI adapter (vcon-dev/scittles,
  sebbi.pro).
- 116 chain habitats across genesis-bound, EIP-155, passphrase and named bindings.

## [0.2.0]
- Era KDF hardening, shred-intent quorum, and algorithm migration window models.

## [0.1.0]
- Initial public reference framework: conformance vectors, NIST CAVP KAT, demo.
