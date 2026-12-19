# Software custody mitigation controls

This note records the additive software controls added to the v1.0.0 tree in
the same release line. They do not change the ERA core, `era_kdf`, `bubble_life`,
`EpochStore`, `destroy_order`, I9 or the seal format. They do not include Stage 4 live issuance or live wiring and make no hardware-equivalence, tamper-proof or AI-proof claim.

## Controls added

### Encrypted share vault and declared-topology policy

- `era_share_vault.py` wraps one threshold share in an Argon2id + AES-256-GCM
  envelope. Argon2id parameters have a floor and ceiling checked before KDF
  work. A fresh 16-byte salt and 96-bit nonce are generated for every seal.
- The AEAD associated data binds the envelope version, suite, custody domain,
  lineage, share index, k, n, root commitment, KDF parameters, salt and nonce.
  Envelopes with missing, unexpected, downgraded or rolled-back fields are
  refused before any KDF work.
- `reconstruct_checked` is the single checked reconstruction entry point in
  this layer. It validates declared topology, metadata, bindings and distinct
  salts/nonces before any passphrase is stretched or any share is opened,
  enforces an aggregate KDF memory/iteration budget before the first Argon2id
  call, then calls the existing `era_custody.reconstruct_root`. The returned
  root is a wipeable `bytearray`; the caller must wipe it.
- `era_custody_topology.py` canonicalises declared hosts and domains, folds
  case, trailing dots and loopback aliases, computes the effective threshold of
  the declaration (a union of shares sharing a host or custody domain), and
  refuses declarations below `min_domains` or whose effective threshold falls
  below k. The fields are self-reported policy lint, not authenticated proof.

### Action-class policy and anchored pending certificates

- `era_action_policy.py` defines thresholds, lifetimes and veto windows for
  `drift`, `routine_rotation` and `revocation_rotation`. Destruction is
  deliberately not a configurable class here: it keeps the existing
  `era_quorum.evaluate_with_quorum` I9 path with its existing threshold and no
  veto, journal or broker call from these modules. Issuance is also absent as
  an action class in this slice: Stage 4 live issuance is outside the v1.0.0 scope and adopter-owned and gets no quorum-only pending path here.
- Policy values are bounds, not suggestions: a certificate cannot shorten the
  policy veto window, extend the policy lifetime, lower the threshold, raise
  the threshold above 255, or set an arbitrary accepted-breath count. A
  vetoable certificate must have a positive veto window.
- A pending certificate carries the action class, a 64-hex action digest, a
  fresh nonce, threshold, creation/expiry epochs, veto window and vetoability.
  The signed breath purpose is a strict length-prefixed encoding of the
  certificate id and digest (`phq-action-v1|...`), parsed by exact regex and
  hex validation; legacy `destruction_purpose` and `drift_purpose` strings are
  unchanged.
- Finalisation requires the veto/challenge window to have elapsed, no veto, an
  unexpired certificate, an unused nonce and a fresh threshold of live breaths
  bound to the certificate purpose. Routine drift and routine rotation accept
  one verifier or owner veto; revocation rotation is non-vetoable and needs
  owner approval plus quorum so one verifier cannot block revocation of a
  compromised root.
- `era_pending_intent.py` is an append-only HMAC-chained journal for
  certificates, vetoes, finalisations and rate records. It refuses edits,
  deletions, sequence gaps, MAC failures, duplicate certificates, reused
  nonces and a missing anchor. The head sequence and MAC are written to a
  separate anchor file atomically; a non-empty journal without an anchor or a
  mismatched anchor is refused, so tail truncation and head regression fail
  closed. Journal and anchor reads use `O_NOFOLLOW` plus regular-file and
  inode checks; anchor writes use a unique temporary name and a failed anchor
  write rolls the journal append back. `recover_anchor()` is an explicit
  operator recovery that re-verifies the full chain and only accepts an
  existing anchor that is a prefix of that chain. A fresh process that cannot
  construct a normal journal after that crash window uses
  `PendingJournal.recover(...)` (or `PendingJournal(..., recover=True)`);
  normal construction still refuses the mismatched anchor. The journal writes an
  empty sequence-0 anchor at construction so a first-append crash has a valid
  prefix, and recovery refuses a missing anchor for any non-empty journal.

## Threat mapping and limits

| Threat | What the controls reduce | What remains open |
|---|---|---|
| T1: read share files or backups | Envelope encryption with Argon2id and sealed AAD binding; topology refusal catches the common "k shares on one server" mistake | A host that holds the k passphrases defeats the vault; a live host can read a root while it is reconstructed; an attacker who rewrites both envelope and declaration can lie about topology |
| T2: k colluding custodians or a compromised reconstruction host | Distinct declared domains, checked reconstruction entry point and pending ceremony state (ceremony and rotation are later phases) | A k-set still reconstructs the root; rotation can revoke old shares only for data re-sealed under the new root; historical ciphertext remains old-root readable |
| T3: m coerced live verifiers | Per-class thresholds, fresh nonce, pending window and veto for drift and routine rotation, anchored journal state | Coerced m can pass after the window if they control every channel; destruction is never vetoable; the veto is not a signature over a hardware trust anchor |
| T4: software token or broker compromise | No new claim of hardware custody; vault and journal are software layers only | Same-uid debugger, root, core dump, swap or VM snapshot can capture keys; Python `bytes` and `str` copies cannot be wiped; heap residue is process-lifetime dependent |
| T5: accidental or agent-driven Stage 4 issuance | No issuance action class or pending path exists in this slice (issuance is not shipped and is adopter-owned) | Stage 4 live issuance is outside the v1.0.0 scope and adopter-owned; no runtime flag offers it; an owner key compromise is outside software control |

## Validation anchors

The slice is covered by 59 tests in `tests/test_era_share_vault.py`,
`tests/test_era_custody_topology.py`, `tests/test_era_action_policy.py` and
`tests/test_era_pending_intent.py`. The mutation batteries are
`tools/era_share_vault_mutation_check.py` (17 mutants across the vault and
topology) and `tools/era_action_policy_mutation_check.py` (16 mutants across
the policy, purpose parser, pending journal and anchor). Both require a green
control, kill every listed mutant and restore their sources byte-identically.
The journal validates each append against the replayed state under the same
lock, refuses duplicate certificates/vetoes/nonces and finalisation after a
veto, and the action layer refuses early, expired, vetoed or short-quorum
finalisation before calling the quorum verifier.

## Residual register

The following remain open and are not fixed by this slice: k collusion or a
host that holds k unlock secrets; live-process root capture during
reconstruction; coerced m verifiers inside a freshness window; self-reported
topology labels; journal key compromise and rollback of both journal and anchor
to a matching old pair; Python immutable byte residue; software tokens are not
hardware custody; Stage 4 live issuance is outside the v1.0.0 scope and adopter-owned. Ceremony, rotation, issuance gate and witness phases are not shipped in this slice.
