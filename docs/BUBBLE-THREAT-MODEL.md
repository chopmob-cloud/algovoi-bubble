# Bubble Threat Model

Public edition annex for the v0.5.0 reference implementation (including the
shipped operational core). This document states the adversary model, what is
explicitly out of scope, and the attack-to-guard map. Every guard names the
test or mutation that fails when the guard is removed. Nothing here is a
claim of unconditional security; each row is a refusal proven to fail closed.

## 1. Adversary model

The framework is specified against these adversaries:

- An adversary who stores ciphertext now and decrypts later.
- A network adversary who can replay, drop, and reorder messages.
- Device theft that carries the device's keys with it.
- Operator compromise of one shard below the threshold.
- A future cryptographically relevant quantum computer that breaks classical
  primitives but not ML-KEM-768 or ML-DSA-65 at their stated categories.

## 2. Non-goals

Explicitly not covered, and not claimed:

- A compromised endpoint where the plaintext already exists.
- An adversary holding k of n shards plus the passphrase (that is the owner).
- A weak or compromised random number generator.
- Supply-chain compromise of the crypto library.
- Any claim that the ratchet makes traffic analysis harder.

## 3. Attack-to-guard map

| Attack | Guard (module) | Proof |
|---|---|---|
| Cross-chain replay: open a chain-A seal on chain-B | habitat digest binding (chain_context, era_kdf) | 13340/13340 foreign opens refused; `tests/test_chain_context.py` |
| Era rollback: open era-n material with an era-n-1 key | ratchet with no exported inverse | control `ratchet_no_inverse` fired; `evidence/bench-era-vs-key-20261208.json` |
| Wrong-era open | era key binding | 116/116 wrong-era refusals; same evidence |
| Resurrect a destroyed era | destroy_order with no restore API | `restore_api_present=false`, `open_after_destroy_refused=true`; mutations DES01, DES02 |
| Silent algorithm swap | migration window requires conformance before close | mutation MW01; `tests/test_migration_window.py` |
| Forge one half of a hybrid signature | AND verification of both halves | mutation SIGN01; `tests/test_sign_binding.py` |
| Separator forgery in the context string | `\Z`-anchored suite token | `tests/test_sign_binding.py` |
| RNG failure producing a weak key | fail-closed refusal, no fallback | mutation RNG01; failed-RNG case in `tests/test_rng_policy.py` |
| Fuse unrelated bubbles | lineage root match admitted only through k-of-n composite authority over the exact bound merge act (roots, both full lineage paths and their path ends, alive era content digests, tombstones, window, destination) | mutations MERGE01, MG1–MG7; `tests/test_bubble_merge.py` |
| Merge resurrecting a destroyed era | destruction wins on either side | `tests/test_bubble_merge.py`; corpus family bubble_merge (9) |
| Exposure number typed instead of derived | report regenerated from inputs only | mutation EXPOSURE01; `tests/test_exposure_report.py` |
| Stale or misbound SCITT receipt index | index and tree-size binding, signature over the recomputed peak | mutation SCITT06; `tests/test_scitt_binding.py` |
| Wrong COSE_Sign1 context (non-interoperable signatures) | literal "Signature1" pinned | `SigStructureContext` in `tests/test_scitt_binding.py` |
| Host lacking a primitive degrading silently | I10 refusal, never a skip | `test_i10_deterministic_injected_toolchain`, `test_i10_hybrid_kem_removed` |
| Seed silently ignored on a keyless suite | Rule 3 refusal in `_make_keys` | mutation SUITE01; `tests/test_suite_providers.py` |
| Unknown statement kind, field, or verdict | schema guards | mutations SCITT01, SCITT02, SCITT05 |
| Habitat provenance confusion | binding-kind registry, never a comment | mutations CHAINCTX01, CHAINCTX02; `tests/test_chain_context.py` |
| Out-of-range chain_id degrades to a raw OverflowError | EIP-155 u64 bound check raises a clean refusal | mutation CHAINCTX03; `tests/test_chain_context.py` (red team RT-1, 2026-12-06) |
| Malformed era input (negative, over ceiling, empty digest) | `_check_era` and `derive_era_key` guards refuse with ValueError | mutations EK01, EK03, EK05, EK06; `tests/test_era_kdf.py` |
| Destruction fired by a single signal | quorum of distinct registered verifier keys | mutations M01-M13; `tests/test_shred_intent.py` |
| Merge write-through: attacker plants a symlink at out_dir to redirect era material into attacker storage | private staging directory published by one atomic rename; the publish is renameat into the parent dir fd, and rename never follows a symlinked destination entry (EEXIST on the Linux `renameat2(RENAME_NOREPLACE)` path, ENOTDIR on the `os.rename` fallback) | mutations MG8, MG9; `tests/test_bubble_merge.py::MergePathSecurityTests` (W3 red team, 2026-12-14) |
| Symlinked destination ancestor, or a parent path swapped for a symlink after the open, redirects the publish | destination parent opened by a symlink-refusing openat walk from / (a link is refused, never followed); publish is renameat relative to that fd | mutations MG21, MG24; `tests/test_bubble_merge.py::StagingTests` |
| Published merged bubble silently owner-only (0700 staging, rename preserves it) | publish step restores the makedirs default directory mode via fchmod on the stage's held fd after the rename | mutation MG11; `tests/test_bubble_merge.py::RefusalTests`, `::StagingTests` |
| Mode widening redirected by a path swap; widening exposing era files; permissive umask exposing the stage in the shared root | the stage stays 0700 its whole life in the staging root; the widening runs after the rename on the stage's held fd (the published inode, never a path); every staged file is created 0600, so widening the directory never makes key material readable | mutations MG11, MG16, MG25; `tests/test_bubble_merge.py::StagingTests` |
| Rename failure mislabelled as "existing bubble" (EXDEV, EACCES, ENOSPC, EIO dressed up as a refusal) | only ENOTDIR/EEXIST/ENOTEMPTY convert; the rest escape raw | mutation MG12; `tests/test_bubble_merge.py::RefusalTests` |
| Staging silently relocated into the destination's parent when temp is unusable | fail-closed refusal naming staging_root; there is no fallback path of any kind | mutation MG13; `tests/test_bubble_merge.py::StagingTests` |
| Default staging steered by $TMPDIR or a cwd fallback (tempfile.gettempdir behaviour) | fixed candidate list (/tmp, /var/tmp, /usr/tmp), each validated; environment and cwd never consulted | mutations MG22, MG23; `tests/test_bubble_merge.py::StagingTests` |
| `staging_root` swapped under the build: world-writable without sticky bit, or another user's directory | staging_root validated (directory owned by this user or root; sticky bit required if group/world-writable) and opened O_DIRECTORY\|O_NOFOLLOW by a walk from /; refused naming staging_root otherwise | mutations MG15, MG19, MG20; `tests/test_bubble_merge.py::StagingTests` |
| staging_root path swapped after the open redirects stage creation or the publish | stage created fd-relative (mkdirat) under the root fd and published with renameat relative to it; a swap of the root's path afterwards is inert | mutation MG24; `tests/test_bubble_merge.py::StagingTests` |
| Symlink or non-regular file planted as a numeric era entry in a parent bubble is followed into a copy | an lstat pre-check refuses a symlink or any non-regular entry (FIFO, socket, device) before it is opened, so a planted special file never reaches an open handler; the source is then opened O_NOFOLLOW\|O_NONBLOCK\|O_NOCTTY and the held fd required regular (fstat) as the race defence; staged files created O_CREAT\|O_EXCL 0600 | mutations MG17, MG18, MG32; FIFO test; `tests/test_bubble_merge.py::StagingTests` |
| Symlinked lineage.json / index.json record followed into the merge or quoted in an error | records opened O_NOFOLLOW\|O_NONBLOCK\|O_NOCTTY and required to be regular files; read bounded to 1 MiB; malformed fields (non-integer window, non-string path element, missing root) refused as MergeError before any casting; JSON `Infinity`/`1e400` (OverflowError from int()) refused the same way; parse errors name the record, never quoting its contents | mutations MG30, MG31, MG34, MG35; `tests/test_bubble_merge.py::StagingTests` |
| Linux answers ENOTDIR (not ELOOP) when O_DIRECTORY\|O_NOFOLLOW meets a symlink — refusal mislabelled | lstat re-check reclassifies a symlink component to a clear ELOOP naming it | mutation MG28; `tests/test_bubble_merge.py::StagingTests` |
| Cross-device staging_root fails raw with EXDEV mid-publish | st_dev compared via fstat/stat up front; refused naming staging_root before any write | mutation MG29; `tests/test_bubble_merge.py::StagingTests` (`/dev/shm` vs `/tmp`) |
| Interrupted or failed merge leaks fds, or leaves destination directories it created behind | fds closed in finally on every path (including a BaseException in the default-staging loop, an interrupt at the post-publish widening, and the dup'd parent fds recorded for rollback — duplicated before each mkdir and closed on any failure); empty destination directories created by the walk rolled back deepest-first through their parent fds (dir_fd rmdir); a failed stage reopen removes its empty stage directory | mutations MG26, MG27, MG36, MG37, MG38, MG39; `tests/test_bubble_merge.py::StagingTests` (`test_no_fd_is_leaked_on_success_or_failure_paths`, `test_a_failed_merge_removes_destination_directories_it_created`, `test_a_failed_stage_reopen_leaves_no_empty_stage_directory`, `test_a_dup_failure_leaves_no_destination_directories`) |
| Interrupted umask read leaves the process umask at 0 | the process umask is never mutated: Linux reads it from /proc/self/status; where it cannot be read without mutation the merge fails safe to owner-only (0700) | mutation MG33; `StagingTests::test_umask_is_read_without_changing_it`, `::test_an_unreadable_umask_fails_safe_to_owner_only` |
| Interrupted merge (KeyboardInterrupt, SystemExit) leaves era material in staging | cleanup catches BaseException and reaps the stage via the staging-root fd; every fd is closed in finally on every path | mutation MG14; `tests/test_bubble_merge.py::StagingTests` |
| Merge authority approves one act, then a parent era's CONTENT is swapped or an era is added before the merge writes | the challenge binds the SHA-256 content digest of every alive era; `merge()` re-derives the snapshot after `authorize()` and refuses unless it still hashes to the approved challenge; each staged era is re-hashed against the approved digest as it is copied | mutations MG40–MG42; `tests/test_bubble_merge.py::MergeBindingAuthorityTests` |
| A proof for one merge is retargeted to a different destination, or reused after the parents' content changed | `out_dir` and every alive era digest are bound into the signed challenge; a proof over one act is refused for any other | `MergeBindingAuthorityTests::test_approval_cannot_be_retargeted_to_another_destination`, `::test_change_before_merge_is_refused_by_the_authority`; mutation MG7 |
| Era-name aliasing (`1` vs `000000000001`), non-canonical names (`01`), numeric names longer than 20 digits, a shared era that differs between parents, or an era-count/size bomb | `_era_files` accepts only canonical unique names, refuses an overlong numeric name, refuses a shared era whose two copies differ, and caps counts/sizes (4096 eras, 64 MiB per era) before hashing | mutations MG43–MG47; `tests/test_bubble_merge.py::MergeBindingChallengeTests` |
| CRL refetch returns a lower era than the one already accepted, un-revoking a certificate | `CRLFetcher` refuses any fetched CRL whose era is below the latest accepted era for that issuer (T5) | mutation M6; `tests/test_crl_fetch.py::T5RollbackTests` |
| Small-order or malformed X448 peer public key | explicit length checks, small-order refusal, and an all-zero shared-secret guard | mutations X44801-X44803; `tests/test_x448_agility.py` |
| Hybrid combiner ambiguity or context transplant | length-prefixed inputs and transcript/suite bound under HKDF-SHA256 | mutations X44804, X44805; frozen hybrid vector; `tests/test_x448_agility.py` |
| Shamir reconstruction from too few, duplicated or malformed shards | threshold count, x!=0, duplicate-x, length and parameter guards | mutations SHAMIR01-SHAMIR03, SHAMIR05, SHAMIR06; `tests/test_shamir_split.py` |
| Tampered shard presented for reconstruction | domain-separated SHA-256 commitments checked before interpolation (`combine_verified`) | mutation SHAMIR04; `tests/test_shamir_split.py` |

## 4. Residual risks

- **Platform scope.** The symlink-refusing openat walk, fd-relative staging,
  O_NOFOLLOW reads and renameat publish are POSIX behaviour
  (`_DIR_FD_SUPPORTED`); on other hosts the code falls back to path-based
  operations after the same root validation that platform allows (the
  non-POSIX widening acts on the published `out_path`, since there is no
  held dir fd to follow the inode). A legitimately symlinked destination
  ancestor (for example macOS `/tmp` -> `/private/tmp`) is now refused
  fail-closed rather than followed: a documented usability regression
  accepted for the swap-race guarantee. The process umask is never mutated:
  on Linux it is read from `/proc/self/status`, and where that is
  unavailable the merge fails safe to owner-only (0700) instead of reading
  the umask by setting it — so there is no window where the process umask
  could be left at 0, and non-Linux hosts get an owner-only bubble.
- **Concurrent destination mutation.** Directory rollback is fd-relative
  underneath the held parent fd (a swapped ancestor cannot redirect the
  rmdir), but a concurrent process creating or removing directories under
  the destination can still race the rollback: a failed rmdir is ignored and
  a rename into a directory another party just removed fails closed (raw
  ENOENT). That is a shared-filesystem race with another actor, not an
  attacker-controlled outcome inside the validated model. The parent fd to
  be recorded for rollback is duplicated before each mkdir and closed on any
  failure, so an EMFILE leaves no directory and leaks no fd; an interrupt
  landing in the two instructions between a successful mkdir and recording
  it can leave one untracked EMPTY directory (no fd, no material).
- **Staging location trust.** By default staging happens only in the fixed,
  validated system temp list (/tmp, /var/tmp, /usr/tmp) or in an explicit
  `staging_root` that passes the same validation; there is no fallback into
  the destination's parent, no $TMPDIR lookup and no cwd fallback (mutations
  MG13, MG22, MG23 pin these). A root that is unwritable, untrusted or
  cross-device is a fail-closed refusal naming `staging_root`, never a silent
  relocation (the cross-device refusal is now proven against a real pair,
  `/dev/shm` vs `/tmp`; mutation MG29). POSIX ACLs are not examined: an ACL
  granting another user write access to an otherwise-owned staging root would
  not be detected — the mode/owner/sticky checks are the platform's classic
  model only.
- **Published-mode and file-mode model.** The stage is 0700 for its whole
  life in the staging root — never widened there, so a permissive umask
  cannot open a swap window (mutation MG25 pins the ordering). The published
  bubble directory carries the makedirs default mode (umask default), widened
  by fchmod on the stage's held fd after the atomic rename; the fd follows
  the inode, so a path swap cannot redirect it. All staged files (era files,
  index.json, lineage.json) are created 0600 and stay owner-only, so widening
  the directory never makes key material readable. A widening that fails is
  swallowed: the merge still returns with the directory owner-only — the
  fail-safe direction. An interrupt at the widening leaves a complete,
  intact, owner-only (0700) bubble the caller can observe at out_dir; a retry
  refuses as an existing bubble. A SIGKILL before the rename can leave an
  orphan 0700 directory in the validated staging root holding only 0600 files
  — no readable key material.
- **umask read.** The process umask is never changed: it is read from
  `/proc/self/status`, and where that is unavailable the merge fails safe to
  owner-only (0700). No set-and-restore idiom is used.
- **Device-node swap race.** A path swapped from a regular file to a device
  node between the lstat pre-check and the open still runs the device's open
  handler once; O_NOCTTY limits the effect and the held-fd S_ISREG check
  refuses the entry immediately after. This needs write access inside the
  parent bubble and only affects a merge of that bubble.
- **Authority nonce replay.** `merge()` binds the caller's nonce into the
  signed challenge but keeps no nonce store, so an approval proof is replayable
  for the life of the era it names (documented in `merge_challenge`). Practical
  replay is bounded: the challenge binds both lineage paths, every era content
  digest, the window and the destination, and a destination that already holds
  a bubble is refused. A deployment that merges into reusable, empty
  destinations should supply single-use nonces from its own authority.
- **FALCON01 is killed in the clean-room gate image and still unproven in CI
  without liboqs.** `falcon_agility.py` is optional agility code; its verify
  guard mutant is exercised wherever liboqs is present. The clean-room gate
  image builds liboqs 0.17.0 with `liboqs-python` 0.17.0, and the r12 run
  reports 67/67 killed, score 100.0%
  (`evidence/cleanroom-v1.0.0-20261222-r12.txt`); the historical 2026-12-18
  v0.9.0 run reported 63/63 (`evidence/cleanroom-v0.9.0-20261218.txt`). GitHub CI (ubuntu-latest,
  no liboqs) still classifies the mutant unproven, its covering test
  early-returning on the refusal path; it is never counted as a pass. An
  earlier liboqs-host record (`evidence/cleanroom-liboqs-20261215.txt`,
  42/42) predates MW02, the HSM01/HSM02 mutants and the X448/SHAMIR mutants.

## 5. Empirical validation

The guards above are not asserted; they are exercised:

- Clean-room gate 2026-12-15 (fresh VM2 container, tree `d2a5ddf`): suite 725
  passed + 50 subtests, demo 174/174, conformance 86/86, KAT 7 families, six
  mutation batteries all caught, WAF red-team battery 26/26 sound
  (`evidence/cleanroom-public-20261215.txt`); PKI red-team battery 46/46 sound
  (`evidence/pki-redteam-20261215.txt`); fault injection 0 allowed / 0
  unexpected (`evidence/pki-sidechannel-fault-20261215.txt`).
- 67 single-point mutants across 19 modules, each killed by a named test:
  67 killed in the r12 clean-room gate image
  (`evidence/cleanroom-v1.0.0-20261222-r12.txt`); the historical 2026-12-18
  v0.9.0 run reported 63 killed. GitHub CI without liboqs leaves FALCON01
  unproven (its covering test early-returns on the refusal path there, so it is
  classified unproven, never a pass). The
  MW02 constructor mutant is killed in both. The PKI layer adds
  41 mutants (41/41 killed) via `tools/pki_mutation_check.py`; the
  merge-gate battery 47 (47/47), CRL 8 (8/8), CRL fetch 7 (7/7), root custody
  6 (6/6), composite authority 14 (14/14), custody 17 (17/17), KEM binding
  18 (18/18), era custody 7 (7/7), era quorum 40 (40/40), era share vault 17
  (17/17) and era action policy 16 (16/16), all in the r12 clean-room gate
  image.
- Conformance vectors 86/86, 11 families; NIST CAVP KAT 7 families. The
  v0.5.0 release clean room reports 1178 passed, 4 skipped, 131 subtests
  passed, plus private-core mutation 81/81
  (`evidence/cleanroom-v0.5.0-20261217.txt`). Historical gates: 773 passed,
  54 subtests (2026-12-16 migration window) and 771 passed, 54 subtests
  (2026-12-15 audit remediation).
- Merge-authority hardening (2026-12-14, after the seventh independent review):
  the authority challenge binds every alive era's content digest and the
  destination path, is re-derived after `authorize()` and must match, and
  each staged era is re-hashed against the approved digest; era names must be
  canonical and unique (overlong numeric names refused) and era count/size
  are capped (MG40–MG47). Full suite
  725 passed on the VM2 gate (Python 3.12.16); `tests/test_bubble_merge.py`
  90 passed; `tools/merge_gate_mutation_check.py` 47/47 caught (MG1–MG47),
  restore byte-identical and green.

The boundary stands: no live wiring, Stage 4 issuance outside the v1.0.0 scope and adopter-owned, Apache-2.0. As of
v0.5.0 the operational core (sealing, custody, ledger/key anchoring, epoch
storage, lifecycle, signing, pack verification, canonicalisation, domain
separation, limits and gate logging) ships and is covered by the tests and
mutation battery above. X448 key agreement and the Shamir threshold split ship
as of v0.8.0 (`x448_agility.py`, `shamir_split.py`); the additive ERA threshold
custody and Perishable Habitat Quorum overlays ship as of v0.9.0
(`era_custody.py`, `era_quorum.py`) with the limits stated in
`docs/ERA-THRESHOLD-CUSTODY.md`; HSM-backed live custody and live wiring are outside the v1.0.0 scope and adopter-owned.
