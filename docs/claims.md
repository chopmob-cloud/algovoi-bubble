# Claims — what this system says, and what proves it

Every line here is a claim the project is allowed to make, the test that would fail if it stopped
being true, and what the claim does **not** cover. If a claim has no test, it does not belong in a
sales conversation, a README or a handover.

> **Reading this register.** This is the register inherited from the full estate. The
> rows C1–C24 list the test that enforces each claim where one is published. As of
> v0.5.0 the operational core and its tests ship here, so rows naming a file present
> in `tests/` can be run from this repository. Rows that still name unshipped
> threshold, shard, recovery-attestation, envelope or private-tree material are
> historical claims of the wider estate and are not re-proved here. Rows C20, C21
> and C24 carry historical measurements from that estate, recorded with their dates,
> and are not re-proved by the evidence files shipped here. What this repository
> re-proves is its own v1.0.0 clean-room suite (**1480 passed, 12 skipped, 150
> subtests passed** in the F4/F5 retest, `evidence/cleanroom-v1.0.0-20261222-f4f5.txt`;
> the r12 log records 1479 before the added provenance test,
> `evidence/cleanroom-v1.0.0-20261222-r12.txt`) and the recorded
> outputs in `evidence/`.
>
> **Shipped edition.** The claim rows C1–C24 below describe the wider estate; the
> modules that ship in this repository and the shipped tests that enforce them are
> mapped in the Shipped edition table further down. Stage 4 live wiring and HSM-backed live custody are outside the v1.0.0 scope and adopter-owned; X448 key agreement and the Shamir threshold split
> ship as of v0.8.0 (`x448_agility.py`, `shamir_split.py`); the ERA front door
> `era_verify.py` and `bubble-verify` ship as of v0.8.2; the ERA threshold custody
> and Perishable Habitat Quorum overlays ship as of v0.9.0. v1.0.0 is the
> terminal public build and adds the frozen custody plugin API, author kit,
> TCK, broker protocol and authenticated journal records.
>
> **Profile notes.** X448 + ML-KEM-768 is a separate research/agility profile,
> not the X25519MLKEM768 hybrid TLS codepoint; no interoperability claim is
> made against that codepoint. `secp256k1/ECDSA` appears in the chain-specific
> classical suites `bubble-evm-classical-v1` and `bubble-btc-classical-v1`;
> it and ECDSA P-256 are not PQ-authoritative signing paths. NIST CAVP KAT
> fixtures are library self-tests, not CAVP validation or CMVP certification.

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
| C20 | The tree on both build workers is byte-identical to the committed tree on the authoring host | 395/395 files hash-equal on both hosts, archive `2262787a…` matched on arrival, `443 tests OK` there; `docs/foreign-host-hash-pass.md` (earlier private tree) | 52 evidence PNGs (17 MB) are excluded from the stream — they are screenshots, not code |
| C21 | A bubble ages under the chosen life cycle (`dormancy(30,90)` keeps an operator alive through a month of neglect and dead after a quarter) and material copied out of its habitat does not decrypt; the forward ratchet means a later key cannot recover an earlier blob, while an earlier key can derive later keys | `test_bubble_life.py` (27) + `test_lifecycle_eval.py` (9) with two negative controls; matrix in `docs/bubble-lifecycle.md` (earlier private tree); suite 479 OK when this claim was recorded, and the full suite was 1066 at that date | **the ratchet does not expire material already captured** — it bounds future exposure only, and the pack is still plaintext |
| C22 | Permanence is treated as the vulnerability: the re-seal interval is a security parameter, and a bubble past its deadline is refused rather than warned — the refusal quoting the horizon and margin it was derived from | `test_cadence.py` (15) | cadence is arithmetic, not a scheduler: nothing here proves the re-seal actually ran |
| C23 | A sealed artefact describes itself to a stranger — version, era, window, policy, habitat digest, chain anchor — parseable with no key and none of this project's code, refusing downgrade, truncation, trailing bytes and each mismatched fact by name | `test_bubble_header.py` (15) | the header is unsecret and unsigned: it states claims, it does not prove them |
| C24 | Under a break of the key-encapsulation mathematics the loss is bounded and enumerable: an era with no retained root seed or derivable key copy stays secret after its stored copy is destroyed, and the exposure report partitions eras into permanently-safe or exposed — including the false-destruction case where a pack carried its own wrapped key; a retained seed rederives any legacy derived era, while r12 `EpochStore.create()` keys are random and not seed-rederivable (keys imported via `put()` are not shred-protected) | `test_exposure.py` (14); historical permanence table in the earlier private tree (365 eras: ciphertext-only 0/365, host capture 166/365, post-re-seed 1/365, destroyed 0) | says which days are lost, not how to keep them; a KEM break exposes every era whose wrapped copy still exists. **Permanence is against key recovery, not against the bulk cipher falling:** if AES-GCM itself is broken, destroyed-era ciphertext is exposed like any other ciphertext |

## Shipped edition — what ships and what proves it

The shipped runtime modules listed below each have a test in `tests/` that fails if the module
stops doing what it says. These are the claims a reader of *this* repository can run and check.

| shipped module | enforcing test(s) | claim it makes |
|---|---|---|
| `era_kdf.py` | `test_era_kdf.py` | the era key is HKDF-SHA256 over five length-prefixed fields, the ratchet is one-way, and flipping any one field changes the output |
| `destroy_order.py` | `test_destroy_order.py` | destroy is store-then-envelope, never reversed; an interrupted destroy is `INCOMPLETE`, never `COMPLETE`; there is no restore path |
| `migration_window.py` | `test_migration_window.py` | both algorithms verify while the window is open; close requires conformance; the old algorithm is refused after a legal close |
| `shred_intent.py` | `test_shred_intent.py`, `test_shred_quorum_keys.py`, `test_grace_bounds.py` | a shred intent executes only on a signed intent, exactly one era, two independent registered-verifier signals naming the same ledger, an elapsed grace window, no cancellation and no double-destroy |
| `sign_binding.py` | `test_sign_binding.py`, `test_observation_digest_binding.py` | a signature binds the exact bytes it covers; a signal commits to a non-empty observation digest |
| `suite_providers.py`, `suite_registry.py` | `test_suite_providers.py`, `test_hybrid_sig.py`, `test_suite_registry.py` | a suite declares its roles and refuses a seed that cannot serve them; a host missing a primitive refuses (I10) rather than skipping |
| `chain_context.py` | `test_chain_context.py` | every habitat digest is 32 bytes, distinct, domain-separated from the other factories, and bound by the documented kind (genesis, EIP-155, passphrase, or name) |
| `bubble_conform.py` | `test_bubble_conform.py` | a missing or unusable primitive reports FAIL / exit 2, never a silent OK |
| `bubble_kat.py` | `test_kat.py` | an absent fixture set is refused with exit 2, and unreachable cases are documented, not hidden |
| `bubble_merge.py` | `test_bubble_merge.py` | destruction wins on either side; a refused merge writes nothing |
| `scitt_binding.py` | `test_scitt_binding.py`, `test_scrapi_adapter.py` | the COSE `Sig_structure` context is `Signature1`; receipt shapes dispatch by VDS before verification; a tampered proof fails |
| `rng_policy.py` | `test_rng_policy.py` | the RNG policy refuses a weak or overridden source |
| `exposure_report.py` | `test_exposure_report.py` | every era is partitioned into safe or exposed under a stated capture model |
| `canary.py` | `test_canary.py` | a canary token trips the expected detector |
| `falcon_agility.py` | `test_falcon_agility.py` | the agility lane selects and refuses suites by the conformance rules |
| `bubble_demo.py` | `test_demo_mainnet_sweep.py`, `test_examples_four_testnets.py`, `test_sweeps.py` | the demo seals, opens and refuses across four testnets and 116 habitats, and exits non-zero if any expected refusal does not fire |
| `bubble_life.py` | `test_bubble_life.py` | a bubble ages through its lifecycle; destroyed eras do not return and a pack cannot duplicate a wrapped key |
| `bubble_sign.py` | `test_bubble_sign.py` | hybrid signing binds the suite, era and habitat; a tampered half fails and ambiguous keys are refused |
| `epoch_store.py` | `test_epoch_store.py` | epoch state is stored atomically, destroyed eras stay destroyed, and malformed or escaped paths are refused |
| `exposure.py` | `test_exposure.py` | exposure sets are complementary and complete for the stated capture model |
| `gate_run.py` | `test_gate_run.py`, `test_empty_gate_log.py` | gate runs fail closed on empty or failed commands, bounded output and malformed logs |
| `ledger_key.py` | `test_ledger_key.py` | ledger public-key resolution returns only the expected anchor and refuses missing or unsafe paths |
| `pack_verify.py` | `test_pack_verify.py` | a pack's manifest and files verify without secret material and tampering is refused |
| `sats_canon.py` | `test_canon.py` | canonical JSON is deterministic and rejects lone surrogates and non-finite values |
| `sats_custody.py` | `test_custody.py` | private-key files are refused inside the project tree and POSIX modes have no group/world bits |
| `sats_domain.py` | `test_domain_sep.py`, `test_domain_wiring.py` | domain separation keeps signatures and digests bound to their protocol kind |
| `sats_limits.py` | `test_limits.py`, `test_limits_wiring.py` | path depth, segment size, block count, ledger and artefact sizes are bounded at the entry points |
| `x448_agility.py` | `test_x448_agility.py` | X448 matches the RFC 7748 vectors, malformed and small-order peers are refused, and the hybrid combiner binds both secrets, transcript and suite under HKDF-SHA256 |
| `shamir_split.py` | `test_shamir_split.py` | any threshold shards reconstruct; too-few, duplicate-x, x=0 and inconsistent shards are refused; commitments refuse tampered shards |
| `era_verify.py` | `test_era_verify.py` | a seal opens under its era key and is refused with `era has been destroyed` after the era is shredded; malformed records are refused with `EraVerifyError` |
| `era_custody.py` | `test_era_custody.py` | threshold root custody over `shamir_split`; the root commitment binds version, k, n and seed; malformed metadata, shards and cross-split material are refused; context wiping is best-effort only |
| `era_quorum.py` | `test_era_quorum.py` | hybrid ML-DSA-65 + Ed25519 breaths bound to suite, era, habitat, chain epoch, expiry, purpose and counter; atomic snapshot journal fails closed and refuses non-rollback counter replay; v2 records carry a `prev_mac`/HMAC-SHA256 chain requiring a caller-supplied `mac_key` of at least 32 bytes, reject tampering, chain splicing, wrong keys and v1 downgrade after v2 while loading legacy v1 only before authenticated records with explicit `allow_legacy=True` and a matching external `legacy_checkpoint` (MAC-authenticated and pinning the exact legacy prefix digest); journal records monotonic chain/now epochs and drops non-JSON torn tails while refusing JSON tails unless explicitly accepted with matching external-checkpoint counters and epoch high-water marks (all recovery calls require those checkpoint values and refuse a missing journal); drift is next-era only; I9 selection is runtime cross-checked and signal coverage is preserved; rollback, key-holder forgery and first-use caller-clock trust remain disclosed residuals requiring an external checkpoint; the legacy checkpoint pins only the legacy prefix and does not detect rollback of the v2 suffix |
| `bubble_custody.py` | `test_bubble_custody.py`, `test_bubble_custody_plugins.py` | the built-in ladder is openable only by name, software is sandbox-only, no rung falls back automatically, `KeyRef` carries no private material, `CustodyPolicy` refuses disallowed rung/algorithm/operation/oversize messages, and `CustodyStatement` has a deterministic public digest |
| `bubble_custody_plugins.py` | `test_bubble_custody_plugins.py` | external provider plugins load only from installed allowlisted entry points (public API takes no caller-supplied entries) with a fail-closed pre-load entry-origin check, API version 1, matching entry-point value/class/module and descriptor names, advertised algorithms served by the provider, and an `HsmProvider` returned; the open probe checks key parse/stability, two distinct messages, wrong-message refusal and positive self-verify; the TCK checks descriptor, capabilities, sign/verify, wrong-message refusal, positive self-verify and missing-key refusal |
| `bubble_custody_broker.py` | `test_bubble_custody_broker.py` | broker protocol v1 is JSON-compatible, checks version/operation/key algorithm/policy on every request, records public statements, and refuses oversize, malformed and undeclared-algorithm requests |
| `custody_plugin_tck.py`, `bubble_author_kit` | `test_bubble_custody_plugins.py` | the installed author kit carries the API document, descriptor schema and template plugin, and the packaged TCK command reports pass/refuse honestly |
| `sats_seal.py` | `test_seal.py`, `test_repro.py`, `test_limits_wiring.py` | seal, verify, stage and reproduction writes are atomic, size-budgeted and refuse malformed manifests or belongings |

`test_adversarial.py`, `test_compromise.py` and `test_bench_era_vs_key.py` are cross-cutting:
adversarial controls over the shred path, compromise-model checks, and the era-vs-key benchmark
that validates the committed evidence.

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
- **R5 — Windows ACLs.** On Windows the key file's ACL was restricted to the owning account and the
  local system/administrator principals. That was verified by hand once; no test asserts it, because
  Windows ACL semantics do not map onto the POSIX-mode checks the suite can run.
- **R6 — third-party ML-DSA.** Post-quantum hardness is inherited from the `mldsa` implementation.
  This project neither verifies nor reimplements that.
- **R7 — the envelope is not rotated.** Rotating the signing key does not change the passphrase or
  the shard set. A copied shard set stays attackable at the same offline cost after a key rotation;
  only re-sealing the envelope (new passphrase, new split) closes that window.
- **R8 — software threshold custody and quorum.** `era_custody` wipes are best-effort, and a
  reconstruction host or k colluding share holders can read the root. `era_quorum` records
  caller-supplied epochs and refuses a lower value after first use, but first use, a fresh
  journal and journal rollback remain caller-clock and external-checkpoint dependent;
  single-use is enforced only per journal path; v2 journal records are HMAC-chained with a
  caller-supplied software `mac_key` (not held by the custody ladder); the MAC detects
  tampering by a writer without the key but an actor holding both path and key, or a
  rollback to an earlier valid prefix, still needs an external checkpoint; the lock is advisory among cooperating module users plus a per-path
  in-process lock (Windows byte-range locks are process-owned); and
  atomic-replace does not cover non-cooperating writers, network filesystems without atomic
  rename, or Windows directory fsync; and bounded hybrid-verification CPU cost (up to 256
  breaths, each capped at 16 KiB encoded, total request 4 MiB) is the caller's rate-limit responsibility; see
  `docs/ERA-THRESHOLD-CUSTODY.md`.

## Language that must not be used

- "quantum-proof", "unbreakable", "the bubble cannot be squashed" — C1–C13 do not support any of it.
- "harder to forge" — the signature is either valid or not; the softer framing was retired in F2.
- "k-of-n protects the key" — true only for a *copied shard set*, and only with R2 attached.
- "under any compute", "unbounded-compute-safe" — destruction is permanent against **key recovery**.
  It is not a claim that destroyed-era ciphertext survives a break of the bulk cipher itself (C24).
