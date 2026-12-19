# Bubble PKI Threat Model

Annex to [BUBBLE-THREAT-MODEL.md](BUBBLE-THREAT-MODEL.md), scoped to
`src/bubble_pki.py`. Same convention: every guard names the test or mutation
that fails when the guard is removed. Sandbox reference model only — no live
wiring, no hardware custody. Stage 4 (live issuance) is outside the v1.0.0 scope and adopter-owned, unchanged
by this document.

## 1. Assets

- **CA root keys** — self-signed `BubCert` anchors (ML-DSA-65 + Ed25519
  hybrid signing key, optional ML-KEM-768 encapsulation key). Compromise
  forges any chain terminating at that anchor.
- **Intermediate (issuing) keys** — certs that sign other certs within a
  chain, now structurally distinguished from leaf keys by the `is_ca`
  basicConstraints flag (F16/F17); compromise of one still lets an attacker
  mint certs the verifier accepts, scoped to that CA's position in the tree.
- **Leaf (end-entity) keys** — bound to a single subject identity for one
  era; compromise is scoped to that subject/era, not the chain.

## 2. Trust boundaries

- Sandbox-only reference implementation; no production key custody, no
  network-facing issuance service. Stage 4 (live issuance) is outside the v1.0.0 scope and adopter-owned; this document makes no claim about it.
- Trust is anchored at self-signed roots (F2) within one habitat digest
  (F5); nothing here claims cross-habitat or cross-deployment trust.
- The transparency backend (F11, `scitt_binding.py`) records issuance but is
  not itself a revocation mechanism — it is an append-only log, consulted
  for audit, not consulted by `verify_chain` today.

## 3. Adversary capabilities considered

- **Forged chain**: attacker presents a chain that does not terminate at a
  byte-identical trust anchor, or that reuses/cycles a link. Countered by
  F2, F9.
- **Cross-habitat replay**: a cert or chain valid in one habitat is replayed
  against a verifier scoped to a different habitat digest. Countered by F5.
- **Stale epoch**: attacker presents a chain against an epoch the leaf's era
  does not cover, or from a non-authentic epoch source. Countered by F1.
- **Non-CA signing a leaf**: attacker has a validly-issued end-entity cert
  and uses it to sign a further cert. Countered by F16 (verify_chain refuses
  a non-CA cert at any non-leaf chain position, and enforces pathLen) and
  F17 (a `BubbleCA` whose own cert is not a CA refuses to sign anything via
  `issue()` in the first place); see Section 6.
- **Long-lived leaf compromise**: a leaf key is compromised and the cert
  remains valid for the remainder of a long era window, with no way to
  revoke it before expiry. Countered by F21 (caller-configured
  `max_era_span` cap, primary mitigation) and F19/F20 (issuer-signed CRL,
  secondary/defence-in-depth); see Sections 4 and 6.

## 4. Chosen revocation story: CRL-only, no OCSP

Revocation (F19/F20, shipped this session) is **issuer-signed CRL only**.
No OCSP responder.

Rationale (same reasoning as the brief): an OCSP responder is a live signing
service that must answer queries continuously, which adds nonce/freshness
handling and an availability surface (the responder becomes a target and a
single point of failure) for a consumer population — three integrations —
too small to justify that cost. A CRL is a static, periodically-reissued,
issuer-signed artifact: no live signing on the request path, no new
real-time availability dependency. It reuses the already-KAT-covered
ML-DSA-65 + Ed25519 hybrid bundle (`sign_binding.bundle_for`) with no new
cryptographic primitive.

**Primary mitigation is short-lived certs (F21, shipped this session), CRL
is secondary / defence-in-depth.** A cert whose era window is capped tightly
expires before a CRL round-trip would typically matter; the CRL exists to
cover the window between compromise and natural expiry for certs issued
with a longer era, and for intermediate/CA key compromise where blast
radius extends beyond one subject.

F21's `max_era_span` is a **caller-configured policy parameter, not a
hardcoded library value**. This session re-read `chain_context.py` (habitat
digests only — genesis hashes and EIP-155 chain_ids, no time or rotation
field anywhere) and `migration_window.py` (an algorithm-deprecation window
model, not a certificate rotation cadence) specifically to find the three
integrations' real rotation cadence before picking a number, per the plan's
own flagged open item. Neither module models a cadence at all, so no
concrete number can be derived from this repository today; inventing one
would be indistinguishable from a guess. The guard is therefore shipped as
an opt-in cap (`None` = unlimited, matching F16's `path_len` and F20's `crl`
opt-in pattern) that each of the three integrations sets from its own
operational rotation policy, not a value this document asserts. A future
revision should replace this paragraph with a real number once that policy
is supplied by an integration owner.

## 5. Residual risks

- **Stage 4 live issuance** — outside the v1.0.0 scope and adopter-owned. No part of this document or the guards below includes or approves a production issuance service; adopters who build one do so under their own governance.
- **Falcon-512 hybrid demotion** — `falcon_agility.py` / suite id
  `bubble-agility-falcon-v1` (the plan's brief cited this as
  `bubble-pki-hybrid-falcon-v1`; corrected here to the string actually in
  code, verified live this session) is a venv-lane experiment, explicitly
  demoted out of the gated mutation matrix (`pki_mutation_check.py`,
  `merge_gate_mutation_check.py`, `authority_mutation_check.py`) and out of
  `bubble_pki.py`'s `_KNOWN_ALGS`. Confirmed isolated this session — see
  item 9 verdict in the overnight handoff. If this ever changes, it is a
  scope violation per the stop-the-line list, not a routine update.
- **Suite/alg cross-check is wired but still a singleton pairing** (F18,
  shipped this session) — `_suite_for_alg` is the single lookup both signing
  and verification go through, and refuses an unregistered alg, but
  `_ALG_SUITE_MAP` holds exactly one entry today; the mismatch class it
  guards against stays latent until a second suite exists. `suite_registry.py`
  models crypto agility and, since G3 (2026-12-14), is wired into
  `bubble_pki.py`: issuance can negotiate a suite from a caller-supplied
  `Registry` (F22 refuses issuance under a shredded suite, mutation-proven,
  `G3-shredded-suite-refused`). The no-registry default path is byte-identical
  to the old hardcoded-alg path.
- **Root-key rotation custody shipped as delegation-only code (G1, 2026-12-14)** —
  [ROOT-KEY-CUSTODY-DESIGN.md](ROOT-KEY-CUSTODY-DESIGN.md) specified it and
  `src/root_custody.py` now implements it: `propose_rotation`/`approve_rotation`
  delegate 100% of threshold logic to `composite_authority.CompositeAuthority`
  (mutation-proven, 14/14), with a mandatory caller nonce and the
  distinct-keys-not-labels shred precedent from `shred_intent.py`. The custody
  battery (`tools/root_custody_mutation_check.py`) is 6/6. The brief's "existing
  Shamir scheme" was re-confirmed absent from `src/` (no Shamir code in `src/`;
  the remaining mentions are in README.md, CHANGELOG.md, this document, the
  root-key custody design note and the demo transcript, all describing the
  **private, unshipped** custody module, not this repo's code) — see the design
  note Section 0 for the full citation. v0.8.0 now ships plain Shamir in
  `shamir_split.py` and X448 in `x448_agility.py`; the wider estate's
  passphrase-wrapped shard custody remains outside this edition.
- **No concrete `max_era_span` recommendation** (F21, shipped as an opt-in
  mechanism this session) — the cap is real and enforced, but no specific
  number is recommended anywhere in this repo, since no rotation-cadence
  data exists to derive one from (see Section 4). An integration that
  doesn't set the cap gets no span restriction at all.
- **CRL fetching shipped as a separate transport (G4, 2026-12-14)** —
  `bubble_crl.py` (F19) defines the signed data format and its own validation;
  `src/crl_fetch.py` now provides the transport: fetch-by-distribution-point,
  cache keyed by issuer+era, staleness bound checked against the CRL's own
  `era` field, injected `http` callable, caller-supplied freshness policy
  (mutation-proven, `tools/crl_fetch_mutation_check.py`, 6/6). A caller who
  holds a stale CRL object outside that path will not detect staleness from
  `bubble_crl.py` alone.

## 6. F-id map

Each row: asset protected, adversary defeated, proof.

### Shipped (covering guard lives in `bubble_pki.py` today)

| F-id | Asset protected | Adversary defeated | Proof |
|---|---|---|---|
| F1 | Leaf validity window | Stale epoch / inauthentic epoch source | mutation-proven, `tools/pki_mutation_check.py`; `tests/test_bubble_pki.py` |
| F2 | Trust anchor identity | Forged chain not terminating at a real root | mutation-proven; `tests/test_bubble_pki.py` |
| F3 | Signature algorithm binding | Cert signed one way presented as another | mutation-proven; `tests/test_bubble_pki.py` |
| F4 | Signature context era | Context-string guessing / reuse across era | mutation-proven; `tests/test_bubble_pki.py` |
| F5 | Chain habitat scope | Cross-habitat replay | mutation-proven; `tests/test_bubble_pki.py` |
| F6 | Era window coherence | Inverted or malformed era window at construction or decode | mutation-proven (single gate, both paths); `tests/test_bubble_pki.py` |
| F7 | Key material shape | Truncated/oversized key bytes accepted | mutation-proven; `tests/test_bubble_pki.py` |
| F8 | CA key custody | Raw secret bytes accepted instead of a live key object | mutation-proven; `tests/test_bubble_pki.py` |
| F9 | Chain structure | Duplicate/cyclic link, unbounded depth | mutation-proven; `tests/test_bubble_pki.py` |
| F10 | Key role separation | KEM key used to verify a signature | structural, not mutation-proven; `test_no_generic_public_key` |
| F11 | Issuance record | Production CA issuing without a transparency backend | mutation-proven; `tests/test_bubble_pki.py` |
| F12 | Identity string hygiene | Control-character / whitespace injection in subject_id, issuer_id | mutation-proven; `tests/test_bubble_pki.py` |
| F15 | Issuance uniqueness | Double issuance for same subject+era | mutation-proven; `tests/test_bubble_pki.py` |
| F16 | CA/end-entity distinction, pathLen | Non-CA cert signing another cert; pathLen bypass | mutation-proven (2 entries: `F16-non-ca-issuer`, `F16-pathlen`), `tools/pki_mutation_check.py`; `F16BasicConstraintsTests` in `tests/test_bubble_pki.py` |
| F17 | CA-signing vs leaf-signing usage | Leaf key used to perform a CA-signing operation | mutation-proven (`F17-key-usage`); `F17KeyUsageTests` |
| F18 | Suite/algorithm pairing | An unregistered alg silently resolving to the wrong (or no) signature suite | mutation-proven (`F18-suite-registered`) on the `_suite_for_alg` lookup itself; `F18SuiteConsistencyTests`. The mismatch class this guards (two suites, one alg pointing at the wrong one) stays latent on the no-registry default path, which remains the singleton pairing; since G3 (2026-12-14) `suite_registry` is wired into `bubble_pki.py` and a second suite id (`SIG_SUITE_V2`, same primitive family) resolves correctly (`tests/test_crypto_agility.py`) |
| F19 | CRL integrity (issuer, habitat, issuer_id, signature, digest shape) | Forged, cross-habitat, misattributed, tampered, or malformed-entry revocation list | mutation-proven (6 entries: `C1-issue-requires-ca`, `C1-verify-requires-ca`, `C2-signature-verify`, `C3-habitat-match`, `C4-issuer-id-match`, `C5-digest-length`), `tools/crl_mutation_check.py`; `tests/test_bubble_crl.py` (C1-C5 classes). New module `src/bubble_crl.py`, independent battery per the plan's "every new guard ships with a mutation entry" rule |
| F20 | Revoked-cert rejection + CRL fail-closed validation | Revoked leaf/intermediate still accepted by `verify_chain`; an invalid/mismatched CRL silently treated as "no CRL" | mutation-proven (3 entries: `F20-crl-issuer-not-found`, `F20-revoked-cert-refused`, `F20-crl-era-binding`), `tools/pki_mutation_check.py`; `F20RevocationTests` in `tests/test_bubble_pki.py` — explicit caller opt-in (`crl=None` default unchanged), fail-closed wrapping of `BubCRLError` into `BubCertError` so an invalid CRL refuses the whole chain, and the CRL era must equal the verified epoch (`crl.era == epoch`, the format's only freshness field). `CRLFetcher.freshness_policy` is caller-supplied: a floor or sliding-window policy is fetch/cache-only, and an equality policy against the live epoch is required when the fetched CRL is handed to `verify_chain`, otherwise the verifier refuses it fail-closed |
| F21 | Era-window span cap | Leaf issued with an unbounded long-lived era, widening the compromise-to-expiry gap | mutation-proven (`F21-max-era-span`), `tools/pki_mutation_check.py`; `F21ShortLivedTests`. Caller-configured opt-in (`max_era_span=None` = unlimited); no concrete default recommended — see Section 4 |
| F22 | Shredded-suite issuance | A registry-negotiated suite that has been shredded is used to issue | mutation-proven (`G3-shredded-suite-refused`, `G3-key-shape-validated`, `G3-resolved-alg-not-hardcoded`), `tools/pki_mutation_check.py`; `F22ShreddedSuiteGuardTests` in `tests/test_crypto_agility.py` — `Registry.negotiate()` filters on `status == "active"`, so a shredded suite can never be handed back; the guard is proven against a duck-typed fake negotiator because the real one cannot produce the refusal case |

F13 and F14 do not appear in `bubble_pki.py`'s module docstring as of this
session and are intentionally absent from this map.

## 7. Status

This document was written 2026-12-13 as item 1 of the overnight plan; items
2–4 (F16, F17, F18) were implemented in a follow-up pass the same session,
and items 5–7 (F19, F20, F21) in a further pass after that. All are now in
the Shipped table above. Final state this session: full suite
622 + 26 new tests = 648 passed; `tools/pki_mutation_check.py` 32/32 caught;
`tools/crl_mutation_check.py` 6/6 caught; `tools/authority_mutation_check.py`
14/14; `tools/merge_gate_mutation_check.py` 7/7; `tests/test_kat.py` held at
14 passed throughout (see Section 8); every mutation battery's restore was
byte-identical. Item 10 (crypto agility / root-key custody) shipped as a
design note only — [ROOT-KEY-CUSTODY-DESIGN.md](ROOT-KEY-CUSTODY-DESIGN.md)
— no code, per that item's own documented fallback; item 11 (vendoring
drift) is reported separately in the overnight handoff, not in this
document. Nothing code-shaped remains TODO in this document except the
F19/F20/F21-adjacent items already called out in Section 5.

Update 2026-12-14 (remediation-plan docs PR): item 10's design note became
code — `src/root_custody.py` (G1, delegation-only root rotation custody,
battery 6/6), crypto-agility wiring into `bubble_pki.py` with the F22
shredded-suite guard (G3), and `src/crl_fetch.py` (G4, injected `http`
callable, battery 5/5). Live state after those merges, re-proven at the
VM2 gate on the docs-commit tree (Python 3.12.3, pytest 8.4.2,
`cryptography` 50.0.0): full suite 661
passed; `tools/pki_mutation_check.py` 36/36 caught; `tools/crl_mutation_check.py`
6/6; `tools/crl_fetch_mutation_check.py` 5/5; `tools/root_custody_mutation_check.py`
6/6; `tools/authority_mutation_check.py` 14/14; `tools/merge_gate_mutation_check.py`
7/7; `tests/test_kat.py` still 14 passed; every battery's restore
byte-identical. Update 2026-12-14 (second docs PR): added Section 9, the
destruction-proof distinction (evidence that a procedure was executed vs
cryptographic erasure under stated assumptions; neither is proof of
absence), following the 2026-12-14 positioning review; the side-channel
section moved from 9 to 10. No code changed.

Update 2026-12-14 (merge-staging hardening, after the second to sixth
independent reviews): `bubble_merge.py` staging was rebuilt on POSIX
directory fds — a symlink-refusing openat walk from / for the destination
parent and staging root (created destination directories recorded as
(parent fd, component) and rolled back fd-relative when a merge fails),
fd-relative stage creation under a validated root (owned by this user or
root; sticky bit required if group/world-writable), 0600 era copies with an
lstat pre-check that refuses symlinks and non-regular entries before any
open, then O_NOFOLLOW|O_NONBLOCK|O_NOCTTY plus a held-fd regular-file check,
O_NOFOLLOW|O_NONBLOCK|O_NOCTTY reads for lineage/index records capped at
1 MiB with malformed fields (including JSON Infinity/1e400) refused before
casting, renameat publishing relative to the verified parent fd, and the
makedirs-default mode widening via fchmod on the held stage fd AFTER the
publish (the stage is 0700 for its whole life in the shared staging root;
the umask is read from /proc/self/status and never mutated — an unreadable
umask fails safe to 0700). The authority challenge binds every alive era's
content digest and the destination path, is re-derived after `authorize()`,
staged eras are re-hashed against the approved digests, era names are
canonical and unique and era count/size are capped (MG40–MG47). Re-proven at
the VM2 gate: full suite 725 passed;
`tools/merge_gate_mutation_check.py` 47/47 caught (MG1–MG47), restore
byte-identical and green; `tests/test_bubble_merge.py` 90 passed.
The 7/7 and 661 figures above are the dated record of the earlier pass, not
the merge-gate state today.

Update 2026-12-15 (audit remediation): `verify_chain` checks every intermediate
CA's era window against the epoch and requires the CRL era to equal the current
epoch (F20 freshness binding); `CRLFetcher` keys its cache by issuer certificate
digest; `ScrapiTransport` refuses off-origin absolute `Location` values and
scheme downgrades; `QueuedTransport.flush` re-queues all undelivered statements;
and `mldsa` is imported inside the I10 guard. `tools/pki_mutation_check.py`
39/39 caught, `tools/crl_fetch_mutation_check.py` 7/7 caught, clean-room re-gate
771 passed + 54 subtests (`evidence/cleanroom-remediation-20261215.txt`).

## 8. ACVP KAT extension assessment (item 8 determination)

Items 2–4 (F16 basicConstraints/pathLen, F17 key-usage separation, F18
suite/alg pairing) introduce **zero new cryptographic primitives**. F16/F17
add a plain `bool`/`Optional[int]` pair to the already-signed TBS map and a
Python-level gate on an existing field; F18 adds a lookup
(`_ALG_SUITE_MAP`/`_suite_for_alg`) around the same `sign_binding.bundle_for`
hybrid ML-DSA-65 + Ed25519 call that every other guard in this file already
goes through — no new signing, hashing, or KEM call was added. This was
verified by reading the diff to `bubble_pki.py`: the only imports are the
pre-existing `sign_binding`/`cryptography` ones, unchanged. Per the brief's
"any new crypto surface needs a KAT entry" rule, this is a no-op: `14
passed` on `tests/test_kat.py` held unchanged before and after items 2–4,
confirming no new primitive entered the KAT-covered surface (ML-DSA-65 /
ML-KEM-768 only, per `bubble_kat.py`'s own docstring scope).

Items 5–7 confirmed as the same no-op, re-checked rather than assumed:
`bubble_crl.py` (F19) imports only `sign_binding` and the same
`cryptography` Ed25519/ML-DSA-65 classes `bubble_pki.py` already uses,
signing via the identical `sign_binding.bundle_for` call with a new suite
id string (`CRL_SUITE = "bubble-crl-v1"`, data, not a primitive) as the
domain separator. F20 (wiring into `verify_chain`) and F21 (`max_era_span`
policy check) add no imports at all beyond `bubble_crl` itself. `tests/
test_kat.py` was re-run after items 5–7 landed and stayed at `14 passed`,
unchanged.

## 9. What destruction proves, and what it does not

Destruction in this system is attested in two distinct ways, and every
claim built on it must keep them apart.

- **Evidence that a procedure was executed.** This is what the machinery
  verifiably produces: a signed intent naming exactly one era, at least
  two signals from distinct registered verifier keys naming the same
  failed ledger, an elapsed grace window, no signed cancellation, and an
  era that was not already destroyed (`shred_intent.py`, invariant I9 in
  [BUBBLE-INVARIANTS.md](BUBBLE-INVARIANTS.md); mutations M01-M13 and
  DES01/DES02 in [BUBBLE-THREAT-MODEL.md](BUBBLE-THREAT-MODEL.md)). The
  destroy itself is store-then-envelope and is never reversed: an
  interrupted destroy reports `INCOMPLETE`, never `COMPLETE`
  (`destroy_order.py`), the `restore` entry point is a trap that raises,
  and a destroyed era stays destroyed across every merge
  (`bubble_merge.py`; `tests/test_bubble_merge.py`:
  `test_an_era_destroyed_on_either_side_stays_destroyed`,
  `test_destruction_wins_in_either_order`,
  `test_a_merge_cannot_resurrect_an_era`).
- **Cryptographic erasure, under stated assumptions.** An era whose only
  key copy was destroyed stays secret because no wrapped copy remains to
  unwrap. The assumption is doing the work: if a wrapped copy existed
  elsewhere, the false-destruction case where a pack carried its own
  wrapped key, then erasure did not happen. This is claim C24 in
  [claims.md](claims.md), and its permanence is against key recovery,
  not against a break of the bulk cipher itself.

What neither produces is **proof of absence**: no receipt, signature, or
tombstone in this repository can show that no plaintext copy of a
destroyed era exists elsewhere. A consumer that needs "the data is gone"
must supply its own evidence for that statement. What this repository
supplies is procedure evidence plus erasure under stated assumptions,
and nothing more. A conformance suite that treats "destruction executed"
as "data destroyed" would be testing a claim this system does not make.

## 10. Side-channel posture (timing safety)

This section states what this repository does and does not claim about
timing, so the absence of a side-channel section elsewhere is a stated
position rather than an oversight.

- Every cryptographic operation in `bubble/src/` is delegated to the
  `cryptography` package (pinned `>=50` in `pyproject.toml`): ML-DSA-65,
  ML-KEM-768, Ed25519, AES-256-GCM and HKDF-SHA256, depending on the
  module. The demoted
  Falcon lane (`falcon_agility.py`) reaches liboqs only via oqs-python
  and degrades to refusal where liboqs is absent. We have not audited
  the timing behaviour of any of these dependencies, and this document
  makes no claim that we have.
- Upstream constant-time test suites (the `cryptography` project's own
  CI, and OpenSSL's documented constant-time primitives) are cited as
  external evidence only. They are not evidence produced by this
  repository, and they do not transfer to any code added here.
- The Python-level code adds no secret-dependent branching of its own
  on the paths it owns: F8 refuses raw secret bytes at custody entry
  points (mutation-proven, `tools/pki_mutation_check.py`), and
  `era_kdf.py` passes its secret only into `cryptography`'s HKDF class,
  with `hashlib` appearing only in `sha256_hex` for non-secret digests.
  The guards operate on public data (era, habitat digest, suite id) or
  on policy parameters.
- This property is **not mutation-provable**. A mutation battery can
  prove that a guard refuses; it cannot prove the absence of timing
  leakage. No test in this repository demonstrates constant-time
  behaviour, and none is claimed to. The honest statement is delegation
  plus upstream evidence, and that is all this section offers.

### v0.4.1 measurements (2026-12-15)

`tools/pki_sidechannel_fault_check.py` (added after the `eab4d0a` gate; run on
the `d2a5ddf` source tree) records two smoke checks; log
`evidence/pki-sidechannel-fault-20261215.txt`:

- Honest controls first (`verify_chain`, `crl.verify_issuer`,
  `authority.authorize`, `kem.roundtrip` all pass), then fault injection:
  single-bit flips refuse closed with 0 allowed and 0 unexpected: certificate
  100/100 refusal exceptions, CRL 60/60, authority proof 40/40, KEM ciphertext
  50/50 by ML-KEM implicit rejection (a different 32-byte secret, not an
  exception).
- Timing (Python-level, n=120, interleaved per iteration, informational):
  `verify_chain` median 1118.99 us valid vs 409.02 us tampered (the difference
  is the failure path's early raise, not a secret-dependent branch); ML-KEM
  decapsulation median 40.91 us valid ciphertext vs 43.06 us random ciphertext.

These measurements do not prove constant-time behaviour and are not claimed to.
