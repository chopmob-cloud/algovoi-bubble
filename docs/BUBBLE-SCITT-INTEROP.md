# Bubble × SCITT — interop analysis

Date: 2026-12-08. Status: design analysis + offline client prep landed, plus
the live SCRAPI adapter (`src/scitt_binding.py` `ScrapiTransport`: transport,
TS endpoint and auth all operator-supplied, no network inside the library).
No Transparency Service has been selected and nothing has been registered;
a live-interop test against a reference TS (vcon-dev/scittles) verified
the merkle-tree-proofs shape (§11), and sebbi.pro was confirmed live for
the MMR profile path (§12).
Grounded in RFC 9943/9942/9995 (all published June 2026, IETF SCITT WG),
RFC 9162/9052 texts, and Bubble's shipped primitives at HEAD `fac1d57`.

## 1. What SCITT is (verified against IETF datatracker, 2026-12-08)

- **RFC 9943** "An Architecture for Trustworthy and Transparent Digital Supply
  Chains" (June 2026, Proposed Standard; Birkholz, Delignat-Lavaud, Fournet,
  Deshpande, Lasker). Single-issuer **signed statements** are registered with a
  **Transparency Service (TS)**; the TS confirms a registration policy, records
  the statement on a **linear and irrevocable ledger**, and issues a receipt.
  It is a content-agnostic generalisation of Certificate Transparency (RFC 9162).
- **RFC 9942** — COSE receipts (signed Verifiable Data Structure proofs).
  **RFC 9995** — COSE hash envelope.
- **draft-ietf-scitt-scrapi-11** — HTTP REST API for TS interaction
  (RFC-editor queue). Receipt profiles in flight: CCF (IESG evaluation),
  MMR (new 2026-11-29). WG active; IETF 126 debated wind-down vs re-charter
  amid a flurry of new profile drafts (agent sessions, AI-agent execution,
  model-weight releases, Bitcoin-anchored time).

Property that matters for Bubble: the ledger is irrevocable and externally
auditable, and receipts enable independent verification "at a (much) later
point on multiple platforms across multiple geographical locations" (charter).

## 2. The core tension — and the resolution

SCITT's ledger never deletes. Bubble's promise is erasure. They coexist at
exactly one boundary:

> **The ledger records claims about erasure. It never records eras, keys, or
> sealed data.**

Erasure stays fully effective on the data plane (key material destroyed,
store gone — 0.1042 ms measured). What SCITT adds is a public, timestamped,
third-party-checkable record that the erasure *happened*. Erasure becomes a
fact others can verify, not a claim only the operator makes.

## 3. Mapping: Bubble events → SCITT statements

| Bubble event (shipped API) | SCITT statement | What the receipt proves |
|---|---|---|
| `execute_destroy` / `prove_erasure` (`destroy_order.py`) | Erasure attestation: era id, canary outcome, digest of key-file-absence proof | "Era K's key was destroyed at time T; independently witnessed" |
| `evaluate()` verdict (`shred_intent.py`), incl. `FAIL_VERDICT="LEDGER_FAIL"` | Quorum verdict: signals, distinct verifier keys (post-F-1), reasons | Executions **and refusals** are public record — auditors get the negative events too |
| `make_report`/`consume` (`exposure_report.py`) | Accountable disclosure: exposed eras per `break_kind`, bound to chain head | Exposure history is tamper-evident; `consume` already refuses stale/tampered reports |
| `era_key_chain` head / ratchet checkpoints | Key-lifecycle checkpoint (digest only) | Era progression is externally pinned; equivocation over the key schedule becomes detectable |
| `merge()` lineage (`bubble_merge.py`) | Merge provenance: `lineage.json`/`index.json` fingerprints | Merges are externally auditable; clash decisions leave a record |
| `bundle_for(classical, pqc)` (`sign_binding.py`) | Policy hook: TS may require PQ signatures on statements | The Falcon-agility choice is enforced by registration policy, not trust |

## 4. What receipts strengthen (tied to existing mechanisms)

1. **`prove_erasure` becomes third-party checkable.** Today erasure proof is
   local (canary + key-file absence). A receipt makes it checkable by anyone
   holding the TS URL and the inclusion proof.
2. **Grace windows get an external time anchor.** `GRACE_DAYS_DEFAULT=7` /
   `MAX_GRACE_DAYS=365` currently rest on local clock parsing (`_parse`).
   SCITT receipts carry TS timestamps; profile work even includes
   Bitcoin-anchored temporal proofs (draft-fassbender-scitt-time-anchor).
   This tightens "was the key still alive at T?" disputes.
3. **Quorum shape matches SCITT's multi-issuer direction.** F-1 made quorum
   count *distinct keys*; SCITT joint statements (COSE_Sign, IETF 126 minutes)
   are the same shape at ledger level: independent signatories, per-signatory
   policy checks.
4. **Evidence discipline extends.** "A benchmark that cannot fail is not
   evidence" → "a receipt whose inclusion proof does not verify is not a
   receipt". Demo must carry a can-fail control: a forged receipt must be
   refused.

## 5. Threat-model additions (required before any code)

- **New trust anchor**: the TS signing key, discovered via SCRAPI key
  publication. Bubble currently trusts only its own sandbox keys; a TS becomes
  a real external dependency.
- **Metadata leak**: an observer of the log feed learns *when* erasures
  happened and on what schedule. For an erasure system this is a genuine
  cost. Mitigations: register on demand (only when an erasure claim is made,
  not on every destroy); batch registrations; or run a lab-private TS.
- **Fail-open risk**: TS unavailability must never change a shred verdict.
  Local quorum stays authoritative for EXECUTE/REFUSE; registration is
  async attestation. Mirrors the standing rule that judging stays off the
  request path.
- **Irrevocability vs erasure law**: the ledger holds digests/claims, not
  data or keys — erasure of underlying data stays effective; the *claim of*
  erasure persists by design. This must be stated in
  `docs/BUBBLE-INVARIANTS.md` before implementation.

## 6. Phasing (proposal)

- **Phase 0 (docs, no code)**: statement schema — exact payload fields per
  statement type, digest-pinning rules, which events register. **LANDED**
  (this doc §9; invariants amendment still owed before any live registration).
- **Phase 1 (client)**: `src/scitt_binding.py` — signs statements with the
  existing Ed25519 keys; COSE_Sign1 encoding via `cbor2` (declared in
  `pyproject.toml`); RFC 9162 MTH + inclusion verification implemented
  verbatim; queue-on-unreachable; live SCRAPI adapter (`ScrapiTransport`)
  implemented against an injected HTTP transport. The remaining Phase 1 piece
  is selecting a Transparency Service and validating the async operation
  shape against a reference implementation.
- **Phase 2 (verifier side)**: optional receipt witness on verifier signals —
  a signal may cite a TS receipt; `_bound` already binds signals to the
  registry, so this is additive.
- **Phase 3 (policy, only if a TS is deployed in the lab)**: registration
  policy hooks — habitat allowlist (reuse `chain_context` habitat digests),
  PQ-signature requirement.

## 7. What not to do

- Never register era keys, sealed data, or anything whose erasure is promised.
- Never make TS availability a precondition for EXECUTE.
- Never conflate issuer signatures (statement author) with verifier signals
  (quorum) — two signature layers, two statement classes.
- Never trust a carried identifier: recompute everything (IETF 126 interop
  lesson — "Verifiers MUST recompute; a carried identifier is never trusted").

## 8. Open questions for the owner

1. **Resolved (2026-12-10): the Transparency Service is the operator's
   choice.** Any trusted SCITT TS URL works — sebbi.pro and a self-hosted
   scittles instance are two verified options, not the only ones. The PKI
   layer's `ScittTransparencyBackend` (`src/bubble_pki.py`) takes a
   caller-supplied `base_url` and records each certificate issuance to that
   service, so a deployment points at whatever provider the user chooses.
2. Statement scope: all five event classes, or erasure + verdict first?
3. Is the metadata leak (erasure timing visible to feed observers) acceptable
   given the system's erasure promise?

## 9. Statement schema (landed in `src/scitt_binding.py`)

`make_statement(kind, ...)` is fail-closed: every field is validated before
any signature exists, unknown kwargs are rejected (a typo'd field must fail
loudly), and `era` is bounded by `era_kdf.MAX_ERA`.

| kind | required fields | validation |
|---|---|---|
| `destroy` | `canary_ok`, `store_gone` | strict bools |
| `verdict` | `verdict`, `reasons`, `signal_count`, `distinct_key_count`, `quorum_min` | verdict ∈ {EXECUTE, REFUSE, LEDGER_FAIL}; reasons list[str]; counts int ≥ 0 |
| `disclosure` | `break_kind`, `exposed_eras`, `chain_head` | break_kind str; eras within MAX_ERA; chain_head 64-hex sha256 |
| `checkpoint` | `era_head_digest`, `chain_len` | digest 64-hex; len int ≥ 0 |
| `merge` | `lineage_digest`, `index_digest`, `clash_resolution` | digests 64-hex; resolution str |

Common: `iss` (non-empty str), `era` (0..MAX_ERA), `ts` (int ≥ 0),
`suite_id` (non-empty str), optional `habitat` (64-hex digest — the
`chain_context` binding). Statements are COSE_Sign1 (#6.18), Ed25519
(alg −8), signed over the exact embedded protected-header bytes.

Receipt verification (`verify_receipt`) recomputes everything (RFC 9942 §4.4:
recompute, never trust carried identifiers) and accepts two shapes: the RFC 9942
header-394 receipt (Ed25519) and the `draft-ietf-cose-merkle-tree-proofs` receipt
(VDS (395) in the protected header, proof (396/-1) in the unprotected header,
detached root authenticated by the signature; ES256 or Ed25519). The operator
pins `tree_size` (and `root_hash` on the RFC 9942 path); a proof whose carried
size or index differs is stale or misbound and refused. RFC 9162 §2.1.5's worked
example pins the Merkle machinery (proofs for d0/d3/d4/d6 of a 7-leaf tree).

## 10. Questions for the SCITT ecosystem (approach list)

1. **Wire interop**: does a reference implementation exist whose canonical
   CBOR encoding matches ours byte-for-byte for COSE_Sign1? (Our signing
   binds the exact embedded protected bytes; third-party TSes may re-encode.)
2. **Which TS accepts small, low-frequency statements** (erasure attestations,
   a handful per day) without a minimum registration rate?
3. **Receipt retention**: how long do TSes keep inclusion proofs verifiable,
   and is there a recommended archival format for `evidence/scitt/`?
4. **Key publication**: how do clients discover and pin the TS signing key
   (SCRAPI key endpoint, out-of-band pin, or both)?
5. **Joint statements**: is there a live example of multi-issuer COSE_Sign
   registration (the shape F-1's distinct-key quorum anticipates)?
6. **Time anchoring**: status of Bitcoin-anchored temporal proofs
   (draft-fassbender-scitt-time-anchor) — usable for grace-window disputes?

## 11. Live interop test against a reference TS (2026-12-08)

`vcon-dev/scittles` (a self-hostable SCRAPI TS) was stood up on the gate host
and a real `register()` call was exercised through `ScrapiTransport`, then the
returned receipt verified with `verify_receipt`. Three defects surfaced and
were fixed; the end-to-end path now verifies.

1. **scittles-side dependency pin.** Registration 400'd with
   `"Bytes cannot be decoded as COSE message"` because scittles resolved
   `cbor2>=5.6.0` to 6.3.0, which breaks pycose 1.1.0's decoder. Pinning
   `cbor2<6.0.0` in scittles' requirements (a scittles-side workaround, not
   our code) let registration succeed. Our COSE_Sign1 wire was valid
   throughout.
2. **Our receipt verifier was single-shape and Ed25519-only.** scittles issues
   the `draft-ietf-cose-merkle-tree-proofs` shape (single COSE_Sign1, VDS (395)
   in the protected header, proof (396/-1) in the unprotected header, detached
   Merkle root authenticated by the signature, ES256). `verify_receipt` now
   dispatches on the shape and accepts ES256 or Ed25519.
3. **A pre-existing RFC 9052 context bug.** The Sig_structure context was
   `"Signature"`; RFC 9052 §4.4 requires `"Signature1"` for COSE_Sign1, so
   every statement and receipt was signed over the wrong context (self-consistent
   but non-interoperable). Fixed; the receipt signature now verifies against the
   reference TS.

`verify_receipt` was confirmed against a real scittles receipt (ES256,
merkle-tree-proofs, tree of 5 entries): the recomputed root matched and the
signature verified. cbor2 6.x decodes maps as `frozendict`, so header access
uses `hasattr(..., "get")` rather than `isinstance(..., dict)`.

None of this changed a shred verdict: registration stays async attestation and
TS unavailability cannot fail an EXECUTE/REFUSE (see §5).

## 12. Live interop test against sebbi.pro (2026-12-08)

sebbi.pro is a public SCRAPI-11 Transparency Service (Justin Dobson,
sebbi.pro) confirmed live 2026-12-08. It issues MMR receipts
(draft-ietf-scitt-receipts-mmr-profile-01, VDS=3), signs them with
Ed25519, and accepts Ed25519-signed statements. Anonymous registration
is rate-limited at 30 per minute per IP; a bearer token raises that
to 600.

A registration and full offline MMR receipt verification was run from
VM2 (the gate host) against sebbi.pro:

- Statement submitted: `POST /entries`, `application/cose`, anonymous
- HTTP 201 with receipt in body (synchronous)
- Receipt: 156 bytes, VDS=3, alg=-8 (Ed25519), index 10443, path_len=0
- MMR peak recomputed from the inclusion path (empty: single peak,
  the leaf is the peak); TS signature verified offline against the key
  from `/.well-known/scitt-keys`
- `verify_receipt` returned True
- Pinned as `test_sebbi_pro_known_answer` in `tests/test_scitt_binding.py`

One open question for the TS operator: does sebbi.pro compute the
entry_digest as sha256 of the statement bytes as submitted (including
any non-empty unprotected map), or does it normalise by replacing the
unprotected map with `{}` first? The reference client uses an empty
unprotected map; Bubble statements that carry a KID would need the
normalised form to produce the same digest. The e2e test above used an
empty unprotected map and verified correctly.

sebbi.pro's registration policy requires the signing key to be included
in the CWT claims (protected header 15, claim 8) as a COSE_Key, or as
an x5chain (header 33). Bubble's `sign_statement` does not include CWT
claims; callers targeting sebbi.pro must build the statement protected
header to match the policy.

## Sources

- https://datatracker.ietf.org/doc/charter-ietf-scitt
- https://www.rfc-editor.org/info/rfc9943/ (RFC 9943, June 2026)
- https://datatracker.ietf.org/doc/draft-ietf-scitt-scrapi (SCRAPI-11)
- https://datatracker.ietf.org/wg/scitt (document states)
- https://datatracker.ietf.org/meeting/126/materials/minutes-126-scitt-00
- https://www.rfc-editor.org/rfc/rfc9942.txt (receipt wire format, §4.4)
- https://www.rfc-editor.org/rfc/rfc9162.txt (§2.1 MTH, inclusion proofs)
- https://www.rfc-editor.org/rfc/rfc9052.txt (COSE_Sign1, Sig_structure)
