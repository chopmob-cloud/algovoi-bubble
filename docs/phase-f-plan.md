# Phase F — custody, attribution, recovery

The framing this plan is built on, in the owner's words: **a bubble is a free mass floating in the
breeze — not bound by mathematics, not bound by the standard model, only bound to those who have the
key.**

What follows from it:

- The reduction proofs end at the key boundary. To someone holding the key, a signature is theirs.
- A bubble does not bind content to truth. It binds content to *one key holder's decision to assert it*.
- The mathematics buys exactly two things, and they are worth naming precisely: a non-holder cannot
  alter a bubble and have a holder accept it, and the fact of a holder's assertion cannot be stolen or
  repudiated. That is **attribution and integrity of custody**, not security.
- `verify` therefore means "intact and attributable". Never "true", never "safe".

Anything that tries to bind what cannot be bound is cancelled: threshold-signing the root, proving
resistance to a key holder, hardening against a captured key. Those are not deferred — they are dropped.

## Work packages

| id | package | why it survives the reframing | owner | gate |
|---|---|---|---|---|
| **F1** | **Custody** (`sats_custody.py`) | custody is the only binding there is, so it is the only thing worth engineering | .239 lane | `test_custody.py` |
| **F2** | **Attribution manifest** | a future holder must read *who asserted this, when, under which root* — not to defeat forgery, to read a decision correctly a year later | .239 lane | `test_attribution.py` |
| **F3** | **Recovery drill** | if key holders are the only tether, losing them loses the bubble; the 3-of-5 story has never been executed on a wiped machine | .239 lane | `test_drill.py` |
| **F4** | **Claim table** | states the above so the docs stop overclaiming | orchestrator | the document + one runnable command per row |
| **F5** | **Pin the build** | without it, an upgrade on 8020 changes what signs and nobody knows | .239 lane | `test_kat.py` + `requirements.txt` |
| **F6** | **Version control** | 10 k LOC, no history, no rollback | orchestrator | first commit, secrets excluded |

## F1 — `sats_custody.py` (the load-bearing wall)

```
class CustodyError(ValueError)
CUSTODY_MODE = 0o600

def check_mode(mode: int) -> None
    # refuse if any group/other bit is set (mode & 0o077)
    # refuse if owner-read is missing (not mode & 0o400)
    # refuse if any execute bit is set (mode & 0o111)
    # 0o600 and 0o400 pass; 0o644, 0o640, 0o604, 0o700, 0o000 fail

def check_key_location(key_path: str, work_tree: str) -> str
    # realpath both; refuse when the key resolves inside the tree (or the tree is a prefix of it)
    # returns the resolved path

def check_key_custody(key_path, work_tree, platform=os.name) -> dict
    # {"ok": True, "path": ..., "mode_enforced": bool, "mode": "0o600"|None, "warnings": [...]}
    # location is always enforced
    # mode is enforced on POSIX; on Windows st_mode cannot see NTFS ACLs, so the check is
    # reported as not enforced and no claim may say otherwise

def scan_for_key_material(root: str) -> dict
    # {"ok": bool, "hits": [relative paths containing a PEM private key block]}

def load_signing_key(key_path, work_tree, platform=os.name)
    # custody checks, then load the private key; refuses before reading on any violation
```

The gate must prove both directions: `0o600` accepted, `0o644` refused, in-tree path refused, outside
path accepted, a symlink into the tree refused, archive scan clean on a real bubble and non-empty on a
planted key, and **no private key material in any shipped or archived file**.

## F2 — attribution, not proof

Manifest gains, and `verify_bubble` reports:

- `issued_at` (RFC 3339 UTC), `epoch` (monotonic integer), `algo` ("ML-DSA-87"),
- `signer` (sha256 of the operator public key), `root_sha256` (or `null` when unbound),
- `k`/`n` when the bubble came from a constellation.

`check_epoch(prev: int|None, cur: int)` refuses a replayed or retro-dated bubble. `describe(bubble)`
returns one sentence: *"asserted by operator-key <sha8> at <issued_at> under root <sha8>"*. A bubble that
cannot produce that sentence is not a bubble; it is a document.

## F3 — the drill

`drill.py`, bounded under 60 s, no network:

1. seal a small three-stage ledger, assemble a bubble;
2. split the operator key 3-of-5 across five directories;
3. **delete** the private key and the whole working tree copy;
4. reconstruct from three shards in a clean directory;
5. `verify_all` on the bubble with the reconstructed key → PASS;
6. reconstruct from two shards → refused;
7. tamper with one block, re-verify → FAIL with a named reason.

That is the equivalent of a proof in this model: it demonstrates the only property claimed, that the
bubble returns to whoever holds enough shards and to nobody else.

## F4 — the claim table

One page, first paragraph in the owner's own framing, then rows: *what we claim / what we do not claim /
what a capture does / who can bind a bubble*, each with a command that demonstrates it. The advisory and
`phase-e-plan.md` get their "harder to forge" language replaced with attribution language.

## F5 — pin and prove the primitives

`requirements.txt` pinning `cryptography==50.0.1` with a wheel hash, verified on install; `sats_kat.py`
with known-answer vectors for SHA-256, SHA-512 and HKDF-SHA256, plus one pinned (public key, message,
signature) triplet that must verify — which catches a silent library change on any host.

## F6 — version control

`git init` in `dot239`, `.gitignore` covering `cache/`, `work/`, `results/`, `sats/keys/`, `*.priv.pem`,
and any PEM private block; first commit is the current tree minus those. No key material in history,
ever.

## Sequencing

F1 → F2 → F3 → F5, one deliverable at a time (a queued item starts only after the previous one passes).
F4 and F6 are orchestrator work and run alongside. Validation on each pass: full suite on this host,
then deploy to 8020 and 8021 and re-run there, then `verify_all` on the real archive.

## What is deliberately not built

Threshold root signing, hostile-key resistance, proof-of-security language, and any further gate on code
that has no consumer. The archive's value is admissibility — what was asserted, by whom, when — and that
is the only thing F1–F4 are for.
