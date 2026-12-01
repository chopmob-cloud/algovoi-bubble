# Bubbles: seals that merge and compound

**Status:** `bubble.py` delivered by .239 (gpt-oss:120b), reviewed and repaired here, 9/9 gate tests
green locally and on 8020/8021; 48/48 across the full suite on both workers.

## The model

A bubble is one device's complete, self-verifying seal: its own keypair, its own signed ledger, its
own gate logs and its own artifacts. It verifies alone, with nothing but its public key.

Bubbles merge. A merged bubble records, for each child, the path to its ledger, that ledger's
SHA-256, the child's key fingerprint, leaf count and hosts — and signs that manifest with a new key.
Verification walks the children on disk and re-verifies each one, so the merged object is a *view*
over living evidence, not a copy of it.

Strength is `reproductions × distinct hosts × leaves`, with `keys` the sorted set of leaf
fingerprints plus the merger's. A merge is strictly stronger than any child on both counters.
Nesting is associative: `(A+B)+C` and `A+B+C` report identical leaves, hosts, reproductions and
score.

Threshold `k` (default 2) is the whole point: the merged bubble is valid only while at least `k`
children still verify. Capture of fewer than `k` degrades it; capture of `k` ends it.

## Live evidence — merged on 8021, children built on 8020 and 8021

    8020: test_bubble.make_bubble('/opt/sats/bb-8020', ('8020','8021','cg66'))   -> 279,488 B ledger
    8021: test_bubble.make_bubble('/opt/sats/bb-8021', ('8021','8020','cg66'))   -> 279,488 B ledger
    8021: bubble.merge([bb-8020, bb-8021, bb-cg66], merge.key, merged3, threshold=2)

    MERGE3     ok=True  verified=3  leaves=3  threshold=2  hosts=8020,8021,cg66
    STRENGTH   score=567  repros=63  keys=4
    CAPTURE-1  ok=True  verified=2      # one device lost: still stands
    CAPTURE-2  ok=False verified=1      # below k: the merge falls

## What capture does and does not buy

The strong claim is stated and not softened: whoever holds a bubble holds its key, and a stolen key
signs perfectly — no protocol check can tell the thief from the owner. The design does not pretend
otherwise. It bounds the loss (one leaf, one future, never the past), makes it visible (a child that
stops verifying is a recorded fact), and requires `k` independent captures before the merged claim
fails.

## Invariants the gate enforces

- children are verified before they are accepted, with ≥2 independent reproductions each;
- a child's blocks are never copied or re-encoded (that breaks every signature — the gate proves it);
- `merge` refuses fewer children than the threshold, and refuses a child with no reproductions;
- tampering with any leaf transcript breaks the merge;
- a merged bubble survives being moved, but only while its children travel with it.

## Packaging note

A bubble is a **bundle**, not a file: `ledger.jsonl`, `key.pub.pem`, `logs/`, and the stage
artifacts (`*.bin`). Shipping the ledger alone moves a claim without its evidence and fails
verification — observed directly during the 8020→8021 transfer, before the bundle was packaged
whole.

## Custody layer — `shards.py` (T20)

The root bubble holds the public key and the shard commitments. It holds no secret, so capturing it
buys nothing. The private key is never stored: it is split k-of-n over GF(2^8) (Shamir, byte-wise,
AES polynomial 0x11b), and each shard lives in its own hardened bubble with its own commitment.

Live on both workers (`custody_demo.py`, /opt/sats):

    SPLIT n=5 k=3 secret=128B shard=129B
    REBUILD from (0,1,2) -> key matches, signature verifies
    REBUILD from (0,3,4) -> key matches, signature verifies
    REBUILD from (2,3,4) -> key matches, signature verifies
    TWO-SHARDS refused: need at least 3 shards to reconstruct, got 2
    TAMPER caught: True

**Residual risk, stated not hidden:** combining k shards puts the whole key in one process's memory
for the signing window. Removing that requires threshold *signing*, for which ML-DSA has no
standardised scheme (FROST covers Ed25519, RFC 9591). Until then the window is the exposure, and it
should be short, isolated, and audited.

**Shard hardening checklist:** separate device per shard, distinct operator, shard never leaves its
device except inside the reconstruction window, rotation on any suspected contact, and `n`/`k` set
from the number of *devices*, not the number of files.

