# Video on-screen text — What is Bubble?

Extracted from `script.py` by AST on 2026-12-04 (literals and f-strings; runtime-composed text is not covered).
This is the complete reviewable surrogate for the pixels in `media/what-is-bubble.mp4`.

## S1_Title (line 38)

- L41: What is Bubble?
- L43: Self-verifying seals that merge, compound,
and can be permanently destroyed.
- L46: No new hardness assumption.
- L48: What is Bubble?

## S2_OneKey (line 58)

- L61: The usual shape
- L62: one key
- L65: seal 
- L65: seal {i}
- L70: One key protects every seal.
- L76: One key. One blast radius.
- L79: If the key leaks, everything it protected leaks with it.
- L83: key leaks

## S3_Eras (line 90)

- L93: Risk per era, not per key
- L102: era 
- L102: era {i}
- L104: key 
- L104: key {i}
- L107: Each era has its own key.
- L111: seal
- L116: Shred one era. Only its own seals die.
- L119: Shredding era 2 destroys its seals. Later eras are untouched.
- L123: unreadable
- L131: still valid

## S4_Bundle (line 138)

- L141: A bubble is a bundle, not a file
- L144: artefacts
- L144: key.pub.pem
- L144: ledger.jsonl
- L144: logs/
- L153: one bubble
- L155: A bubble is one device's complete seal.
- L160: public key
- L162: verifies alone
- L164: It verifies alone, with nothing but its public key.
- L168: era alive
- L168: ledger intact
- L168: signature valid
- L177: No server. No counterparty. No shared secret needed to check it.

## S5_Threshold (line 183)

- L186: Sharing: n shards, k required
- L190: shard 
- L190: shard {i}
- L193: Split into five shards. Three are required.
- L195: n = 5    k = 3
- L201: 3 shards  ->  opens
- L211: 2 shards  ->  refused
- L213: Two shards are refused.
- L215: This protects a copied shard set. The passphrase still matters.

## S6_Death (line 221)

- L224: Permanent death
- L226: sealed payload
- L227: era key
- L233: Shred the era key.
- L234: shred
- L241: no recovery path
- L243: The payload is unreadable without the era key. There is no recovery path.
- L245: Destruction is a property, not a promise to delete a file.

## S7_Primitives (line 251)

- L254: No new mathematics
- L256: AES-256-GCM
- L256: HKDF ratchet
- L256: ML-KEM-1024
- L257: ML-DSA-87
- L257: Shamir split
- L257: X448
- L267: Every primitive is already standard and already deployed.
- L271: What Bubble adds is a composition law
and a policy interface.
- L275: TLS 1.3, MLS and Signal's double ratchet are compositions too.

## S8_Evidence (line 281)

> **Superseded caption, transcript left verbatim.** The rendered video states
> `1066 / 1066` and `zero excluded`. That figure came from a tally which counted a
> skipped test as a pass; the correct reading of the same committed log is
> **1065 / 1066, 1 skipped**. The lines below are a transcript of what the video
> actually says and are deliberately not rewritten. The video has not been
> re-rendered. `README.md` and `docs/SECURITY-VALIDATION.md` carry the corrected
> figure, and where they differ from the video, the documents are right.

- L284: Measured, not asserted
- L286: 1066 / 1066
- L286: tests, twice, zero excluded
- L287: 32 / 32
- L287: attacks blocked
- L288: 6 / 6
- L288: honest positive controls
- L289: 4 / 4
- L289: mutation controls prove teeth
- L299: The numbers come from committed evidence files.
- L303: A timing flake was measured, root-caused and fixed;
the 5% bound is unchanged.
- L307: Every figure is read from a committed artefact, not transcribed.

## S9_Close (line 313)

- L316: A composition of standard primitives
with per-era risk and provable destruction.
- L318: Not a new cipher. Not a guarantee.
Not a claim of unbreakability.
- L322: algovoi-bubble
- L324: What Bubble is, and what it is not.

