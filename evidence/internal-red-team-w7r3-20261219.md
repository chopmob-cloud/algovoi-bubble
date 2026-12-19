# Internal adversarial review of Bubble v1.0.0 (w7r3 retest)

Date: 2026-12-19
Status: **internal adversarial review**, not a named independent third-party
audit, not a laboratory report, and not a certification.

Target: `algovoi_bubble-1.0.0-py3-none-any.whl`, 258901 bytes, sha256
`c083a3d48cfedd4afb11b97ad511a864a616ea3f3adfeb4e023cc72184f79cbc`
(the r7 in-place release; later r8/r9 changes are documentation-only and do
not alter runtime code).

## Rounds and findings

- First round (w7) found one high finding (F1): a crash between the pending
  journal fsync and the anchor replace left normal construction refusing a
  journal that had a valid recoverable prefix. Fixed by adding the explicit
  `PendingJournal.recover(...)` / `recover=True` recovery path with prefix
  verification.
- Second round (w7r2) confirmed F1 resolved and found one medium finding (F2):
  with the anchor file missing, `recover()` skipped the prefix check and
  re-anchored the current or truncated head. Fixed in commit
  `0799ffed1042c0ec3ddf88ee59ac2ca7f9eeaed9`: recovery refuses a missing
  anchor for any non-empty journal, and construction seeds an empty
  sequence-0 anchor for a new journal so a first-append crash still has a
  valid prefix.
- Third round (w7r3) result: **PASS, 0 findings**. F1 remained resolved and F2
  was resolved on the r7 wheel bytes.

## Scope of the retest

The retest reproduced both directions of the F1 and F2 fixes with child-
process crash probes and anchor-deletion/truncation matrices; ran the full
suite against the installed wheel (`1471 passed, 12 skipped, 150 subtests`
with `python-pkcs11`; `1470 passed, 13 skipped, 150 subtests` without the hsm
extra); ran the custody tests (`59 passed`); and re-ran the era-share-vault
(17/17) and era-action-policy (16/16) mutation batteries with byte-identical
source restore. Residuals R1-R3 and the hardening observation R4 below are
unchanged and disclosed.

## Disclosed residuals and observation

- **R1:** deleting both the journal and anchor (or truncating the journal to
  zero with the anchor deleted) reopens an empty sequence-0 journal.
- **R2:** rolling both files back to an old matching pair is accepted at the
  old sequence; this layer does not detect dual-file rollback and requires an
  external checkpoint.
- **R3:** non-IP loopback alias spellings (`127.1`, `2130706433`,
  `127.000.000.001`) are not folded by declared-topology canonicalisation.
- **R4 (hardening observation, not a finding):** replacing the anchor with the
  constant sequence-0 empty anchor over a 2- or 3-record journal is accepted
  by `recover()`; this requires writing the anchor file and is within the
  disclosed dual-file rollback capability.

## What this report does and does not establish

It establishes that an internal adversarial review ran three rounds, found
and closed two recovery bugs, and reproduced the results against the wheel
bytes. It does **not** establish independent third-party validation of the
composition, does not replace a named external security audit, and does not
prove production or payment-rail readiness. No hardware HSM, KMS or PKCS#11
hardware device was used in this review; no hardware custody claim is made.
