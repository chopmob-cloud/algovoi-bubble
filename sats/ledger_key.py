"""Resolve which operator key sealed a ledger, from the custody chain.

A ledger records no key identifier: each block carries a signature and nothing
that says whose. That is fine while one key exists, and it is the defect that
appeared the moment the operator key was rotated - the shipped ledger was sealed
at 01:14Z under the epoch-1 key, the key was rotated at 17:49Z, and verifying
that ledger against the live key reports twenty-one forged signatures. Nothing
in the bundle was wrong except the reader's choice of key, and nothing in the
bundle told the reader which key to choose.

This module answers that question from the artefacts: it reads the candidate
keys out of the custody chain, measures how many blocks each one verifies, and
returns the epoch that sealed the ledger. It refuses when no chain key verifies
anything, naming every fingerprint it tried, so a missing key is reported as a
missing key rather than as tampering.

Resolution is a measurement, not a policy. It says which key signed the ledger
even when the ledger fails verification for another reason - an unreadable
transcript, an empty gate log - because "this evidence was sealed by epoch 1 and
still fails on transcript hashes" is two facts, and collapsing them into one
failure is how the original defect stayed invisible.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

import key_rotation as KR
import sats_seal as L

__all__ = ["LedgerKeyError", "Candidate", "Resolution", "candidates", "resolve"]


class LedgerKeyError(ValueError):
    """Raised when no key in the custody chain verifies the ledger."""


@dataclass(frozen=True)
class Candidate:
    """One operator public key found in the custody chain."""

    epoch: int
    fingerprint: str
    path: str


@dataclass(frozen=True)
class Resolution:
    """Which key sealed a ledger, and how the ledger then verifies under it."""

    epoch: int
    fingerprint: str
    pub_path: str
    signatures_verified: int
    blocks_total: int
    ok: bool
    reasons: Tuple[str, ...]

    def describe(self) -> str:
        state = "PASS" if self.ok else "FAIL"
        return (
            f"sealed by custody-chain epoch {self.epoch} "
            f"(fingerprint {self.fingerprint[:16]}): "
            f"{self.signatures_verified}/{self.blocks_total} block signatures verify; "
            f"ledger {state}"
        )


_VERSION_RE = re.compile(r"^v(\d+)$")


def _version_dirs(chain_dir: str) -> List[Tuple[int, str]]:
    """Return (epoch, path) for every vN directory in *chain_dir*, oldest first."""
    found: List[Tuple[int, str]] = []
    for name in os.listdir(chain_dir):
        m = _VERSION_RE.match(name)
        if not m:
            continue
        path = os.path.join(chain_dir, name)
        if os.path.isdir(path):
            found.append((int(m.group(1)), path))
    found.sort(key=lambda item: item[0])
    return found


def candidates(chain_dir: str) -> List[Candidate]:
    """
    Return every distinct operator public key the custody chain publishes, newest first.

    Each version directory may carry `operator.pub.pem` (the key that signed that
    version) and `operator.prev.pub.pem` (the key it replaced). Both are candidates:
    the current key seals new ledgers, and the previous key is what an older ledger
    needs. A key's epoch comes from the version that signed with it, never from the
    directory the copy happens to sit in - `v2/operator.prev.pub.pem` is epoch 1,
    and reporting it as epoch 2 is how a resolved ledger ends up attributed to the
    wrong signing epoch. Fingerprints are DER, so the same key stored with CRLF and
    with LF - which is what Windows and POSIX hosts produce - counts once.
    """
    if not os.path.isdir(chain_dir):
        raise LedgerKeyError(f"custody chain directory not found: {chain_dir}")

    versions = _version_dirs(chain_dir)

    # Authoritative epoch per key: the version directory that signed with it.
    signed_epoch: Dict[str, int] = {}
    for epoch, vdir in versions:
        path = os.path.join(vdir, "operator.pub.pem")
        if os.path.isfile(path):
            signed_epoch[KR._fingerprint_pub(path)] = epoch

    seen: Dict[str, Candidate] = {}
    for epoch, vdir in reversed(versions):
        for name in ("operator.pub.pem", "operator.prev.pub.pem"):
            path = os.path.join(vdir, name)
            if not os.path.isfile(path):
                continue
            try:
                fingerprint = KR._fingerprint_pub(path)
            except Exception as exc:
                raise LedgerKeyError(f"unreadable public key {path}: {exc}") from exc
            if fingerprint in seen:
                continue
            key_epoch = signed_epoch.get(fingerprint)
            if key_epoch is None:
                # A replaced key with no version of its own left in the chain: the
                # version it was replaced in is one past its own epoch.
                key_epoch = max(1, epoch - 1) if name == "operator.prev.pub.pem" else epoch
            seen[fingerprint] = Candidate(epoch=key_epoch, fingerprint=fingerprint, path=path)

    if not seen:
        raise LedgerKeyError(f"custody chain has no operator public key under: {chain_dir}")
    return sorted(seen.values(), key=lambda c: (-c.epoch, c.path))


def resolve(
    ledger_path: str,
    chain_dir: str,
    *,
    tau: float = 0.05,
    require_reproductions: bool = False,
    min_reproductions: int = 1,
) -> Resolution:
    """
    Work out which custody-chain key sealed *ledger_path*, then verify under it.

    The epoch with the most verified block signatures wins; ties go to the newest
    epoch. A chain key that verifies nothing is not the signer, and when every
    candidate verifies nothing the ledger is either from another estate or its key
    was never published - both of which are refusal, not a verdict about the evidence.
    """
    if not os.path.isfile(ledger_path):
        raise LedgerKeyError(f"ledger not found: {ledger_path}")

    best: Optional[Tuple[int, Candidate]] = None
    tried: List[str] = []
    for cand in candidates(chain_dir):
        pub = L.load_pub(cand.path)
        verified, total = L.count_signed_blocks(ledger_path, pub)
        tried.append(f"epoch {cand.epoch} {cand.fingerprint[:16]} ({verified}/{total})")
        if verified and (best is None or verified > best[0]):
            best = (verified, cand)

    if best is None:
        raise LedgerKeyError(
            "no custody-chain key verifies any block of "
            f"{ledger_path}; tried: " + ", ".join(tried)
        )

    verified, cand = best
    pub = L.load_pub(cand.path)
    result = L.verify(
        ledger_path,
        pub,
        tau=tau,
        require_reproductions=require_reproductions,
        min_reproductions=min_reproductions,
    )
    _unused, total = L.count_signed_blocks(ledger_path, pub)
    return Resolution(
        epoch=cand.epoch,
        fingerprint=cand.fingerprint,
        pub_path=cand.path,
        signatures_verified=verified,
        blocks_total=total,
        ok=bool(result.get("ok")),
        reasons=tuple(result.get("reasons", ())),
    )
