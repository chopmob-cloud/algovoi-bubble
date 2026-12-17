# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import os
from typing import List, Dict, Any

import sats_seal as S


class LedgerKeyError(ValueError):
    """Raised when the ledger file cannot be read, is missing, or is empty.

    Verification failures and exceptions from a candidate verify call are reported as an
    unverified result so the caller can keep searching the remaining candidates.
    """
    pass


def _check_ledger(path: str) -> None:
    """Validate that the ledger file exists, is readable and not empty."""
    if not os.path.isfile(path):
        raise LedgerKeyError(f"ledger not found: {path}")
    try:
        size = os.path.getsize(path)
    except OSError as exc:
        raise LedgerKeyError(f"cannot access ledger {path}: {exc}") from exc
    if size == 0:
        raise LedgerKeyError(f"ledger is empty: {path}")
    try:
        with open(path, "rb") as fh:
            if not fh.read(1):
                raise LedgerKeyError(f"ledger is empty: {path}")
    except OSError as exc:
        raise LedgerKeyError(f"cannot read ledger {path}: {exc}") from exc


def resolve(ledger_path: str, candidates: List[str]) -> Dict[str, Any]:
    """
    Resolve which public key (if any) verifies the whole ledger.

    Returns a dict with keys:
        - "anchor": path to the verifying public key or None
        - "verified": bool indicating success
        - "tried": list of candidate paths that were attempted (in order)
        - "reason": human‑readable explanation
    """
    # Validate ledger first – any problem is a hard error.
    _check_ledger(ledger_path)

    tried: List[str] = []

    if not candidates:
        return {
            "anchor": None,
            "verified": False,
            "tried": tried,
            "reason": "no candidates were given",
        }

    for cand in candidates:
        tried.append(cand)
        try:
            pub = S.load_pub(cand)
        except Exception as exc:
            # Loading a key that cannot be read is treated as a candidate failure,
            # not a ledger error – continue to the next candidate.
            continue

        try:
            result = S.verify(ledger_path, pub)
        except Exception:
            # A candidate that cannot complete verification is a candidate failure: keep searching
            # the remaining keys. Structural ledger errors are reported by the caller as findings.
            continue

        if isinstance(result, dict) and result.get("ok"):
            return {
                "anchor": cand,
                "verified": True,
                "tried": tried,
                "reason": f"verified under {os.path.basename(cand)}",
            }

    # No candidate succeeded.
    return {
        "anchor": None,
        "verified": False,
        "tried": tried,
        "reason": "no candidate key verifies this ledger",
    }


def describe(ledger_path: str, candidates: List[str]) -> str:
    """
    Produce a one‑line description of the verification result.

    Example output:
        "verified under key.pub.pem (candidate 2 of 3)"
        "not verified: no candidates were given"
    """
    result = resolve(ledger_path, candidates)

    if result["verified"]:
        # The successful candidate is the last entry appended to tried; using its position
        # (rather than a first-match search) stays correct when a path occurs more than once.
        idx = len(result["tried"])
        base = os.path.basename(result["anchor"])
        if idx is not None and len(candidates) > 1:
            return f"verified under {base} (candidate {idx} of {len(candidates)})"
        return f"verified under {base}"
    else:
        return f"not verified: {result['reason']}"
