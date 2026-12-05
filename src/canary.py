"""canary.py — executable model of charter v0.2 S1 / E8 (proven erasure).

After a shred, the evaluator attempts to open ONE canary ciphertext per
destroyed era and records the refusal; the era's key file must be absent
from the store. Erasure is proven, not asserted: a proof is valid only when
the open was attempted AND refused AND the key file is gone.

Sandbox reference model only; no live keys are handled here.
"""

from __future__ import annotations


class EraDestroyed(Exception):
    """The store refuses an open of a destroyed era."""


def prove_erasure(*, era: int, open_canary, key_file_exists: bool) -> dict:
    """Attempt one canary open per destroyed era; record what happened.

    open_canary: zero-argument callable that returns plaintext bytes if the
    era is still openable, or raises (EraDestroyed or otherwise) if not.
    """
    record = {"era": era, "open_attempt": None, "refusal_detail": None,
              "key_file_present": bool(key_file_exists), "proof_valid": False}
    try:
        open_canary()
    except Exception as exc:
        record["open_attempt"] = "REFUSED"
        record["refusal_detail"] = f"{type(exc).__name__}: {exc}"
    else:
        record["open_attempt"] = "EXPOSED"
    record["proof_valid"] = (record["open_attempt"] == "REFUSED"
                             and not record["key_file_present"])
    return record


def prove_all_destroyed_eras(*, destroyed_eras, canary_for, key_file_exists) -> dict:
    """One canary per destroyed era. Returns {records, all_proven}."""
    records = [prove_erasure(era=e, open_canary=canary_for(e),
                             key_file_exists=key_file_exists(e))
               for e in sorted(destroyed_eras)]
    return {"records": records,
            "all_proven": bool(records) and all(r["proof_valid"] for r in records)}