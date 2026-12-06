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


# Exceptions that count as a store refusal. Anything else (an unrelated
# bug, an I/O fault in the evaluator) is recorded as UNEXPECTED and does
# not prove erasure.
_REFUSAL_TYPES = (EraDestroyed, KeyError, FileNotFoundError)


def prove_erasure(*, era: int, open_canary, key_file_exists: bool) -> dict:
    """Attempt one canary open per destroyed era; record what happened.

    open_canary: zero-argument callable that returns plaintext bytes if the
    era is still openable, or raises. A proof is valid only when the open
    was refused by the store (EraDestroyed/KeyError/FileNotFoundError) AND
    the key file is gone. A callable that raises any other exception, or a
    non-bool key_file_exists, fails closed: never a false proof.
    """
    if not callable(open_canary):
        raise TypeError(f"open_canary must be callable, got {type(open_canary).__name__}")
    if not isinstance(key_file_exists, bool):
        raise TypeError(f"key_file_exists must be a bool, got {type(key_file_exists).__name__}")
    record = {"era": era, "open_attempt": None, "refusal_detail": None,
              "key_file_present": key_file_exists, "proof_valid": False}
    try:
        open_canary()
    except _REFUSAL_TYPES as exc:
        record["open_attempt"] = "REFUSED"
        record["refusal_detail"] = f"{type(exc).__name__}: {exc}"
    except Exception as exc:
        record["open_attempt"] = "UNEXPECTED"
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