# SPDX-License-Identifier: Apache-2.0
"""canary.py — executable model of charter v0.2 S1 / E8 (proven erasure).

After a shred, the evaluator attempts to open ONE canary ciphertext per
destroyed era and records the refusal; the era's key file must be absent
from the store. Erasure is recorded, not asserted: a proof is valid only when
the open was attempted AND refused AND the key file is gone.

Sandbox reference model only; no live keys are handled here.
"""

from __future__ import annotations


class EraDestroyed(Exception):
    """The store refuses an open of a destroyed era."""


# The store signals a refusal with EraDestroyed, KeyError or
# FileNotFoundError in this model. The evaluator cannot tell a
# store-raised instance from an unrelated one of the same type, so a
# proof additionally requires the key file to be gone.
_REFUSAL_TYPES = (EraDestroyed, KeyError, FileNotFoundError)


def prove_erasure(*, era: int, open_canary, key_file_exists: bool) -> dict:
    """Attempt one canary open per destroyed era; record what happened.

    open_canary: zero-argument callable that returns plaintext bytes if the
    era is still openable, or raises. A proof is valid only when the open
    was refused (EraDestroyed/KeyError/FileNotFoundError, the refusal
    signals this model recognises) AND the key file is gone. A callable
    that raises any other exception, or a non-bool key_file_exists, fails
    closed: never a false proof.
    """
    if not callable(open_canary):
        raise TypeError(f"open_canary must be callable, got {type(open_canary).__name__}")
    if not isinstance(key_file_exists, bool):
        raise TypeError(f"key_file_exists must be a bool, got {type(key_file_exists).__name__}")
    if isinstance(era, bool) or not isinstance(era, int) or era < 0:
        raise ValueError(f"era must be a non-negative int, got {era!r}")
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
    if not callable(canary_for):
        raise TypeError(f"canary_for must be callable, got {type(canary_for).__name__}")
    if not callable(key_file_exists):
        raise TypeError(f"key_file_exists must be callable, got {type(key_file_exists).__name__}")
    if isinstance(destroyed_eras, (str, bytes, bytearray)):
        raise TypeError("destroyed_eras must be an iterable of eras, not a string")
    eras = list(destroyed_eras)
    for e in eras:
        if isinstance(e, bool) or not isinstance(e, int) or e < 0:
            raise ValueError(f"era must be a non-negative int, got {e!r}")
    if len(set(eras)) != len(eras):
        raise ValueError("destroyed_eras must not contain duplicate eras")
    records = [prove_erasure(era=e, open_canary=canary_for(e),
                             key_file_exists=key_file_exists(e))
               for e in sorted(eras)]
    return {"records": records,
            "all_proven": bool(records) and all(r["proof_valid"] for r in records)}