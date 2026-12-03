import struct
from typing import Sequence

class LengthBudgetError(ValueError):
    """Raised when the encoded suite vector exceeds the allowed byte budget."""
    pass

def _validate_suite_name(name: str) -> None:
    """Validate a single suite name according to the module rules."""
    if not isinstance(name, str):
        raise ValueError("suite name must be a string")
    if name == "":
        raise ValueError("suite name must be non‑empty")
    if "," in name:
        raise ValueError("suite name must not contain commas")
    # Individual name size limit (65 535 bytes) – protects against pathological inputs.
    encoded = name.encode("utf-8")
    if len(encoded) > 65535:
        raise ValueError("suite name is too large (exceeds 65535 bytes)")

def encoded_suites(suites: Sequence[str]) -> bytes:
    """
    Encode a sequence of suite names into the wire format.

    The format is a 4‑byte big‑endian length prefix followed by the UTF‑8
    comma‑joined suite names. Validation is performed on each name.
    """
    # Validate without mutating the input sequence.
    for name in suites:
        _validate_suite_name(name)

    # Join and encode.
    raw = b",".join(name.encode("utf-8") for name in suites)
    length = len(raw)
    # struct.pack will raise if length does not fit in an unsigned 32‑bit int,
    # but we pre‑check the budget limit elsewhere.
    prefix = struct.pack(">I", length)
    return prefix + raw

def enforce(suites: Sequence[str], *, max_bytes: int) -> bytes:
    """
    Encode ``suites`` and ensure the resulting byte vector fits within ``max_bytes``.

    Raises:
        ValueError: if ``max_bytes`` is not a positive int (bool excluded),
                    or exceeds the 2**31‑1 limit.
        LengthBudgetError: if the encoded vector is larger than ``max_bytes``.
    """
    # Validate max_bytes argument.
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int):
        raise ValueError("max_bytes must be a positive integer (bool not allowed)")
    if max_bytes <= 0:
        raise ValueError("max_bytes must be a positive integer")
    if max_bytes > 2**31 - 1:
        raise ValueError("max_bytes exceeds the maximum encodable length (2**31 - 1)")

    encoded = encoded_suites(suites)
    size = len(encoded)
    if size <= max_bytes:
        return encoded
    raise LengthBudgetError(f"encoded suites size {size} exceeds budget {max_bytes}")
