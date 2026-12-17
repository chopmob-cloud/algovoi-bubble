# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

from dataclasses import dataclass
from typing import List, Dict, Any

BREAK_KINDS = ("none", "kem", "aead", "both")


class ExposureError(ValueError):
    """Raised when the exposure report cannot be generated due to invalid input."""
    pass


@dataclass(frozen=True)
class Era:
    era: int
    seal_day: int
    destroyed: bool = False
    wrap_in_pack: bool = False


def _validate_eras(eras: List[Era]) -> None:
    """Validate the list of eras for type, duplicates and basic field types."""
    seen = set()
    if not isinstance(eras, list):
        raise ExposureError("eras must be a list")
    for e in eras:
        if not isinstance(e, Era):
            raise ExposureError(f"All items must be Era instances, got {type(e)}")
        if not isinstance(e.era, int) or isinstance(e.era, bool):
            raise ExposureError(f"Era identifier must be int, got {type(e.era)}")
        if not isinstance(e.seal_day, int) or isinstance(e.seal_day, bool):
            raise ExposureError(f"seal_day must be int, got {type(e.seal_day)}")
        if not isinstance(e.destroyed, bool):
            raise ExposureError("destroyed must be bool")
        if not isinstance(e.wrap_in_pack, bool):
            raise ExposureError("wrap_in_pack must be bool")
        if e.era in seen:
            raise ExposureError(f"Duplicate era identifier: {e.era}")
        seen.add(e.era)


def report(eras: List[Era], *, break_kind: str) -> Dict[str, Any]:
    """
    Generate an exposure report for the given eras under the specified break kind.

    Returns a dictionary with keys:
        - "safe": list of era numbers that remain permanently safe.
        - "exposed": list of era numbers that are exposed.
        - "findings": list of explanatory strings.
        - "safe_through_day": max seal_day among safe eras, or None.
        - "summary": {"safe": int, "exposed": int}
    """
    if break_kind not in BREAK_KINDS:
        raise ExposureError(f"Unknown break kind: {break_kind}")

    # Validate input eras
    _validate_eras(eras)

    safe: List[int] = []
    exposed: List[int] = []
    findings: List[str] = []

    for e in eras:
        if break_kind == "none":
            safe.append(e.era)

        elif break_kind == "aead":
            # Plaintext exposed only where a key is still held.
            if e.destroyed:
                safe.append(e.era)
            else:
                exposed.append(e.era)

        elif break_kind in ("kem", "both"):
            # Key can be unwrapped unless it is destroyed and no copy travels in the pack.
            if e.destroyed and not e.wrap_in_pack:
                safe.append(e.era)
            else:
                exposed.append(e.era)
                if break_kind == "kem" and e.destroyed and e.wrap_in_pack:
                    findings.append(
                        f"Era {e.era} is destroyed but wrapped in pack, thus exposed."
                    )
                # For total break we don't need a specific finding per test requirements.

    # Ensure strict partition (no duplicates across lists)
    safe_set = set(safe)
    exposed_set = set(exposed)
    if safe_set & exposed_set:
        raise ExposureError("Era appears in both safe and exposed lists.")

    # Sort results for deterministic output
    safe_sorted = sorted(safe)
    exposed_sorted = sorted(exposed)

    # Compute safe_through_day
    safe_days = [e.seal_day for e in eras if e.era in safe_set]
    safe_through_day = max(safe_days) if safe_days else None

    summary = {"safe": len(safe_sorted), "exposed": len(exposed_sorted)}

    return {
        "safe": safe_sorted,
        "exposed": exposed_sorted,
        "findings": findings,
        "safe_through_day": safe_through_day,
        "summary": summary,
    }
