from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Tuple, List, Dict

import threat_model as T

# ----------------------------------------------------------------------
# Public constants
# ----------------------------------------------------------------------
SECTORS = {
    "education",
    "payments",
    "agent_marketplace",
    "compliance",
    "healthcare",
    "industrial",
    "research",
    "media",
}


# ----------------------------------------------------------------------
# Data model
# ----------------------------------------------------------------------
@dataclass(frozen=True)
class UseCase:
    id: str
    name: str
    sector: str
    actor: str
    asset: str
    standard_model_gap: str
    control_modules: Tuple[str, ...]
    prerequisites: Tuple[str, ...]
    failure_mode: str
    effort: str
    status: str


# ----------------------------------------------------------------------
# Helper – pick a known asset from the threat model
# ----------------------------------------------------------------------
# The threat model guarantees at least one asset; we pick the first one.
_default_asset = next(iter(T.ASSETS))


# ----------------------------------------------------------------------
# Catalogue of use cases (>= 12, every sector covered)
# ----------------------------------------------------------------------
CASES: List[UseCase] = [
    UseCase(
        id="UC1",
        name="Secure student record sharing",
        sector="education",
        actor="University",
        asset=_default_asset,
        standard_model_gap="single long‑lived key cannot enforce per‑semester revocation",
        control_modules=("bubble_header.py", "epoch_store.py"),
        prerequisites=("initialization",),
        failure_mode="compromise of the master key leaks all historic grades",
        effort="weeks",
        status="ready",
    ),
    UseCase(
        id="UC2",
        name="Time‑bounded tuition payment tokens",
        sector="payments",
        actor="Payment processor",
        asset=_default_asset,
        standard_model_gap="ordinary encryption lacks automatic expiry after the payment window",
        control_modules=("cadence.py", "shard_seal.py"),
        prerequisites=("initialization",),
        failure_mode="replay of an old token after the due date",
        effort="days",
        status="ready",
    ),
    UseCase(
        id="UC3",
        name="Agent marketplace escrow with revocable keys",
        sector="agent_marketplace",
        actor="Marketplace operator",
        asset=_default_asset,
        standard_model_gap="single key does not support selective revocation of a misbehaving agent",
        control_modules=("exposure.py", "overlap_probe.py"),
        prerequisites=("initialization",),
        failure_mode="misbehaving agent retains access to escrowed funds",
        effort="weeks",
        status="partial",
    ),
    UseCase(
        id="UC4",
        name="Regulatory compliance audit logs",
        sector="compliance",
        actor="Auditor",
        asset=_default_asset,
        standard_model_gap="static key cannot guarantee immutability of log entries over time",
        control_modules=("bubble_life.py", "epoch_store.py"),
        prerequisites=("initialization",),
        failure_mode="post‑audit tampering of log records",
        effort="months",
        status="research",
    ),
    UseCase(
        id="UC5",
        name="Patient record lifecycle management",
        sector="healthcare",
        actor="Hospital",
        asset=_default_asset,
        standard_model_gap="single key does not provide verifiable deletion without residual data",
        control_modules=("shard_seal.py", "bubble_header.py"),
        prerequisites=("initialization",),
        failure_mode="deleted records remain recoverable by an attacker",
        effort="weeks",
        status="ready",
    ),
    UseCase(
        id="UC6",
        name="Industrial IoT firmware update integrity",
        sector="industrial",
        actor="Factory operator",
        asset=_default_asset,
        standard_model_gap="long‑lived key cannot bind firmware to a specific deployment window",
        control_modules=("cadence.py", "exposure.py"),
        prerequisites=("initialization",),
        failure_mode="replay of an old firmware image after a security patch",
        effort="months",
        status="partial",
    ),
    UseCase(
        id="UC7",
        name="Research data sharing with forward secrecy",
        sector="research",
        actor="Research consortium",
        asset=_default_asset,
        standard_model_gap="single key lacks forward secrecy for sequential data releases",
        control_modules=("overlap_probe.py", "bubble_life.py"),
        prerequisites=("initialization",),
        failure_mode="compromise of the key reveals all previously shared datasets",
        effort="weeks",
        status="ready",
    ),
    UseCase(
        id="UC8",
        name="Media content licensing with time‑limited keys",
        sector="media",
        actor="Content distributor",
        asset=_default_asset,
        standard_model_gap="static encryption cannot enforce expiration of licensed media",
        control_modules=("epoch_store.py", "shard_seal.py"),
        prerequisites=("initialization",),
        failure_mode="expired content remains playable after license end",
        effort="days",
        status="partial",
    ),
    # Additional cases to reach the required count
    UseCase(
        id="UC9",
        name="Cross‑tenant replay protection for payment gateways",
        sector="payments",
        actor="Gateway provider",
        asset=_default_asset,
        standard_model_gap="single key permits cross‑tenant replay of transaction tokens",
        control_modules=("overlap_probe.py", "cadence.py"),
        prerequisites=("initialization",),
        failure_mode="one tenant can replay another's transaction token",
        effort="weeks",
        status="research",
    ),
    UseCase(
        id="UC10",
        name="Dynamic key rotation for educational platforms",
        sector="education",
        actor="Online learning platform",
        asset=_default_asset,
        standard_model_gap="static key cannot support per‑course key rotation",
        control_modules=("bubble_life.py", "exposure.py"),
        prerequisites=("initialization",),
        failure_mode="stale key allows access to retired course material",
        effort="months",
        status="partial",
    ),
    UseCase(
        id="UC11",
        name="Secure archival of industrial design documents",
        sector="industrial",
        actor="Design firm",
        asset=_default_asset,
        standard_model_gap="long‑lived key does not provide cryptographic erasure on deletion",
        control_modules=("bubble_header.py", "shard_seal.py"),
        prerequisites=("initialization",),
        failure_mode="deleted designs can be reconstructed from residual ciphertext",
        effort="months",
        status="research",
    ),
    UseCase(
        id="UC12",
        name="Media analytics data with selective revocation",
        sector="media",
        actor="Analytics provider",
        asset=_default_asset,
        standard_model_gap="single key cannot revoke access for a specific analyst without affecting others",
        control_modules=("exposure.py", "epoch_store.py"),
        prerequisites=("initialization",),
        failure_mode="former analyst retains access to historic analytics data",
        effort="weeks",
        status="ready",
    ),
]

# Export the list under the expected name
CASES = CASES


# ----------------------------------------------------------------------
# Public helper functions
# ----------------------------------------------------------------------
def coverage() -> Dict[str, object]:
    """
    Return a dictionary describing catalogue coverage.

    Example:
        {
            "sectors": {"education": 100, "payments": 100, ...},
            "cases": 12
        }
    """
    covered = {c.sector for c in CASES}
    sectors_pct = {sector: (100 if sector in covered else 0) for sector in SECTORS}
    return {"sectors": sectors_pct, "cases": len(CASES)}


def ready() -> List[str]:
    """
    Return a list of case identifiers whose status is "ready".
    """
    return [c.id for c in CASES if c.status == "ready"]
