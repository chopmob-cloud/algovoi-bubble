# SPDX-License-Identifier: Apache-2.0
"""exposure_report.py — executable model of charter v0.2 S2 / E5.

An exposure report is REGENERATED, never typed: its numbers are derived
from the era/destroyed inputs by this module, and every report carries
computed_at_chain_head (height + tail hash) and the destroyed-era set it
observed. A consumer MUST refuse a report whose chain head is not current,
and a destroy invalidates all prior reports by construction.

Sandbox reference model only; no live exposure numbers are produced here.
"""

from __future__ import annotations


class StaleReport(Exception):
    """Raised when a consumer is handed a report that is not current."""


class TamperedReport(Exception):
    """Raised when a report's numbers do not match its own inputs."""


class UnknownBreakKind(Exception):
    """Raised for a break kind this model does not know."""

BREAK_KINDS = {"total", "kem", "aead", "unknown"}


def regenerate(*, eras: set, destroyed: set, break_kind: str) -> dict:
    """Compute the exposure numbers from inputs ONLY. There is no parameter
    through which a typed number can enter."""
    if break_kind not in BREAK_KINDS:
        raise UnknownBreakKind(f"break_kind {break_kind!r} is not known")
    eras = set(eras)
    destroyed = set(destroyed)
    # Owner ruling 2026-12-08 (F-3): destroyed eras are never counted as
    # exposed, whatever the break kind — the data is gone. 'total' used to
    # include them; that inconsistency is closed here.
    exposed = sorted(eras - destroyed)
    return {
        "eras": sorted(eras),
        "destroyed": sorted(destroyed),
        "break_kind": break_kind,
        "exposed_eras": exposed,
        "exposed_count": len(exposed),
        "truly_destroyed_count": len(destroyed & eras),
    }


def make_report(*, eras: set, destroyed: set, break_kind: str,
                chain_head: dict) -> dict:
    """A report is regenerate() plus the freshness binding."""
    if not isinstance(chain_head, dict) or "height" not in chain_head \
            or "tail_hash" not in chain_head:
        raise ValueError("chain_head must carry height and tail_hash")
    r = regenerate(eras=eras, destroyed=destroyed, break_kind=break_kind)
    r["computed_at_chain_head"] = {"height": chain_head["height"],
                                   "tail_hash": chain_head["tail_hash"]}
    r["observed_destroyed"] = sorted(destroyed)
    return r


def validate(report: dict) -> dict:
    """Recompute the numbers from the report's own inputs and compare.
    A typed or tampered number fails here."""
    recomputed = regenerate(eras=set(report["eras"]),
                            destroyed=set(report["destroyed"]),
                            break_kind=report["break_kind"])
    for k, v in recomputed.items():
        if report.get(k) != v:
            raise TamperedReport(
                f"field {k!r} does not match recomputation "
                f"(report {report.get(k)!r} != computed {v!r})")
    return report


def consume(report: dict, *, current_chain_head: dict,
            current_destroyed: set | None = None) -> dict:
    """Consumer side: refuse stale reports. A destroy moves the chain head,
    so every prior report becomes stale by construction."""
    validate(report)
    head = report.get("computed_at_chain_head")
    if head != {"height": current_chain_head["height"],
                "tail_hash": current_chain_head["tail_hash"]}:
        raise StaleReport(
            f"report computed at {head} but chain head is "
            f"{current_chain_head['height']}/{current_chain_head['tail_hash']}")
    if current_destroyed is not None:
        if set(report.get("observed_destroyed", [])) != set(current_destroyed):
            raise StaleReport(
                "report's observed destroyed-set differs from current")
    return report