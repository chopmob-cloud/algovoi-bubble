# SPDX-License-Identifier: Apache-2.0
"""destroy_order.py — executable model of charter v0.2 S6 / E2.

A destroy has no inverse and a fixed order: the retained store is emptied
FIRST, the envelope SECOND, each step emitting a logged receipt (an unkeyed
integrity digest; origin binding belongs to the Stage 4 wiring).
A destroy interrupted between the two steps is reported INCOMPLETE, not
successful — a crash must not leave a recoverable copy behind, and a resume
must not redo completed steps.

Sandbox reference model only; live destruction is Stage 4, outside the v1.0.0 scope and left to adopters under their own governance.
"""

from __future__ import annotations

import base64
import hashlib
import json
from datetime import datetime, timezone

STEP_STORE = "retained_store"
STEP_ENVELOPE = "envelope"


class Store:
    """Minimal retained-era store: era -> sealed key bytes."""

    def __init__(self):
        self._eras: dict[int, bytes] = {}
        self.log: list = []

    def seal(self, era: int, key: bytes):
        self._eras[era] = key

    def has(self, era: int) -> bool:
        return era in self._eras

    def destroy(self, era: int):
        if era not in self._eras:
            raise KeyError(f"era {era} not in store")
        del self._eras[era]
        self.log.append(("destroy", era, _now()))

    def restore(self, era: int, key: bytes):  # pragma: no cover - trap
        raise PermissionError("no restore path exists (I8: destroy is irreversible)")


class Envelope:
    """Minimal envelope: era -> ciphertext blob."""

    def __init__(self):
        self._blobs: dict[int, bytes] = {}
        self.log: list = []

    def seal(self, era: int, blob: bytes):
        self._blobs[era] = blob

    def has(self, era: int) -> bool:
        return era in self._blobs

    def open(self, era: int) -> bytes:
        if era not in self._blobs:
            raise KeyError(f"era {era} destroyed")
        return self._blobs[era]

    def destroy(self, era: int):
        if era not in self._blobs:
            raise KeyError(f"era {era} not in envelope")
        del self._blobs[era]
        self.log.append(("destroy", era, _now()))


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def receipt(step: str, era: int, outcome: str, detail: str = "") -> dict:
    body = {"step": step, "era": era, "outcome": outcome,
            "detail": detail, "at": _now()}
    body["receipt_id"] = hashlib.sha256(
        json.dumps(body, sort_keys=True).encode()).hexdigest()[:16]
    return body


def plan_destroy(era: int) -> list:
    """The fixed order. Store first, envelope second. Never the reverse."""
    return [STEP_STORE, STEP_ENVELOPE]


def execute_destroy(store: Store, envelope: Envelope, era: int,
                    runner=None, receipts: list | None = None) -> dict:
    """Run a destroy in order. Returns {status, receipts, completed_steps}.

    status: COMPLETE | INCOMPLETE. INCOMPLETE means the destroy stopped
    between steps (an exception was raised by a step); the caller must
    report it as such, never as success. Resuming calls execute_destroy
    again; already-destroyed steps are skipped, not redone.
    """
    receipts = receipts if receipts is not None else []
    completed: list = []
    for step in plan_destroy(era):
        try:
            if step == STEP_STORE:
                if store.has(era):
                    store.destroy(era)
                    outcome = "destroyed"
                else:
                    outcome = "already_gone"
            else:
                if envelope.has(era):
                    envelope.destroy(era)
                    outcome = "destroyed"
                else:
                    outcome = "already_gone"
            r = receipt(step, era, outcome)
            receipts.append(r)
            completed.append(step)
            if runner:
                runner(r)
        except Exception as exc:  # interruption between steps
            r = receipt(step, era, "INCOMPLETE", detail=repr(exc))
            receipts.append(r)
            if runner:
                runner(r)
            return {"status": "INCOMPLETE", "receipts": receipts,
                    "completed_steps": completed}
    return {"status": "COMPLETE", "receipts": receipts,
            "completed_steps": completed}


def has_restore_api(module) -> bool:
    """Introspection helper for the irreversibility control."""
    public = {n for n in dir(module) if not n.startswith("_")}
    return bool(public & {"restore", "undestroy", "undelete", "revert"})