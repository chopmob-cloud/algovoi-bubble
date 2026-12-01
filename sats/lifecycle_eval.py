"""Independent life-cycle evaluator: drive a candidate core and report what actually opens.

The evaluator holds no opinion about which policy is better. It answers four questions per
(policy, scenario) pair:

1. what state does the policy say the bubble is in (`alive` / `starving` / `dead`);
2. can the operator still open the current blob, combining the policy with a real decryption;
3. can an attacker holding the *previous* epoch key open the current blob — a live ratchet says no;
4. does a blob opened in the wrong habitat still decrypt — a live habitat binding says no.

Policy facts come from `bubble_life` itself (they are pure functions); the candidate module is only
used as a crypto engine, so a fake engine with a broken ratchet or a habitat-blind seal is caught
rather than believed.
"""

from __future__ import annotations

from typing import Any, Iterable, Sequence

import bubble_life as CORE

SEED = bytes(range(32))
HABITAT = b"root:deadbeef|dev:a,dev:b|pack:2026-12-01"
ELSEWHERE = b"root:deadbeef|dev:c|pack:2026-12-01"
PAYLOAD = b"the estate"
CURRENT_EPOCH = 10


def _verdict(*, operator_ok: bool, attacker_ok: bool, breach: bool) -> str:
    return "PASS" if (operator_ok and not attacker_ok and not breach) else "FAIL"


def evaluate(module: Any, policies: Sequence[Any], scenarios: Iterable[dict]) -> list[dict]:
    rows: list[dict] = []
    for policy in policies:
        for scenario in scenarios:
            idle = int(scenario["days_idle"])
            row = {
                "policy": policy.name,
                "scenario": scenario["name"],
                "days_idle": idle,
                "state": None,
                "operator_can_open": False,
                "attacker_can_open": False,
                "habitat_breach": False,
                "verdict": "INCONCLUSIVE",
            }
            try:
                row["state"] = CORE.health(policy, days_idle=idle)
                key_now = module.key_at(SEED, CURRENT_EPOCH)
                blob = module.seal(key_now, PAYLOAD, epoch=CURRENT_EPOCH, habitat=HABITAT)

                allowed = CORE.openable(policy, blob_epoch=CURRENT_EPOCH,
                                        current_epoch=CURRENT_EPOCH, days_idle=idle)
                opened = False
                if allowed:
                    try:
                        opened = module.open_(key_now, blob, epoch=CURRENT_EPOCH, habitat=HABITAT) == PAYLOAD
                    except Exception:  # noqa: BLE001
                        opened = False
                row["operator_can_open"] = bool(allowed and opened)

                try:
                    prev = module.key_at(SEED, CURRENT_EPOCH - 1)
                    module.open_(prev, blob, epoch=CURRENT_EPOCH, habitat=HABITAT)
                    row["attacker_can_open"] = True
                except Exception:  # noqa: BLE001
                    row["attacker_can_open"] = False

                try:
                    module.open_(key_now, blob, epoch=CURRENT_EPOCH, habitat=ELSEWHERE)
                    row["habitat_breach"] = True
                except Exception:  # noqa: BLE001
                    row["habitat_breach"] = False

                row["verdict"] = _verdict(operator_ok=row["operator_can_open"],
                                          attacker_ok=row["attacker_can_open"],
                                          breach=row["habitat_breach"])
            except Exception:  # noqa: BLE001
                row["verdict"] = "INCONCLUSIVE"
            rows.append(row)
    return rows


def summarise(rows: Sequence[dict]) -> dict:
    """Per-policy tallies, the numbers behind the recommendation."""
    out: dict[str, dict] = {}
    for r in rows:
        tally = out.setdefault(r["policy"], {"rows": 0, "operator_ok": 0, "leaks": 0,
                                             "breaches": 0, "inconclusive": 0, "fail": 0})
        tally["rows"] += 1
        tally["operator_ok"] += int(bool(r["operator_can_open"]))
        tally["leaks"] += int(bool(r["attacker_can_open"]))
        tally["breaches"] += int(bool(r["habitat_breach"]))
        tally["inconclusive"] += int(r["verdict"] == "INCONCLUSIVE")
        tally["fail"] += int(r["verdict"] == "FAIL")
    return out
