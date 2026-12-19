# SPDX-License-Identifier: Apache-2.0
"""shred_intent.py — executable model of charter v0.2 invariant I9 / S4(b).

A shred intent is a SIGNED record proposing destruction of exactly one era.
Execution requires ALL of the following; anything missing is refused with a
reason, and refusals write nothing and touch no inputs:

  1. a valid Ed25519 signature by a known signer key;
  2. exactly one era named (one-era-per-activation cap, I9);
  3. two INDEPENDENT signals — at least two different verifier identities
     that all name the same failed ledger (quorum, closes RT-1:
     a crash, a clock fault or a single compromised verifier can no longer
     destroy data). Each signal commits to its own observation via
     observation_digest, which may differ across verifiers; the quorum requires
     agreement on the ledger they name, not on the observation digest. A
     verifier_registry is REQUIRED whenever an intent
     presents signals: every signal must carry a signature that verifies
     under the key registered for its verifier_id, so identity is bound
     cryptographically, not self-declared, and unsigned self-declared
     identities cannot bypass the registry (external review 2026-12-05,
     D1);
  4. the grace window elapsed (default 7 days) since creation, on a clock
     that never runs backwards — a backwards clock SUSPENDS the trigger.
     NOTE — freshness here is relative to created_at, not an absolute wall-
     clock expiry. A sealed bubble (era key) has no wall-clock expiry
     independent of its era number; the absolute binding is the era index
     itself, which requires explicit destroy to become unavailable.
  5. no signed owner cancellation recorded for this intent;
  6. the era not already destroyed (no double-destroy).

One activation executes at most ONE era: when several intents qualify, the
earliest-created wins and the rest are refused with the cap reason.

This is a sandbox reference model, not a live wiring. Live destruction is Stage 4, outside the v1.0.0 scope and left to adopters under their own governance.
"""

from __future__ import annotations

import base64
import json
from datetime import datetime, timedelta, timezone

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

GRACE_DAYS_DEFAULT = 7
MAX_GRACE_DAYS = 365  # a grace window beyond a year is a misconfiguration
QUORUM_MIN_SIGNALS = 2
FAIL_VERDICT = "LEDGER_FAIL"


# ---------------------------------------------------------------- keys

def sandbox_keypair(seed: bytes = b"i9-sandbox-key-20261205"):
    """Deterministic keypair so verdicts are reproducible across runs."""
    import hashlib

    digest = hashlib.sha256(seed).digest()
    priv = Ed25519PrivateKey.from_private_bytes(digest)
    return priv, priv.public_key()


# ---------------------------------------------------------------- signing

def _canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _payload(intent: dict) -> dict:
    return {k: v for k, v in intent.items() if k != "signature"}


def sign_intent(priv: Ed25519PrivateKey, *, intent_id: str, era: int,
                ledger_id: str, signals: list, created_at: str,
                grace_days: int = GRACE_DAYS_DEFAULT) -> dict:
    body = {
        "intent_id": intent_id,
        "era": era,
        "ledger_id": ledger_id,
        "signals": signals,
        "created_at": created_at,
        "grace_days": grace_days,
    }
    sig = priv.sign(_canonical(body))
    body["signature"] = base64.b64encode(sig).decode("ascii")
    return body


def verify_intent(intent: dict, pub: Ed25519PublicKey) -> bool:
    try:
        pub.verify(base64.b64decode(intent["signature"], validate=True),
                   _canonical(_payload(intent)))
        return True
    except Exception:
        return False


def sign_cancellation(priv: Ed25519PrivateKey, *, intent_id: str,
                      reason: str, cancelled_at: str) -> dict:
    body = {"intent_id": intent_id, "reason": reason, "cancelled_at": cancelled_at}
    body["signature"] = base64.b64encode(priv.sign(_canonical(body))).decode("ascii")
    return body


def verify_cancellation(c: dict, pub: Ed25519PublicKey) -> bool:
    try:
        pub.verify(base64.b64decode(c["signature"], validate=True), _canonical(
            {k: v for k, v in c.items() if k != "signature"}))
        return True
    except Exception:
        return False


def sign_signal(priv: Ed25519PrivateKey, *, verifier_id: str,
                verdict: str = FAIL_VERDICT, observation_digest: str = "",
                ledger_id: str | None = None) -> dict:
    """Produce a signal BOUND to the verifier's signing key.

    The signature covers the whole signal body, so a verifier identity only
    counts if the holder of the registered private key produced it
    (external review 2026-12-05, mandated change 2)."""
    body = {"verifier_id": verifier_id, "verdict": verdict,
            "observation_digest": observation_digest}
    if ledger_id is not None:
        body["ledger_id"] = ledger_id
    body["signature"] = base64.b64encode(priv.sign(_canonical(body))).decode("ascii")
    return body


def verify_signal(sig: dict, pub: Ed25519PublicKey) -> bool:
    """True only if sig carries a signature that verifies under pub."""
    try:
        pub.verify(base64.b64decode(sig["signature"], validate=True),
                   _canonical({k: v for k, v in sig.items() if k != "signature"}))
        return True
    except Exception:
        return False


def _bound(sig: dict, registry) -> bool:
    """True only when sig carries a signature that verifies under the key
    registered for its verifier_id. A signal with no signature field is
    NOT bound even when a registry is configured: an all-unsigned set must
    not slip past key binding by omitting the field (D1, external review
    2026-12-05) — it fails closed here."""
    if not isinstance(registry, dict):
        return False
    if "signature" not in sig:
        return False
    vpub = registry.get(sig.get("verifier_id"))
    return vpub is not None and verify_signal(sig, vpub)


# ---------------------------------------------------------------- evaluation

def _parse(ts: str) -> datetime:
    dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _signal_ok(sig: dict) -> bool:
    # F-2 (security review 2026-12-08, owner ruling 2026-12-08): a signal
    # must commit to an observation. The empty default of sign_signal()
    # used to pass this gate, so a signal committing to nothing still
    # counted toward quorum. Fail closed: non-empty, non-whitespace only.
    obs = sig.get("observation_digest") if isinstance(sig, dict) else None
    return (isinstance(sig, dict)
            and sig.get("verdict") == FAIL_VERDICT
            and isinstance(sig.get("verifier_id"), str) and sig["verifier_id"]
            and isinstance(obs, str) and obs.strip() != "")


def evaluate(intents: list, cancellations: list, destroyed_eras: set,
             now: str, pub: Ed25519PublicKey,
             max_eras_per_activation: int = 1,
             verifier_registry: dict | None = None) -> dict:
    """Decide one activation. Returns {action, era, eras, reasons,
    executed_count}.

    Never mutates its inputs. EXECUTE means the CALLER may destroy the
    era(s) and must then record them in destroyed_eras; this function does
    not destroy anything itself.

    max_eras_per_activation is ENFORCED (external review 2026-12-05): it
    must be a non-negative int — 0 executes nothing, N executes at most N
    eras. The cap is PER-INVOCATION (D4): evaluate() is a stateless pure
    function with no shared counter, so each activation enforces its own
    cap; a caller activating concurrently gets at most N eras per
    activation and the multiplication is the caller's to bound.
    verifier_registry maps verifier_id -> Ed25519PublicKey and is REQUIRED
    whenever an intent presents signals (D1): every signal must carry a
    signature that verifies under the registered key and name the intent's
    ledger, so identity is bound to a key rather than a self-declared
    label. Signals presented without a registry are refused, closing the
    unsigned-signal bypass.
    """
    if (isinstance(max_eras_per_activation, bool)
            or not isinstance(max_eras_per_activation, int)
            or max_eras_per_activation < 0):
        raise ValueError(
            f"max_eras_per_activation must be a non-negative int, got "
            f"{max_eras_per_activation!r}")
    reasons: list = []
    now_dt = _parse(now)
    cancelled_ids = {c["intent_id"] for c in cancellations
                     if verify_cancellation(c, pub)}
    invalid_cancels = [c.get("intent_id", "?") for c in cancellations
                       if not verify_cancellation(c, pub)]

    candidates = []  # (created_at, intent)
    for intent in intents:
        iid = intent.get("intent_id", "?")
        if "signature" not in intent or not verify_intent(intent, pub):
            reasons.append(f"{iid}: refused — invalid or missing signature")
            continue
        era = intent.get("era")
        if isinstance(era, (list, tuple)):
            reasons.append(f"{iid}: refused — intent names {len(era)} eras; "
                           "I9 allows exactly one era per activation")
            continue
        if isinstance(era, bool) or not isinstance(era, int) or era < 1:
            reasons.append(f"{iid}: refused — era must be a positive integer")
            continue
        intent_ledger = intent.get("ledger_id")
        if not isinstance(intent_ledger, str) or not intent_ledger:
            reasons.append(f"{iid}: refused — intent names no ledger")
            continue
        signals = intent.get("signals", [])
        if not isinstance(signals, list) or not all(_signal_ok(s) for s in signals):
            reasons.append(f"{iid}: refused — malformed signal(s)")
            continue
        if signals and verifier_registry is None:
            reasons.append(f"{iid}: refused — signal(s) presented but no "
                           "verifier_registry configured; I9 signals only "
                           "count against registered verifier keys, so "
                           "unsigned self-declared identities are refused "
                           "(D1, external review 2026-12-05)")
            continue
        if verifier_registry is not None:
            unbound = sorted({s["verifier_id"] for s in signals
                              if not _bound(s, verifier_registry)})
            if unbound:
                reasons.append(f"{iid}: refused — signal(s) from {unbound} are "
                               "not bound to a registered verifier key")
                continue
            off_ledger = sorted({s["verifier_id"] for s in signals
                                 if "ledger_id" not in s})
            if off_ledger:
                reasons.append(f"{iid}: refused — signal(s) from {off_ledger} "
                               "do not name the intent's ledger")
                continue
        # I9 independence counts DISTINCT KEYS, not distinct labels
        # (security review 2026-12-08, F-1): two verifier ids sharing one
        # key are one independent voice, not two. Bound signals always have
        # their verifier_id in the registry (checked above), and a non-dict
        # registry is already refused, so a dict is the only case that can
        # reach a bound signal here.
        if verifier_registry is not None and isinstance(verifier_registry, dict):
            verifiers = set()
            for s in signals:
                vpub = verifier_registry.get(s.get("verifier_id"))
                if vpub is not None:
                    verifiers.add(vpub.public_bytes_raw())
        else:
            verifiers = {s["verifier_id"] for s in signals}
        if len(signals) < QUORUM_MIN_SIGNALS or len(verifiers) < QUORUM_MIN_SIGNALS:
            reasons.append(f"{iid}: refused — no quorum: {len(signals)} signal(s) "
                           f"from {len(verifiers)} verifier(s); I9 requires "
                           f"{QUORUM_MIN_SIGNALS} independent signals")
            continue
        disagreeing = sorted({s.get("verifier_id", "?") for s in signals
                              if "ledger_id" in s
                              and s["ledger_id"] != intent_ledger})
        if disagreeing:
            reasons.append(f"{iid}: refused — signals disagree on the ledger "
                           f"(verifier(s) {disagreeing} name a different ledger)")
            continue
        try:
            created = _parse(intent["created_at"])
        except Exception:
            reasons.append(f"{iid}: refused — created_at is not a valid "
                           "timestamp")
            continue
        grace_days = intent.get("grace_days", GRACE_DAYS_DEFAULT)
        if (isinstance(grace_days, bool) or not isinstance(grace_days, int)
                or not 0 <= grace_days <= MAX_GRACE_DAYS):
            reasons.append(f"{iid}: refused — grace_days must be an int in "
                           f"[0, {MAX_GRACE_DAYS}]")
            continue
        grace = timedelta(days=grace_days)
        if now_dt < created:
            reasons.append(f"{iid}: suspended — clock went backwards "
                           f"(now {now} < created {intent['created_at']}); "
                           "an untrusted clock never fires a trigger early")
            continue
        if iid in cancelled_ids:
            reasons.append(f"{iid}: refused — owner cancellation recorded "
                           "before execution")
            continue
        if now_dt < created + grace:
            reasons.append(f"{iid}: refused — grace window still open until "
                           f"{(created + grace).isoformat()}")
            continue
        if era in destroyed_eras:
            reasons.append(f"{iid}: refused — era {era} already destroyed "
                           "(no double-destroy)")
            continue
        candidates.append((created, intent))

    if not candidates:
        out = {"action": "REFUSE", "era": None, "eras": [], "reasons": reasons,
               "executed_count": 0}
        if invalid_cancels:
            out["reasons"].append(
                f"note: cancellation(s) for {invalid_cancels} are unsigned and "
                "therefore do not veto; only signed cancellations block")
        return out

    # Deterministic order: earliest created first, ties broken by intent_id
    # so caller input order can never choose the winner (external review
    # 2026-12-05). The activation cap is ENFORCED here, not decorative.
    candidates.sort(key=lambda ci: (ci[0], ci[1].get("intent_id", "")))
    winners = candidates[:max_eras_per_activation]
    for _, other in candidates[max_eras_per_activation:]:
        reasons.append(f"{other['intent_id']}: refused — activation cap: "
                       f"at most {max_eras_per_activation} era(s) per activation")
    if invalid_cancels:
        reasons.append(
            f"note: cancellation(s) for {invalid_cancels} are unsigned and "
            "therefore do not veto; only signed cancellations block")
    if not winners:
        # max_eras_per_activation == 0: the cap forbids every candidate.
        return {"action": "REFUSE", "era": None, "eras": [],
                "reasons": reasons, "executed_count": 0}
    created, winner = winners[0]
    return {"action": "EXECUTE", "era": winner["era"],
            "eras": [w[1]["era"] for w in winners],
            "reasons": reasons, "executed_count": len(winners)}