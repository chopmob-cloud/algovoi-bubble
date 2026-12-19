# SPDX-License-Identifier: Apache-2.0
"""Action-class quorum policy and two-phase pending certificates.

Destruction is deliberately absent from this module's configurable classes.
It keeps the existing :func:`era_quorum.evaluate_with_quorum` / I9 path with
its existing threshold and no veto, journal or broker calls from here.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

import era_quorum as EQ
from era_pending_intent import (
    PendingCertificate,
    PendingError,
    PendingJournal,
    PendingJournalError,
    make_certificate,
)

ACTION_PURPOSE_PREFIX = "phq-action-v1|"
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_PURPOSE_RE = re.compile(
    r"^phq-action-v1\|([0-9]{1,3}):([^|]+)\|([0-9]{1,3}):([0-9a-f]+)$"
)


@dataclass(frozen=True)
class ActionPolicy:
    action_class: str
    min_threshold: int
    ttl_epochs: int
    veto_window: int
    vetoable: bool


DEFAULT_POLICIES = {
    "drift": ActionPolicy("drift", 2, 2, 1, True),
    "routine_rotation": ActionPolicy("routine_rotation", 2, 4, 1, True),
    "revocation_rotation": ActionPolicy("revocation_rotation", 2, 4, 0, False),
}


def policy_for(action_class: str) -> ActionPolicy:
    if not isinstance(action_class, str) or action_class not in DEFAULT_POLICIES:
        if action_class == "destruction":
            raise PendingError(
                "destruction is not an action-policy class; it keeps the existing I9 path"
            )
        raise PendingError("unknown action class")
    return DEFAULT_POLICIES[action_class]


def _validate_digest(action_digest: object) -> str:
    if not isinstance(action_digest, str):
        raise PendingError("action_digest must be lowercase hex")
    lowered = action_digest.lower()
    if not _HEX64.fullmatch(lowered):
        raise PendingError("action_digest must be 64 lowercase hex characters")
    return lowered


def action_purpose(cert_id: str, action_digest: str) -> str:
    """Build the strict purpose bound to one pending certificate."""
    if not isinstance(cert_id, str) or not cert_id or len(cert_id) > 128:
        raise PendingError("cert_id must be a non-empty short string")
    if any(ord(ch) < 0x21 or ord(ch) > 0x7E or ch == "|" for ch in cert_id):
        raise PendingError("cert_id must be printable and must not contain '|'")
    digest = _validate_digest(action_digest)
    return f"{ACTION_PURPOSE_PREFIX}{len(cert_id)}:{cert_id}|{len(digest)}:{digest}"


def parse_action_purpose(purpose: str) -> tuple[str, str]:
    """Strictly parse an action purpose; reject legacy or ambiguous forms."""
    if not isinstance(purpose, str):
        raise PendingError("purpose must be a string")
    match = _PURPOSE_RE.fullmatch(purpose)
    if not match:
        raise PendingError("purpose is not a strict action purpose")
    cert_len, cert_id, digest_len, digest = match.groups()
    if int(cert_len) != len(cert_id):
        raise PendingError("cert_id length prefix mismatch")
    if int(digest_len) != len(digest) or int(digest_len) != 64:
        raise PendingError("digest length prefix mismatch")
    if not _HEX64.fullmatch(digest):
        raise PendingError("digest must be lowercase hex")
    if len(cert_id) > 128:
        raise PendingError("cert_id exceeds maximum length")
    if any(ord(ch) < 0x21 or ord(ch) > 0x7E or ch == "|" for ch in cert_id):
        raise PendingError("cert_id contains a delimiter or control character")
    return cert_id, digest


def _epoch(value: object, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise PendingError(f"{name} must be a non-negative integer")
    return value


def issue_pending(
    journal: PendingJournal,
    *,
    action_class: str,
    action_digest: str,
    threshold: int,
    now_epoch: int,
    ttl_epochs: int | None = None,
    veto_window: int | None = None,
) -> PendingCertificate:
    """Persist a pending certificate for a non-destruction action class."""
    if not isinstance(journal, PendingJournal):
        raise PendingError("a PendingJournal is required")
    policy = policy_for(action_class)
    _epoch(now_epoch, "now_epoch")
    if (isinstance(threshold, bool) or not isinstance(threshold, int)
            or not (policy.min_threshold <= threshold <= 255)):
        raise PendingError(f"threshold must be an integer in {policy.min_threshold}..255")
    ttl = policy.ttl_epochs if ttl_epochs is None else ttl_epochs
    if isinstance(ttl, bool) or not isinstance(ttl, int) or ttl < 1:
        raise PendingError("ttl_epochs must be a positive integer")
    if ttl > policy.ttl_epochs:
        raise PendingError(f"ttl_epochs exceeds policy maximum {policy.ttl_epochs}")
    window = policy.veto_window if veto_window is None else veto_window
    if isinstance(window, bool) or not isinstance(window, int) or window < 0:
        raise PendingError("veto_window must be a non-negative integer")
    if not policy.vetoable and window != 0:
        raise PendingError("non-vetoable action class cannot have a veto window")
    if policy.vetoable and window < policy.veto_window:
        raise PendingError(f"veto_window cannot be shorter than policy minimum {policy.veto_window}")
    if window >= ttl:
        raise PendingError("veto_window must be shorter than ttl_epochs")
    cert = make_certificate(
        action_class=policy.action_class,
        action_digest=_validate_digest(action_digest),
        threshold=threshold,
        created_epoch=now_epoch,
        ttl_epochs=ttl,
        veto_window=window,
        vetoable=policy.vetoable,
    )
    journal.append("cert", cert.to_dict())
    return cert


def _certificate_state(journal: PendingJournal, cert_id: object) -> tuple[dict, PendingCertificate]:
    if not isinstance(cert_id, str) or not cert_id:
        raise PendingError("cert_id must be a non-empty string")
    state = journal.state()
    cert = state["certificates"].get(cert_id)
    if cert is None:
        raise PendingError("certificate not found")
    return state, cert


def record_veto(
    journal: PendingJournal,
    *,
    cert_id: str,
    voter_id: str,
    now_epoch: int,
) -> bool:
    """Record a veto inside the certificate's veto window.

    Returns True when a new veto was appended and False for an idempotent
    duplicate from the same voter. Non-vetoable certificates refuse vetoes.
    """
    if not isinstance(journal, PendingJournal):
        raise PendingError("a PendingJournal is required")
    state, cert = _certificate_state(journal, cert_id)
    policy = policy_for(cert.action_class)
    if not policy.vetoable or not cert.vetoable:
        raise PendingError("veto is not permitted for a non-vetoable action class")
    if cert_id in state["finalized"]:
        raise PendingError("certificate is already finalised")
    epoch = _epoch(now_epoch, "now_epoch")
    if epoch < cert.created_epoch:
        raise PendingError("veto epoch precedes certificate creation")
    if epoch >= cert.created_epoch + cert.veto_window:
        raise PendingError("veto window has elapsed")
    if not isinstance(voter_id, str) or not voter_id or len(voter_id) > 128:
        raise PendingError("voter_id must be a non-empty short string")
    if voter_id in state["vetoes"].get(cert_id, set()):
        return False
    try:
        journal.append("veto", {"cert_id": cert_id, "voter_id": voter_id, "epoch": epoch})
    except PendingJournalError as exc:
        # A concurrent same-voter retry can lose the state check above and be
        # refused by the journal's atomic replay; that is the idempotent case.
        if "duplicate veto by voter" in str(exc):
            return False
        raise
    return True


def record_rate(journal: PendingJournal, *, bucket: str, epoch: int) -> None:
    if not isinstance(journal, PendingJournal):
        raise PendingError("a PendingJournal is required")
    if not isinstance(bucket, str) or not bucket or len(bucket) > 128:
        raise PendingError("bucket must be a non-empty short string")
    journal.append("rate", {"bucket": bucket, "epoch": _epoch(epoch, "epoch")})


def rate_count(journal: PendingJournal, bucket: str, epoch: int | None = None) -> int:
    if not isinstance(journal, PendingJournal):
        raise PendingError("a PendingJournal is required")
    state = journal.state()
    if epoch is None:
        return state["rates"].get(bucket, 0)
    return state["rate_epochs"].get(bucket, {}).get(epoch, 0)


def finalize_pending(
    journal: PendingJournal,
    cert_id: str,
    *,
    breaths: list[dict],
    registry: dict,
    suite_id: str,
    era: int,
    habitat_digest: bytes,
    chain_epoch: int,
    now_epoch: int,
    breath_journal: EQ.BreathJournal,
) -> list[dict]:
    """Finalise a pending certificate after the window with a fresh quorum."""
    if not isinstance(journal, PendingJournal):
        raise PendingError("a PendingJournal is required")
    state, cert = _certificate_state(journal, cert_id)
    policy = policy_for(cert.action_class)
    if cert.vetoable != policy.vetoable:
        raise PendingError("certificate vetoability does not match policy")
    if cert_id in state["finalized"]:
        raise PendingError("certificate is already finalised")
    if state["vetoes"].get(cert_id):
        raise PendingError("certificate is vetoed")
    epoch = _epoch(now_epoch, "now_epoch")
    window = max(cert.veto_window, policy.veto_window)
    if epoch < cert.created_epoch + window:
        raise PendingError("veto or challenge window has not elapsed")
    if epoch >= cert.expiry_epoch:
        raise PendingError("certificate has expired")
    if not isinstance(breath_journal, EQ.BreathJournal):
        raise PendingError("a BreathJournal is required for finalisation")
    purpose = action_purpose(cert_id, cert.action_digest)
    accepted = EQ.certify_breaths(
        breaths,
        registry=registry,
        threshold=cert.threshold,
        suite_id=suite_id,
        era=era,
        habitat_digest=habitat_digest,
        chain_epoch=chain_epoch,
        now_epoch=epoch,
        journal=breath_journal,
        purpose=purpose,
    )
    if len(accepted) < cert.threshold:  # defensive: certify_breaths already checks
        raise PendingError("quorum threshold not met")
    journal.append("finalize", {
        "cert_id": cert_id, "epoch": epoch, "accepted_count": len(accepted),
    })
    return accepted
