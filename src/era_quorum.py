# SPDX-License-Identifier: Apache-2.0
"""era_quorum.py — Perishable Habitat Quorum (PHQ) for the eras lifecycle.

The quorum is not a static list of standing verifier identities. A
registered verifier counts for an era only while it holds a live,
hybrid-signed breath bound to the suite, era, habitat digest, chain epoch,
expiry and a monotonic counter. Breath consumption is recorded in an
fsync'd journal (logically append-only by convention: each record is added
as a new line, while the file is written through atomic snapshot replacement,
not in-place O_APPEND; rollback protection requires an external checkpoint);
a torn journal can be repaired explicitly with ``recover_torn_tail()``
without rewinding counters (a complete-looking JSON tail requires explicit
operator acceptance), while a write error, fsync error, malformed complete
record or counter/epoch ambiguity makes the journal stale and every later
gate refuses (fail closed, no in-memory fallback).

Honest limits:
- The quorum is a software policy layer. Self-reported domains and
  lineages are policy checks, not cryptographic or hardware proof; a
  shared host with k custodied shares, or m coerced operators inside one
  freshness window, still defeats or denies it.
- Ed25519 is not post-quantum. Counting requires a valid hybrid
  ML-DSA-65 + Ed25519 bundle; ML-DSA-65 absence fails closed. This is a
  hybrid posture, not a proof against a future break of either scheme.
- The public habitat digest is not a trusted receipt anchor. A real
  receipt anchor remains an external checkpoint or SCITT receipt.
- Stage 4 live issuance is outside the v1.0.0 scope and adopter-owned;
  this module does not include or approve it.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import struct
import threading
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows development host
    fcntl = None
try:
    import msvcrt
except ImportError:  # pragma: no cover - POSIX gate host
    msvcrt = None

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

try:
    from cryptography.hazmat.primitives.asymmetric import mldsa as _mldsa
except ImportError:  # I10: a toolchain without ML-DSA-65 must fail closed
    _mldsa = None

import shred_intent as SI
import sign_binding as SB

VERSION = 1
JOURNAL_VERSION = 2
GENESIS_MAC = "0" * 64
JOURNAL_RECORD_DOMAIN = b"bubble-journal-record-v2\0"
LEGACY_PREFIX_DOMAIN = b"bubble-journal-legacy-prefix-v1\0"
LEGACY_CHECKPOINT_DOMAIN = b"bubble-journal-legacy-checkpoint-v1\0"


def _legacy_prefix_matches(checkpoint: dict[str, Any], counters: dict[str, int],
                           chain: int | None, now: int | None,
                           prefix: list[dict]) -> bool:
    return (
        counters == checkpoint.get("counters")
        and chain == checkpoint.get("chain_epoch")
        and now == checkpoint.get("now_epoch")
        and _legacy_prefix_digest(prefix) == checkpoint.get("prefix_sha256")
    )


def _legacy_checkpoint_mac(mac_key: bytes, checkpoint: dict[str, Any]) -> str:
    body = {key: value for key, value in checkpoint.items() if key != "mac"}
    encoded = json.dumps(
        body, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return hmac.new(
        mac_key, LEGACY_CHECKPOINT_DOMAIN + encoded, hashlib.sha256
    ).hexdigest()


def _legacy_prefix_digest(records: list[dict]) -> str:
    encoded = b"\n".join(
        json.dumps(record, sort_keys=True, separators=(",", ":")).encode("utf-8")
        for record in records
    )
    return hashlib.sha256(
        b"bubble-journal-legacy-prefix-sha256-v1\0" + encoded
    ).hexdigest()


def make_legacy_checkpoint(mac_key: bytes | bytearray, *, counters: dict[str, int],
                           chain_epoch: int | None, now_epoch: int | None,
                           legacy_records: list[dict[str, Any]] | None = None,
                           ) -> dict[str, Any]:
    """Build a MAC-authenticated legacy v1 checkpoint for BreathJournal.

    ``legacy_records`` pins the exact canonical legacy prefix (default: an
    empty prefix) so a writer cannot rewrite legacy record contents while
    keeping the same aggregate counters and epochs.
    """
    if not isinstance(mac_key, (bytes, bytearray)) or len(mac_key) < 32:
        raise QuorumValidationError("legacy checkpoint mac_key must be at least 32 bytes")
    if not isinstance(counters, dict):
        raise QuorumValidationError("legacy checkpoint counters must be a dict")
    for field, value in (("chain_epoch", chain_epoch), ("now_epoch", now_epoch)):
        if value is not None and (not _is_int(value) or value < 0):
            raise QuorumValidationError(
                f"legacy_checkpoint {field} must be a non-negative int or None"
            )
    records = [] if legacy_records is None else legacy_records
    if not isinstance(records, list) or any(
        not isinstance(record, dict) for record in records
    ):
        raise QuorumValidationError("legacy_records must be a list of dicts")
    body: dict[str, Any] = {
        "counters": dict(counters),
        "chain_epoch": chain_epoch,
        "now_epoch": now_epoch,
        "prefix_sha256": _legacy_prefix_digest(records),
    }
    body["mac"] = _legacy_checkpoint_mac(bytes(mac_key), body)
    return body
ATTESTATION_DOMAIN = b"bubble-phq-breath-v1"
MIN_THRESHOLD = 2
MAX_ERA = 100000
MAX_BREATH_TTL = 1000
MAX_QUORUM_BREATHS = 256
MAX_BREATH_BYTES = 16384
MAX_INTENTS = 32
MAX_CANCELLATIONS = 64
_UNSET = object()
_PROCESS_JOURNAL_LOCKS: dict[str, threading.Lock] = {}
_PROCESS_JOURNAL_LOCKS_GUARD = threading.Lock()


def _process_journal_lock(path: Path) -> threading.Lock:
    """Return one in-process lock per resolved journal path.

    Windows byte-range locks are process-owned, so two threads in one process
    opening separate lock handles do not exclude each other. This lock
    serializes cooperating threads on every platform before the OS lock.
    """
    key = str(path.resolve())
    with _PROCESS_JOURNAL_LOCKS_GUARD:
        lock = _PROCESS_JOURNAL_LOCKS.get(key)
        if lock is None:
            lock = threading.Lock()
            _PROCESS_JOURNAL_LOCKS[key] = lock
        return lock
BREATH_FIELDS = (
    "version", "verifier_id", "domain", "lineage", "suite_id", "purpose",
    "era", "habitat_digest", "chain_epoch", "expiry", "counter",
    "classical_sig", "pqc_sig",
)


class QuorumError(Exception):
    """Base error for the perishable habitat quorum overlay."""


class QuorumValidationError(QuorumError):
    """A breath, registry entry, drift or quorum check failed validation."""


class QuorumStaleError(QuorumValidationError):
    """The breath journal is stale, torn or could not be fsync'd."""


@dataclass(frozen=True)
class QuorumPublicKey:
    """One registered verifier identity with hybrid material and domain policy."""

    classical: Any
    pqc: Any
    domain: str
    lineage: str


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _nonempty_str(value: Any) -> bool:
    return isinstance(value, str) and value.strip() != ""


def _raw_public(key: Any) -> bytes:
    try:
        raw = key.public_bytes_raw()
    except Exception as exc:
        raise QuorumValidationError("public key has no raw encoding") from exc
    if not isinstance(raw, bytes) or not raw:
        raise QuorumValidationError("public key raw encoding is empty")
    return raw


def _validate_entry(entry: Any) -> QuorumPublicKey:
    if not isinstance(entry, QuorumPublicKey):
        raise QuorumValidationError("registry entries must be QuorumPublicKey")
    if not _nonempty_str(entry.domain) or not _nonempty_str(entry.lineage):
        raise QuorumValidationError("domain and lineage must be non-empty strings")
    if not isinstance(entry.classical, Ed25519PublicKey):
        raise QuorumValidationError("classical half must be an Ed25519 public key")
    if _mldsa is None or not isinstance(entry.pqc, _mldsa.MLDSA65PublicKey):
        raise QuorumValidationError("PQC half must be an ML-DSA-65 public key")
    classical_raw = _raw_public(entry.classical)
    pqc_raw = _raw_public(entry.pqc)
    if classical_raw == pqc_raw:
        raise QuorumValidationError("classical and PQC keys must be distinct")
    return entry


def validate_registry(registry: Any) -> dict:
    """Validate a registry and refuse duplicate keys, domains or lineages."""
    if not isinstance(registry, dict) or not registry:
        raise QuorumValidationError("registry must be a non-empty dict")
    seen_keys: set = set()
    seen_domains: set = set()
    seen_lineages: set = set()
    for vid, entry in registry.items():
        if not _nonempty_str(vid):
            raise QuorumValidationError("verifier_id must be a non-empty string")
        validated = _validate_entry(entry)
        raw = (
            _raw_public(validated.classical),
            _raw_public(validated.pqc),
        )
        if raw in seen_keys:
            raise QuorumValidationError("duplicate hybrid key material in registry")
        seen_keys.add(raw)
        if validated.domain in seen_domains:
            raise QuorumValidationError("duplicate custody domain in registry")
        seen_domains.add(validated.domain)
        if validated.lineage in seen_lineages:
            raise QuorumValidationError("duplicate key lineage in registry")
        seen_lineages.add(validated.lineage)
    return registry


def _canonical_body(
    *,
    version: int,
    verifier_id: str,
    domain: str,
    lineage: str,
    suite_id: str,
    purpose: str,
    era: int,
    habitat_digest: bytes,
    chain_epoch: int,
    expiry: int,
    counter: int,
) -> bytes:
    fields = (
        ("version", str(version).encode("ascii")),
        ("verifier_id", verifier_id.encode("utf-8")),
        ("domain", domain.encode("utf-8")),
        ("lineage", lineage.encode("utf-8")),
        ("suite_id", suite_id.encode("utf-8")),
        ("purpose", purpose.encode("utf-8")),
        ("era", str(era).encode("ascii")),
        ("habitat_digest", habitat_digest),
        ("chain_epoch", str(chain_epoch).encode("ascii")),
        ("expiry", str(expiry).encode("ascii")),
        ("counter", str(counter).encode("ascii")),
    )
    out = bytearray(ATTESTATION_DOMAIN + b"\x00")
    for name, raw in fields:
        key = name.encode("ascii")
        out += struct.pack(">H", len(key)) + key
        out += struct.pack(">I", len(raw)) + raw
    return bytes(out)


def _breath_body(breath: dict) -> bytes:
    habitat = bytes.fromhex(breath["habitat_digest"])
    return _canonical_body(
        version=breath["version"],
        verifier_id=breath["verifier_id"],
        domain=breath["domain"],
        lineage=breath["lineage"],
        suite_id=breath["suite_id"],
        purpose=breath["purpose"],
        era=breath["era"],
        habitat_digest=habitat,
        chain_epoch=breath["chain_epoch"],
        expiry=breath["expiry"],
        counter=breath["counter"],
    )


def sign_breath(
    classical_key: Any,
    pqc_key: Any,
    *,
    verifier_id: str,
    domain: str,
    lineage: str,
    suite_id: str,
    era: int,
    habitat_digest: bytes,
    chain_epoch: int,
    expiry: int,
    counter: int,
    purpose: str = "quorum",
) -> dict:
    """Create a hybrid-signed, era/habitat/epoch/purpose-bound living breath."""
    if not SB.HYBRID_PQC_AVAILABLE:
        raise QuorumError("ML-DSA-65 unavailable; hybrid breath cannot be produced")
    if not isinstance(classical_key, Ed25519PrivateKey):
        raise QuorumValidationError("classical signing key must be Ed25519")
    if _mldsa is None or not isinstance(pqc_key, _mldsa.MLDSA65PrivateKey):
        raise QuorumValidationError("PQC signing key must be ML-DSA-65")
    if not _nonempty_str(verifier_id) or not _nonempty_str(domain):
        raise QuorumValidationError("verifier_id and domain must be non-empty")
    if not _nonempty_str(lineage) or not _nonempty_str(suite_id):
        raise QuorumValidationError("lineage and suite_id must be non-empty")
    if not _nonempty_str(purpose):
        raise QuorumValidationError("purpose must be a non-empty string")
    if not isinstance(habitat_digest, bytes) or not habitat_digest:
        raise QuorumValidationError("habitat_digest must be non-empty bytes")
    for name, value in (("era", era), ("chain_epoch", chain_epoch),
                        ("expiry", expiry), ("counter", counter)):
        if not _is_int(value) or value < 0:
            raise QuorumValidationError(f"{name} must be a non-negative integer")
    if era < 1 or era > MAX_ERA or chain_epoch < 0 or expiry < chain_epoch:
        raise QuorumValidationError("era/expiry bounds invalid")
    if expiry - chain_epoch > MAX_BREATH_TTL:
        raise QuorumValidationError("breath lifetime exceeds the maximum")
    if counter < 1:
        raise QuorumValidationError("counter must be >= 1")
    body = _canonical_body(
        version=VERSION, verifier_id=verifier_id, domain=domain, lineage=lineage,
        suite_id=suite_id, purpose=purpose, era=era, habitat_digest=habitat_digest,
        chain_epoch=chain_epoch, expiry=expiry, counter=counter,
    )
    try:
        bundle = SB.bundle_for(
            classical_key=classical_key, pqc_key=pqc_key, suite_id=suite_id,
            era=era, payload=body,
        )
    except Exception as exc:
        raise QuorumValidationError(f"breath signing failed: {exc}") from None
    return {
        "version": VERSION,
        "verifier_id": verifier_id,
        "domain": domain,
        "lineage": lineage,
        "suite_id": suite_id,
        "purpose": purpose,
        "era": era,
        "habitat_digest": habitat_digest.hex(),
        "chain_epoch": chain_epoch,
        "expiry": expiry,
        "counter": counter,
        "classical_sig": base64.b64encode(bundle.classical_sig).decode("ascii"),
        "pqc_sig": base64.b64encode(bundle.pqc_sig).decode("ascii"),
    }


def verify_breath(
    breath: Any,
    *,
    registry: dict,
    suite_id: str,
    era: int,
    habitat_digest: bytes,
    chain_epoch: int,
    now_epoch: int,
    purpose: str = "quorum",
) -> QuorumPublicKey:
    """Verify a breath's fields, expiry, domain binding and hybrid signature."""
    if not SB.HYBRID_PQC_AVAILABLE:
        raise QuorumError("ML-DSA-65 unavailable; hybrid verification required")
    validate_registry(registry)
    if not isinstance(breath, dict):
        raise QuorumValidationError("breath must be a dict")
    required = BREATH_FIELDS
    if any(name not in breath for name in required):
        raise QuorumValidationError("breath missing required fields")
    if len(breath) != len(required):
        raise QuorumValidationError("breath has unexpected fields")
    for value in breath.values():
        if isinstance(value, str) and len(value) > MAX_BREATH_BYTES:
            raise QuorumValidationError("breath exceeds maximum encoded size")
    try:
        encoded_breath = json.dumps(
            breath, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
    except Exception as exc:
        raise QuorumValidationError("breath is not JSON-serialisable") from exc
    if len(encoded_breath) > MAX_BREATH_BYTES:
        raise QuorumValidationError("breath exceeds maximum encoded size")
    if not _is_int(breath["version"]) or breath["version"] != VERSION:
        raise QuorumValidationError("unsupported breath version")
    if not _nonempty_str(purpose) or not _nonempty_str(breath["purpose"]):
        raise QuorumValidationError("purpose must be a non-empty string")
    vid = breath["verifier_id"]
    if not _nonempty_str(vid):
        raise QuorumValidationError("verifier_id must be a non-empty string")
    if vid not in registry:
        raise QuorumValidationError("unregistered verifier")
    entry = _validate_entry(registry[vid])
    if breath["domain"] != entry.domain or breath["lineage"] != entry.lineage:
        raise QuorumValidationError("breath domain/lineage does not match registry")
    if breath["suite_id"] != suite_id or breath["era"] != era:
        raise QuorumValidationError("breath is bound to a different suite or era")
    if breath["purpose"] != purpose:
        raise QuorumValidationError("breath is bound to a different purpose")
    if not isinstance(habitat_digest, bytes) or breath["habitat_digest"] != habitat_digest.hex():
        raise QuorumValidationError("breath is bound to a different habitat")
    for name, value in (("chain_epoch", chain_epoch), ("now_epoch", now_epoch),
                        ("expiry", breath["expiry"]), ("counter", breath["counter"])):
        if not _is_int(value) or value < 0:
            raise QuorumValidationError(f"{name} must be a non-negative integer")
    if breath["chain_epoch"] != chain_epoch:
        raise QuorumValidationError("breath is bound to a different chain epoch")
    if breath["expiry"] < chain_epoch:
        raise QuorumValidationError("breath expiry precedes its chain epoch")
    if breath["expiry"] - chain_epoch > MAX_BREATH_TTL:
        raise QuorumValidationError("breath lifetime exceeds the maximum")
    if now_epoch > breath["expiry"]:
        raise QuorumValidationError("breath expired")
    if now_epoch < chain_epoch:
        raise QuorumValidationError("current epoch precedes the breath chain epoch")
    if breath["counter"] < 1:
        raise QuorumValidationError("breath counter must be >= 1")
    try:
        csig = base64.b64decode(breath["classical_sig"], validate=True)
        psig = base64.b64decode(breath["pqc_sig"], validate=True)
    except Exception as exc:
        raise QuorumValidationError("breath signature is not valid base64") from exc
    try:
        body = _breath_body(breath)
        ok = SB.SignatureBundle(csig, psig).verify(
            classical_public_key=entry.classical, pqc_public_key=entry.pqc,
            suite_id=suite_id, era=era, payload=body,
        )
    except Exception:
        raise QuorumValidationError("breath signature check failed") from None
    if not ok:
        raise QuorumValidationError("breath hybrid signature invalid")
    return entry


class BreathJournal:
    """Logically append-only-by-convention fsync'd journal of consumed breaths.

    The journal is versioned: v2 records carry per-record `chain_epoch` and
    `now_epoch` and an HMAC-SHA256 chain over canonical records. The MAC key
    is a caller-supplied software key outside the custody ladder; rollback to
    an earlier valid prefix, or forgery by a holder of the key, therefore
    still requires an external checkpoint or protected storage. Legacy v1
    records are refused unless the caller explicitly requests migration with
    `allow_legacy=True` and supplies the matching external `legacy_checkpoint`;
    an authenticated v2 record is never accepted after a failed check. A missing file is an empty
    fresh journal. Each append adds one record and builds a complete
    candidate snapshot in a unique sibling temporary file, fsyncs it and
    atomically replaces the journal, so a crash, short write or failed
    fsync never leaves a torn live journal. Atomicity assumes a local
    filesystem with atomic rename; the lock is advisory among cooperating
    module users, and an actor with write or delete access to the path can
    replace or roll back the file. Existing torn tails can be repaired
    explicitly with ``recover_torn_tail()`` under the journal lock: a
    non-JSON fragment is dropped, while a JSON tail is refused by default
    and accepted only with ``accept_complete_tail=True`` after inspection.
    Any malformed complete record, failed fsync or failed recovery marks
    the journal stale; all later calls fail closed.
    """

    def __init__(self, path: Path | str, *, mac_key: bytes | bytearray | None = None,
                 allow_legacy: bool = False,
                 legacy_checkpoint: dict[str, Any] | None = None) -> None:
        self.path = Path(path)
        self.stale = False
        self.last_counter: dict[str, int] = {}
        self.last_chain_epoch: int | None = None
        self.last_now_epoch: int | None = None
        self.last_mac: str | None = None
        self._chain_base = GENESIS_MAC
        if mac_key is not None:
            if not isinstance(mac_key, (bytes, bytearray)):
                raise QuorumValidationError(
                    "journal mac_key must be raw bytes of at least 32 bytes"
                )
            if len(mac_key) < 32:
                raise QuorumValidationError(
                    "journal mac_key must be at least 32 bytes"
                )
            mac_key = bytes(mac_key)
        self._mac_key = mac_key
        if allow_legacy is True:
            if mac_key is None:
                raise QuorumValidationError(
                    "allow_legacy requires mac_key to authenticate the legacy checkpoint"
                )
            if not isinstance(legacy_checkpoint, dict) or set(legacy_checkpoint) != {
                "counters", "chain_epoch", "now_epoch", "prefix_sha256", "mac"
            }:
                raise QuorumValidationError(
                    "allow_legacy requires legacy_checkpoint with counters, "
                    "chain_epoch, now_epoch, prefix_sha256 and mac from an external source"
                )
            if not isinstance(legacy_checkpoint.get("counters"), dict):
                raise QuorumValidationError("legacy_checkpoint counters must be a dict")
            checkpoint_digest = legacy_checkpoint.get("prefix_sha256")
            if not isinstance(checkpoint_digest, str) or len(checkpoint_digest) != 64:
                raise QuorumValidationError(
                    "legacy_checkpoint prefix_sha256 must be a 64-character digest"
                )
            for field in ("chain_epoch", "now_epoch"):
                value = legacy_checkpoint.get(field)
                if value is not None and (not _is_int(value) or value < 0):
                    raise QuorumValidationError(
                        f"legacy_checkpoint {field} must be a non-negative int or None"
                    )
            supplied_mac = legacy_checkpoint.get("mac")
            if not isinstance(supplied_mac, str) or len(supplied_mac) != 64:
                raise QuorumValidationError(
                    "legacy_checkpoint mac must be a 64-character hex digest"
                )
            expected_mac = _legacy_checkpoint_mac(mac_key, legacy_checkpoint)
            if not hmac.compare_digest(supplied_mac, expected_mac):
                raise QuorumValidationError(
                    "legacy_checkpoint mac does not verify with the journal mac_key"
                )
        elif legacy_checkpoint is not None:
            raise QuorumValidationError(
                "legacy_checkpoint is only valid with allow_legacy=True"
            )
        self._allow_legacy = allow_legacy is True
        self._legacy_checkpoint = legacy_checkpoint
        self._fsync = os.fsync
        self._load()

    def _verify_record_auth(self, record: object,
                            last_mac: str | None,
                            chain_base: str | None = None) -> str | None:
        if not isinstance(record, dict):
            raise ValueError("journal record is not a dict")
        version = record.get("version")
        has_auth = "mac" in record or "prev_mac" in record
        if version == VERSION and not has_auth:
            if not self._allow_legacy:
                raise ValueError("legacy journal record refused")
            if last_mac is not None:
                raise ValueError("legacy record after authenticated record")
            return None
        if version != JOURNAL_VERSION:
            raise ValueError("journal record version is not supported")
        if self._mac_key is None:
            raise ValueError("journal mac_key is required for authenticated records")
        mac = record.get("mac")
        prev_mac = record.get("prev_mac")
        if not isinstance(mac, str) or len(mac) != 64:
            raise ValueError("journal record MAC is missing or malformed")
        base = GENESIS_MAC if chain_base is None else chain_base
        expected_prev = last_mac if last_mac is not None else base
        if prev_mac != expected_prev:
            raise ValueError("journal MAC chain is broken")
        body = {key: value for key, value in record.items() if key != "mac"}
        try:
            encoded = json.dumps(
                body, sort_keys=True, separators=(",", ":")
            ).encode("utf-8")
        except (TypeError, ValueError) as exc:
            raise ValueError("journal record is not canonical JSON") from exc
        expected = hmac.new(
            self._mac_key, JOURNAL_RECORD_DOMAIN + encoded, hashlib.sha256
        ).hexdigest()
        if not hmac.compare_digest(mac, expected):
            raise ValueError("journal MAC verification failed")
        return mac

    @staticmethod
    def _is_legacy_record(record: object) -> bool:
        return (
            isinstance(record, dict)
            and record.get("version") == VERSION
            and "mac" not in record
            and "prev_mac" not in record
        )

    def _legacy_prefix_records(self, records: list[object]) -> list[dict]:
        prefix: list[dict] = []
        for record in records:
            if self._is_legacy_record(record):
                assert isinstance(record, dict)
                prefix.append(record)
            else:
                break
        return prefix

    def _legacy_chain_base(self, prefix: list[dict]) -> str:
        if not prefix:
            return GENESIS_MAC
        if self._mac_key is None:
            raise ValueError("journal mac_key is required for a legacy prefix")
        encoded = b"\n".join(
            json.dumps(record, sort_keys=True, separators=(",", ":")).encode("utf-8")
            for record in prefix
        )
        return hmac.new(
            self._mac_key, LEGACY_PREFIX_DOMAIN + encoded, hashlib.sha256
        ).hexdigest()

    @staticmethod
    def _apply_record(
        record: object,
        counters: dict[str, int],
        last_chain_epoch: int | None,
        last_now_epoch: int | None,
    ) -> tuple[dict[str, int], int | None, int | None]:
        if not isinstance(record, dict):
            raise ValueError("journal record is not a dict")
        breaths = record.get("breaths")
        if not isinstance(breaths, list):
            raise ValueError("journal record has no breaths list")
        if not breaths:
            raise ValueError("journal record has an empty breath list")
        for breath in breaths:
            if not isinstance(breath, dict):
                raise ValueError("journal breath is not a dict")
            vid = breath["verifier_id"]
            counter = breath["counter"]
            if not _nonempty_str(vid) or not _is_int(counter) or counter < 1:
                raise ValueError("journal breath fields invalid")
            if counter <= counters.get(vid, 0):
                raise ValueError("journal contains a non-monotonic counter")
            counters[vid] = counter
        has_chain = "chain_epoch" in record
        has_now = "now_epoch" in record
        if has_chain != has_now:
            raise ValueError("journal record has incomplete epoch metadata")
        if has_chain:
            chain_epoch = record["chain_epoch"]
            now_epoch = record["now_epoch"]
            if (not _is_int(chain_epoch) or not _is_int(now_epoch)
                    or chain_epoch < 0 or now_epoch < 0):
                raise ValueError("journal epoch metadata invalid")
            if now_epoch < chain_epoch:
                raise ValueError("journal record has now_epoch before chain_epoch")
            if last_chain_epoch is not None and chain_epoch < last_chain_epoch:
                raise ValueError("journal chain epoch rolled back")
            if last_now_epoch is not None and now_epoch < last_now_epoch:
                raise ValueError("journal now epoch rolled back")
            last_chain_epoch = chain_epoch
            last_now_epoch = now_epoch
        return counters, last_chain_epoch, last_now_epoch

    def _reload_counters(self) -> None:
        counters: dict[str, int] = {}
        last_chain_epoch: int | None = None
        last_now_epoch: int | None = None
        last_mac: str | None = None
        chain_base = GENESIS_MAC
        if self.path.exists():
            try:
                lines = self.path.read_text(encoding="utf-8").splitlines()
                records = [
                    json.loads(line) for line in lines if line.strip()
                ]
                prefix = self._legacy_prefix_records(records)
                if self._allow_legacy and self._legacy_checkpoint is not None:
                    # The MAC-authenticated checkpoint pins the legacy prefix
                    # counters and epochs before the first v2 record.
                    prefix_counters: dict[str, int] = {}
                    prefix_chain: int | None = None
                    prefix_now: int | None = None
                    for record in prefix:
                        prefix_counters, prefix_chain, prefix_now = self._apply_record(
                            record, prefix_counters, prefix_chain, prefix_now
                        )
                    if (self._legacy_checkpoint is not None
                            and not _legacy_prefix_matches(
                                self._legacy_checkpoint, prefix_counters,
                                prefix_chain, prefix_now, prefix)):
                        raise ValueError(
                            "legacy checkpoint does not match journal prefix"
                        )
                chain_base = self._legacy_chain_base(prefix)
                for record in records:
                    last_mac = self._verify_record_auth(
                        record, last_mac, chain_base=chain_base
                    )
                    counters, last_chain_epoch, last_now_epoch = self._apply_record(
                        record, counters, last_chain_epoch, last_now_epoch
                    )
            except Exception:
                self.stale = True
                raise QuorumStaleError(
                    "breath journal is stale or torn; refusing"
                ) from None
        else:
            if (self._allow_legacy and self._legacy_checkpoint is not None
                    and not _legacy_prefix_matches(
                        self._legacy_checkpoint, {}, None, None, [])):
                self.stale = True
                raise QuorumStaleError(
                    "legacy checkpoint does not match an empty journal prefix"
                )
        self._chain_base = chain_base
        self.last_counter = counters
        self.last_chain_epoch = last_chain_epoch
        self.last_now_epoch = last_now_epoch
        self.last_mac = last_mac

    def _load(self) -> None:
        try:
            self._reload_counters()
        except QuorumStaleError:
            pass

    def ensure_fresh(self) -> None:
        if self.stale:
            raise QuorumStaleError("breath journal is stale or torn; refusing")

    @contextmanager
    def _lock(self):
        if fcntl is None and msvcrt is None:
            self.stale = True
            raise QuorumStaleError("no OS file lock available; refusing journal access")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        lock_path = self.path.with_name(self.path.name + ".lock")
        process_lock = _process_journal_lock(self.path)
        process_lock.acquire()
        handle = None
        locked = False
        try:
            handle = lock_path.open("a+b")
            if fcntl is not None:
                fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
                locked = True
            elif msvcrt is not None:
                handle.seek(0, os.SEEK_END)
                if handle.tell() == 0:
                    handle.write(b"\0")
                    handle.flush()
                handle.seek(0)
                msvcrt.locking(handle.fileno(), msvcrt.LK_LOCK, 1)
                locked = True
            yield
        finally:
            try:
                if locked and handle is not None:
                    if fcntl is not None:
                        fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
                    elif msvcrt is not None:
                        handle.seek(0)
                        msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
            finally:
                if handle is not None:
                    handle.close()
                process_lock.release()

    def _write_snapshot(self, data: bytes) -> None:
        """Write data to a unique sibling temp file, fsync it, then os.replace()."""
        tmp = self.path.with_name(
            f"{self.path.name}.tmp.{os.getpid()}.{secrets.token_hex(8)}"
        )
        try:
            with tmp.open("wb") as handle:
                handle.write(data)
                handle.flush()
                self._fsync(handle.fileno())
            os.replace(tmp, self.path)
            if os.name != "nt":
                dir_fd = os.open(self.path.parent, os.O_RDONLY)
                try:
                    self._fsync(dir_fd)
                finally:
                    os.close(dir_fd)
        except Exception:
            try:
                tmp.unlink()
            except OSError:
                pass
            raise

    def _consume_locked(
        self,
        breaths: list[dict],
        *,
        chain_epoch: int | None = None,
        now_epoch: int | None = None,
    ) -> None:
        self.ensure_fresh()
        self._reload_counters()
        if chain_epoch is None or now_epoch is None:
            raise QuorumValidationError(
                "chain_epoch and now_epoch are required for journal records"
            )
        if (not _is_int(chain_epoch) or not _is_int(now_epoch)
                or chain_epoch < 0 or now_epoch < 0):
            raise QuorumValidationError(
                "chain_epoch and now_epoch must be non-negative integers"
            )
        if now_epoch < chain_epoch:
            raise QuorumValidationError("now_epoch precedes chain_epoch")
        if (self.last_chain_epoch is not None
                and chain_epoch < self.last_chain_epoch):
            raise QuorumValidationError("journal chain epoch rollback")
        if (self.last_now_epoch is not None
                and now_epoch < self.last_now_epoch):
            raise QuorumValidationError("journal now epoch rollback")
        seen_batch_ids: set[str] = set()
        for breath in breaths:
            if not isinstance(breath, dict) or set(breath) != set(BREATH_FIELDS):
                raise QuorumValidationError("journal breath fields invalid")
            vid = breath.get("verifier_id")
            counter = breath.get("counter")
            if not _nonempty_str(vid) or not _is_int(counter) or counter < 1:
                raise QuorumValidationError("journal breath fields invalid")
            if vid in seen_batch_ids:
                raise QuorumValidationError("duplicate verifier in journal batch")
            assert isinstance(vid, str)
            seen_batch_ids.add(vid)
            if counter <= self.last_counter.get(vid, 0):
                raise QuorumValidationError("breath counter replay")
        record: dict[str, Any] = {
            "version": JOURNAL_VERSION,
            "breaths": [{name: breath[name] for name in BREATH_FIELDS} for breath in breaths],
            "chain_epoch": chain_epoch,
            "now_epoch": now_epoch,
            "prev_mac": self.last_mac if self.last_mac is not None else self._chain_base,
        }
        if self._mac_key is None:
            self.stale = True
            raise QuorumValidationError(
                "journal mac_key is required for v2 writes"
            )
        encoded_body = json.dumps(
            record, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
        record["mac"] = hmac.new(
            self._mac_key, JOURNAL_RECORD_DOMAIN + encoded_body, hashlib.sha256
        ).hexdigest()
        line = json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n"
        try:
            existing = self.path.read_bytes() if self.path.exists() else b""
            if existing and not existing.endswith(b"\n"):
                raise QuorumStaleError(
                    "breath journal has a torn tail; run recover_torn_tail()"
                )
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self._write_snapshot(existing + line.encode("utf-8"))
        except Exception as exc:
            self.stale = True
            raise QuorumStaleError("breath journal write/fsync failed; refusing") from exc
        for breath in breaths:
            self.last_counter[breath["verifier_id"]] = breath["counter"]
        self.last_chain_epoch = chain_epoch
        self.last_now_epoch = now_epoch
        self.last_mac = record["mac"]

    def consume(
        self,
        breaths: list[dict],
        *,
        chain_epoch: int | None = None,
        now_epoch: int | None = None,
    ) -> None:
        try:
            with self._lock():
                self._consume_locked(
                    breaths, chain_epoch=chain_epoch, now_epoch=now_epoch
                )
        except QuorumError:
            raise
        except Exception as exc:
            self.stale = True
            raise QuorumStaleError("breath journal lock failed; refusing") from exc

    def recover_torn_tail(self, *, accept_complete_tail: bool = False,
                          expected_counters: dict | None = None,
                          expected_chain_epoch: object = _UNSET,
                          expected_now_epoch: object = _UNSET) -> dict:
        """Repair an unterminated trailing journal fragment, preserving counters.

        The method takes the journal lock, validates every complete record
        before the tail, and writes through the same atomic snapshot path.
        Every call requires ``expected_counters``, ``expected_chain_epoch``
        and ``expected_now_epoch`` copied from an external checkpoint (the
        epoch values may be ``None`` explicitly for a legacy epoch-less
        journal); recovery refuses a missing journal and refuses unless the
        surviving counters and epoch high-water marks (or, for an accepted
        complete tail, those including that tail) match the checkpoint
        exactly. A tail that is not JSON at all is an incomplete fragment
        and is dropped. A tail that decodes to a JSON value is treated as a
        complete record: by default recovery refuses and changes nothing,
        because a truncated write can still be valid JSON and cannot be
        proved complete; pass ``accept_complete_tail=True`` only with
        matching checkpoint values, and an accepted tail must carry explicit
        ``chain_epoch`` and ``now_epoch`` fields. A complete-looking record
        that fails schema or monotonic validation is always refused without
        modifying the file. The repair cannot restore deleted lines, so
        rollback protection still requires an external checkpoint or
        protected storage.
        """
        try:
            with self._lock():
                if not self.path.exists():
                    raise QuorumStaleError(
                        "journal file is missing; refusing recovery"
                    )
                if expected_counters is None:
                    raise QuorumStaleError(
                        "recover_torn_tail requires expected_counters from an "
                        "external checkpoint"
                    )
                if expected_chain_epoch is _UNSET or expected_now_epoch is _UNSET:
                    raise QuorumStaleError(
                        "recover_torn_tail requires expected_chain_epoch and "
                        "expected_now_epoch from an external checkpoint"
                    )
                data = self.path.read_bytes()
                if data.endswith(b"\n"):
                    lines = data.split(b"\n")[:-1]
                    tail = b""
                else:
                    parts = data.split(b"\n")
                    lines = parts[:-1]
                    tail = parts[-1]
                counters: dict[str, int] = {}
                last_chain_epoch: int | None = None
                last_now_epoch: int | None = None
                last_mac: str | None = None
                records = [
                    json.loads(raw.decode("utf-8"))
                    for raw in lines if raw.strip()
                ]
                prefix = self._legacy_prefix_records(records)
                if self._allow_legacy and self._legacy_checkpoint is not None:
                    prefix_counters: dict[str, int] = {}
                    prefix_chain: int | None = None
                    prefix_now: int | None = None
                    for record in prefix:
                        prefix_counters, prefix_chain, prefix_now = self._apply_record(
                            record, prefix_counters, prefix_chain, prefix_now
                        )
                    if (self._legacy_checkpoint is not None
                            and not _legacy_prefix_matches(
                                self._legacy_checkpoint, prefix_counters,
                                prefix_chain, prefix_now, prefix)):
                        raise QuorumStaleError(
                            "legacy checkpoint does not match journal prefix"
                        )
                chain_base = self._legacy_chain_base(prefix)
                for record in records:
                    last_mac = self._verify_record_auth(
                        record, last_mac, chain_base=chain_base
                    )
                    counters, last_chain_epoch, last_now_epoch = self._apply_record(
                        record, counters, last_chain_epoch, last_now_epoch
                    )
                if last_mac is None:
                    raise QuorumStaleError(
                        "journal recovery requires at least one authenticated v2 record"
                    )
                appended_newline = False
                new_data = data
                if tail:
                    try:
                        decoded_tail = json.loads(tail.decode("utf-8"))
                    except Exception:
                        # Not JSON at all: an incomplete write fragment.
                        if (dict(expected_counters) != counters
                                or last_chain_epoch != expected_chain_epoch
                                or last_now_epoch != expected_now_epoch):
                            raise QuorumStaleError(
                                "journal prefix counters or epochs do not match "
                                "expected external checkpoint values"
                            )
                        new_data = b"\n".join(lines) + (b"\n" if lines else b"")
                    else:
                        if ("chain_epoch" not in decoded_tail
                                or "now_epoch" not in decoded_tail):
                            raise QuorumStaleError(
                                "complete tail is missing explicit epoch metadata; "
                                "refusing acceptance"
                            )
                        try:
                            probe_mac = self._verify_record_auth(
                                decoded_tail, last_mac, chain_base=chain_base
                            )
                            probe_counters, probe_chain, probe_now = self._apply_record(
                                decoded_tail, dict(counters),
                                last_chain_epoch, last_now_epoch,
                            )
                        except Exception as exc:
                            raise QuorumStaleError(
                                "journal tail is a malformed complete record; "
                                "refusing recovery"
                            ) from exc
                        if not accept_complete_tail:
                            raise QuorumStaleError(
                                "journal tail is a complete JSON record without a "
                                "newline; refusing automatic recovery; pass "
                                "accept_complete_tail=True with expected checkpoint "
                                "values from an external checkpoint"
                            )
                        if (dict(expected_counters) != probe_counters
                                or probe_chain != expected_chain_epoch
                                or probe_now != expected_now_epoch):
                            raise QuorumStaleError(
                                "accept_complete_tail requires checkpoint values "
                                "matching the tail"
                            )
                        new_data = data + b"\n"
                        appended_newline = True
                        counters = probe_counters
                        last_chain_epoch, last_now_epoch = probe_chain, probe_now
                        last_mac = probe_mac
                if not tail and (dict(expected_counters) != counters
                        or last_chain_epoch != expected_chain_epoch
                        or last_now_epoch != expected_now_epoch):
                    raise QuorumStaleError(
                        "journal counters or epochs do not match expected "
                        "external checkpoint values"
                    )
                if new_data != data:
                    self._write_snapshot(new_data)
                self.last_counter = counters
                self.last_chain_epoch = last_chain_epoch
                self.last_now_epoch = last_now_epoch
                self.last_mac = last_mac
                self._chain_base = chain_base
                self.stale = False
                return {
                    "recovered": new_data != data,
                    "truncated_bytes": (
                        len(data) - len(new_data) if not appended_newline else 0
                    ),
                    "appended_newline": appended_newline,
                }
        except QuorumError:
            raise
        except Exception as exc:
            self.stale = True
            raise QuorumStaleError("breath journal recovery refused") from None


def certify_breaths(
    breaths: Any,
    *,
    registry: dict,
    threshold: int,
    suite_id: str,
    era: int,
    habitat_digest: bytes,
    chain_epoch: int,
    now_epoch: int,
    journal: BreathJournal,
    consume: bool = True,
    purpose: str = "quorum",
) -> list[dict]:
    """Validate threshold distinct live breaths (and optionally consume them).

    Callers that must perform further checks before committing state pass
    ``consume=False`` and call ``journal.consume(accepted, chain_epoch=...,
    now_epoch=...)`` only after
    every check has passed.
    """
    if not isinstance(journal, BreathJournal):
        raise QuorumValidationError("a BreathJournal is required")
    journal.ensure_fresh()
    validate_registry(registry)
    if not _is_int(threshold) or threshold < MIN_THRESHOLD:
        raise QuorumValidationError(f"threshold must be an integer >= {MIN_THRESHOLD}")
    if not isinstance(breaths, (list, tuple)):
        raise QuorumValidationError("breaths must be a list")
    if len(breaths) > MAX_QUORUM_BREATHS:
        raise QuorumValidationError("too many breaths presented")
    if not _nonempty_str(purpose):
        raise QuorumValidationError("purpose must be a non-empty string")
    if len(breaths) < threshold:
        raise QuorumValidationError("quorum threshold not met")
    # Cheap structural preflight before any hybrid signature verification:
    # unregistered, duplicate or same-domain submissions are refused without
    # spending Ed25519 + ML-DSA-65 CPU on them.
    preflight: list[dict] = []
    seen_ids: set = set()
    seen_domains: set = set()
    for breath in breaths:
        if not isinstance(breath, dict):
            raise QuorumValidationError("breath must be a dict")
        vid = breath.get("verifier_id")
        if not _nonempty_str(vid) or vid not in registry:
            raise QuorumValidationError("unregistered verifier")
        if any(name not in breath for name in BREATH_FIELDS):
            raise QuorumValidationError("breath missing required fields")
        if len(breath) != len(BREATH_FIELDS):
            raise QuorumValidationError("breath has unexpected fields")
        for value in breath.values():
            if isinstance(value, str) and len(value) > MAX_BREATH_BYTES:
                raise QuorumValidationError("breath exceeds maximum encoded size")
        try:
            encoded_breath = json.dumps(
                breath, sort_keys=True, separators=(",", ":")
            ).encode("utf-8")
        except Exception as exc:
            raise QuorumValidationError("breath is not JSON-serialisable") from exc
        if len(encoded_breath) > MAX_BREATH_BYTES:
            raise QuorumValidationError("breath exceeds maximum encoded size")
        entry = registry[vid]
        if vid in seen_ids:
            raise QuorumValidationError("duplicate verifier in quorum")
        if entry.domain in seen_domains:
            raise QuorumValidationError("same custody domain counted twice")
        seen_ids.add(vid)
        seen_domains.add(entry.domain)
        preflight.append(breath)
    accepted: list[dict] = []
    for breath in preflight:
        verify_breath(
            breath, registry=registry, suite_id=suite_id, era=era,
            habitat_digest=habitat_digest, chain_epoch=chain_epoch,
            now_epoch=now_epoch, purpose=purpose,
        )
        accepted.append(breath)
    if consume:
        journal.consume(accepted, chain_epoch=chain_epoch, now_epoch=now_epoch)
    return accepted


def apply_drift(
    *,
    registry: dict,
    op: str,
    verifier_id: str,
    new_entry: QuorumPublicKey | None = None,
    threshold: int,
    breaths: list[dict],
    suite_id: str,
    era: int,
    habitat_digest: bytes,
    chain_epoch: int,
    current_era: int,
    effective_era: int,
    now_epoch: int,
    journal: BreathJournal,
) -> dict:
    """Apply one quorum-signed membership drift effective at the next era.

    Only ``add`` and ``remove`` are supported. A birth must use a fresh
    verifier_id, domain and lineage and is never effective in the current
    era; a removal may not leave fewer members than the threshold.

    The breath journal is consumed before return. The caller must persist
    the returned registry durably before relying on the new membership; a
    crash between journal consumption and registry persistence leaves the
    old registry with burned counters, which fails closed.
    """
    validate_registry(registry)
    if op not in ("add", "remove"):
        raise QuorumValidationError("op must be 'add' or 'remove'")
    if not _is_int(current_era) or not _is_int(effective_era):
        raise QuorumValidationError("current_era and effective_era must be integers")
    if effective_era != current_era + 1:
        raise QuorumValidationError("membership drift is effective only at the next era")
    if era != current_era:
        raise QuorumValidationError("drift breaths must be bound to the current era")
    if not _nonempty_str(verifier_id):
        raise QuorumValidationError("verifier_id must be non-empty")
    out = dict(registry)
    if op == "add":
        if new_entry is None:
            raise QuorumValidationError("add requires new_entry")
        if verifier_id in out:
            raise QuorumValidationError("verifier_id already registered")
        validated = _validate_entry(new_entry)
        if any(entry.domain == validated.domain for entry in out.values()):
            raise QuorumValidationError("birth duplicates an existing custody domain")
        if any(entry.lineage == validated.lineage for entry in out.values()):
            raise QuorumValidationError("birth duplicates an existing key lineage")
        raw = (_raw_public(validated.classical), _raw_public(validated.pqc))
        existing = {
            (_raw_public(entry.classical), _raw_public(entry.pqc))
            for entry in out.values()
        }
        if raw in existing:
            raise QuorumValidationError("birth reuses existing hybrid key material")
        out[verifier_id] = validated
    else:
        if verifier_id not in out:
            raise QuorumValidationError("cannot remove an unregistered verifier")
        del out[verifier_id]
        if len(out) < threshold:
            raise QuorumValidationError("drift would leave fewer members than threshold")
    validate_registry(out)
    if op == "add":
        purpose = drift_purpose(op, verifier_id, effective_era, new_entry=new_entry)
    else:
        purpose = drift_purpose(op, verifier_id, effective_era)
    accepted = certify_breaths(
        breaths, registry=registry, threshold=threshold, suite_id=suite_id, era=era,
        habitat_digest=habitat_digest, chain_epoch=chain_epoch, now_epoch=now_epoch,
        journal=journal, consume=False, purpose=purpose,
    )
    journal.consume(accepted, chain_epoch=chain_epoch, now_epoch=now_epoch)
    return out


def _refusal(reason: str) -> dict:
    return {
        "action": "REFUSE", "era": None, "eras": [],
        "reasons": [reason], "executed_count": 0,
    }


def _bound_purpose(prefix: str, *fields: str) -> str:
    chunks = []
    for field in fields:
        data = field.encode("utf-8")
        chunks.append(str(len(data)).encode("ascii") + b":" + data)
    digest = hashlib.sha256(b"|".join(chunks)).hexdigest()
    return f"{prefix}|{digest}"


def _intent_digest(intent: Any) -> str:
    if not isinstance(intent, dict):
        raise QuorumValidationError("intent must be a dict")
    body = {k: v for k, v in intent.items() if k != "signature"}
    try:
        canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    except Exception as exc:
        raise QuorumValidationError("intent is not canonically encodable") from exc
    return hashlib.sha256(b"phq-intent-v1|" + canonical).hexdigest()


def destruction_purpose(intent_id: str, ledger_id: str, intent: Any = None) -> str:
    """Action-bound purpose string for a destruction quorum breath.

    Binds the full signed intent payload, not just its identifiers, so a
    second intent reusing the same intent_id/ledger_id cannot reuse breaths.
    """
    if not _nonempty_str(intent_id) or not _nonempty_str(ledger_id):
        raise QuorumValidationError("intent_id and ledger_id must be non-empty")
    if not isinstance(intent, dict):
        raise QuorumValidationError("destruction purpose requires the full intent")
    if intent.get("intent_id") != intent_id or intent.get("ledger_id") != ledger_id:
        raise QuorumValidationError("intent identifiers do not match purpose")
    return _bound_purpose(
        "phq-destroy-v1", intent_id, ledger_id, _intent_digest(intent)
    )


def _entry_digest(entry: Any) -> str:
    validated = _validate_entry(entry)
    return _bound_purpose(
        "phq-drift-entry-v1",
        validated.domain,
        validated.lineage,
        _raw_public(validated.classical).hex(),
        _raw_public(validated.pqc).hex(),
    )


def drift_purpose(
    op: str, verifier_id: str, effective_era: int, new_entry: Any = None
) -> str:
    """Action-bound purpose string for a membership drift breath.

    An ``add`` purpose commits to the full new entry (domain, lineage and
    both raw public keys) so breaths cannot be redirected to different
    key material. A ``remove`` purpose commits to the operation, target
    and effective era only.
    """
    if op not in ("add", "remove") or not _nonempty_str(verifier_id):
        raise QuorumValidationError("drift purpose needs a valid op and verifier_id")
    if not _is_int(effective_era):
        raise QuorumValidationError("effective_era must be an integer")
    if op == "add":
        if new_entry is None:
            raise QuorumValidationError("an add drift purpose requires new_entry")
        return _bound_purpose(
            "phq-drift-v1", "add", verifier_id, str(effective_era),
            _entry_digest(new_entry),
        )
    if new_entry is not None:
        raise QuorumValidationError("a remove drift purpose takes no new_entry")
    return _bound_purpose(
        "phq-drift-v1", "remove", verifier_id, str(effective_era), "no-entry"
    )


def evaluate_with_quorum(
    intents: list,
    cancellations: list,
    destroyed_eras: set,
    now: str,
    pub: Any,
    *,
    registry: dict,
    breaths: list[dict],
    threshold: int,
    suite_id: str,
    era: int,
    habitat_digest: bytes,
    chain_epoch: int,
    now_epoch: int,
    journal: BreathJournal,
) -> dict:
    """Evaluate I9 unchanged, then require live quorum breaths covering its signals.

    The I9 evaluator in ``shred_intent`` is not modified or bypassed. If
    it refuses, or any quorum check refuses, nothing is consumed from the
    journal. If it would execute, the winning intent's signer identities
    must all hold certified live breaths and there must be at least
    ``threshold`` such breaths from distinct custody domains.
    """
    validate_registry(registry)
    if not isinstance(intents, (list, tuple)) or len(intents) > MAX_INTENTS:
        return _refusal("too many intents presented")
    if (not isinstance(cancellations, (list, tuple))
            or len(cancellations) > MAX_CANCELLATIONS):
        return _refusal("too many cancellations presented")
    classical_registry = {vid: entry.classical for vid, entry in registry.items()}
    decision = SI.evaluate(
        intents, cancellations, destroyed_eras, now, pub,
        max_eras_per_activation=1, verifier_registry=classical_registry,
    )
    if decision.get("action") != "EXECUTE":
        return decision
    winning_era = decision.get("era")
    if (decision.get("executed_count") != 1
            or decision.get("eras") != [winning_era]):
        return _refusal("I9 decision must cover exactly one era")
    if winning_era != era:
        return _refusal("quorum era does not match the approved era")
    # Mirror the exact deterministic selection key used by
    # shred_intent.evaluate: parsed created_at first, ties broken by
    # intent_id. Use shred_intent's own parser, then cross-check the
    # re-bound winner against the activation-cap refusals I9 returned for
    # this activation. If future I9 selection changes, the overlay refuses
    # closed instead of certifying breaths for a different intent.
    candidates = []
    for intent in intents:
        if not isinstance(intent, dict) or intent.get("era") != winning_era:
            continue
        if not SI.verify_intent(intent, pub):
            continue
        single = SI.evaluate(
            [intent], cancellations, destroyed_eras, now, pub,
            max_eras_per_activation=1, verifier_registry=classical_registry,
        )
        if single.get("action") != "EXECUTE":
            continue
        try:
            ts = intent["created_at"]
            if not isinstance(ts, str):
                continue
            created = SI._parse(ts)
        except Exception:
            continue
        iid = intent.get("intent_id")
        if not _nonempty_str(iid):
            continue
        candidates.append((created, iid, intent))
    if not candidates:
        return _refusal("approved intent could not be re-bound for quorum")
    candidates.sort(key=lambda item: (item[0], item[1]))
    winning = candidates[0][2]
    winning_id = candidates[0][1]
    candidate_ids = {item[1] for item in candidates}
    cap_suffix = ": refused — activation cap: at most 1 era(s) per activation"
    reason_set = {
        reason for reason in decision.get("reasons", [])
        if isinstance(reason, str)
    }
    expected_excluded = {
        f"{iid}{cap_suffix}" for iid in candidate_ids - {winning_id}
    }
    if (not expected_excluded.issubset(reason_set)
            or f"{winning_id}{cap_suffix}" in reason_set):
        return _refusal(
            "I9 winner selection mismatch: the overlay winner does not match "
            "the I9 activation-cap record"
        )
    signals = winning.get("signals")
    if not isinstance(signals, list) or not signals:
        return _refusal("approved intent has no signal list")
    signal_ids: list[str] = []
    for signal in signals:
        if not isinstance(signal, dict):
            return _refusal("approved intent has a malformed signal")
        vid = signal.get("verifier_id")
        if not _nonempty_str(vid):
            return _refusal("approved intent has an unbound signal identity")
        signal_ids.append(vid)
    if len(set(signal_ids)) < threshold:
        return _refusal("fewer distinct signal identities than the quorum threshold")
    try:
        purpose = destruction_purpose(
            winning.get("intent_id"), winning.get("ledger_id"), intent=winning
        )
    except QuorumValidationError as exc:
        return _refusal(str(exc))
    try:
        accepted = certify_breaths(
            breaths, registry=registry, threshold=threshold, suite_id=suite_id,
            era=era, habitat_digest=habitat_digest, chain_epoch=chain_epoch,
            now_epoch=now_epoch, journal=journal, consume=False, purpose=purpose,
        )
    except QuorumError as exc:
        return _refusal(f"quorum refused — {exc}")
    accepted_ids = {b["verifier_id"] for b in accepted}
    if not set(signal_ids).issubset(accepted_ids):
        return _refusal("every destruction signal must also carry a live breath")
    try:
        journal.consume(accepted, chain_epoch=chain_epoch, now_epoch=now_epoch)
    except QuorumError as exc:
        return _refusal(f"quorum refused — {exc}")
    out = dict(decision)
    out["quorum_verifiers"] = sorted(accepted_ids)
    return out
