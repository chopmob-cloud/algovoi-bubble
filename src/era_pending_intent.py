# SPDX-License-Identifier: Apache-2.0
"""Persisted pending-action certificates backed by an HMAC-chained journal.

The journal is the authoritative write-ahead store for pending certificate,
veto and rate state. A local hash chain detects edits; an anchor file in a
second location detects tail truncation and head regression. If an attacker
can roll back both files, an external checkpoint is required; the module
refuses a missing or mismatched anchor rather than guessing.

Finalisation is recorded after `era_quorum.certify_breaths` has verified and
consumed the fresh breaths. The breath journal is the replay authority for the
short interval between the quorum consumption and the finalisation append; a
failure there leaves the certificate unfinalised and fails closed.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import pathlib
import secrets
import stat
import threading
import time
from contextlib import contextmanager
from dataclasses import asdict, dataclass

try:  # pragma: no cover - platform branch
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None
try:  # pragma: no cover - platform branch
    import msvcrt
except ImportError:  # pragma: no cover
    msvcrt = None

OPS = frozenset({"cert", "veto", "finalize", "rate"})
# Stage 4 issuance is deliberately absent: live issuance is outside the
# v1.0.0 scope and adopter-owned and must not gain a quorum-only pending path in this slice.
ALLOWED_ACTION_CLASSES = frozenset({
    "drift", "routine_rotation", "revocation_rotation",
})
MAX_THRESHOLD = 255
MAX_ACCEPTED_BREATHS = 255
_EMPTY_PREV = "0" * 64
_MAX_LINE_BYTES = 2 * 1024 * 1024
_MAX_JOURNAL_BYTES = 100 * _MAX_LINE_BYTES
_LOCKS: dict[str, threading.RLock] = {}
_LOCKS_GUARD = threading.Lock()


class PendingError(ValueError):
    """Base error for pending-action state and journals."""


class PendingJournalError(PendingError):
    """Raised when the journal or its anchor is malformed, tampered or rolled back."""


@dataclass(frozen=True)
class PendingCertificate:
    cert_id: str
    action_class: str
    action_digest: str
    nonce: str
    threshold: int
    created_epoch: int
    expiry_epoch: int
    veto_window: int
    vetoable: bool

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: object) -> "PendingCertificate":
        if type(data) is not dict:
            raise PendingError("certificate must be a dict")
        fields = {"cert_id", "action_class", "action_digest", "nonce", "threshold",
                  "created_epoch", "expiry_epoch", "veto_window", "vetoable"}
        if set(data) != fields:
            raise PendingError("certificate fields missing or unexpected")
        try:
            cert = cls(**data)
        except TypeError as exc:
            raise PendingError("invalid certificate") from exc
        _validate_certificate(cert)
        return cert


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _hex_text(value: object, name: str, length: int) -> str:
    if not isinstance(value, str) or len(value) != length:
        raise PendingError(f"{name} must be {length} hex characters")
    if any(ch not in "0123456789abcdef" for ch in value):
        raise PendingError(f"{name} must be lowercase hex")
    return value


def _validate_certificate(cert: PendingCertificate) -> PendingCertificate:
    if not isinstance(cert, PendingCertificate):
        raise PendingError("certificate must be a PendingCertificate")
    if not isinstance(cert.cert_id, str) or not cert.cert_id or len(cert.cert_id) > 128:
        raise PendingError("cert_id must be a non-empty short string")
    if any(ord(ch) < 0x21 or ord(ch) > 0x7E or ch in "|" for ch in cert.cert_id):
        raise PendingError("cert_id must be printable and must not contain '|'")
    if not isinstance(cert.action_class, str) or cert.action_class not in ALLOWED_ACTION_CLASSES:
        if cert.action_class == "destruction":
            raise PendingError("destruction is not a pending-action class; it keeps the I9 path")
        raise PendingError("unknown action class")
    _hex_text(cert.action_digest, "action_digest", 64)
    _hex_text(cert.nonce, "nonce", 32)
    if not _is_int(cert.threshold) or not (2 <= cert.threshold <= MAX_THRESHOLD):
        raise PendingError(f"threshold must be an integer in 2..{MAX_THRESHOLD}")
    for name in ("created_epoch", "expiry_epoch", "veto_window"):
        if not _is_int(getattr(cert, name)) or getattr(cert, name) < 0:
            raise PendingError(f"{name} must be a non-negative integer")
    if cert.expiry_epoch <= cert.created_epoch:
        raise PendingError("expiry_epoch must be after created_epoch")
    if cert.veto_window < 0 or cert.veto_window >= cert.expiry_epoch - cert.created_epoch:
        raise PendingError("veto_window must be shorter than the certificate lifetime")
    if not isinstance(cert.vetoable, bool):
        raise PendingError("vetoable must be a bool")
    if cert.vetoable and cert.veto_window < 1:
        raise PendingError("a vetoable certificate must have a positive veto window")
    if not cert.vetoable and cert.veto_window != 0:
        raise PendingError("non-vetoable certificate must have veto_window 0")
    return cert


def make_certificate(
    *, action_class: str, action_digest: str, threshold: int, created_epoch: int,
    ttl_epochs: int, veto_window: int, vetoable: bool,
) -> PendingCertificate:
    if not _is_int(ttl_epochs) or ttl_epochs < 1:
        raise PendingError("ttl_epochs must be a positive integer")
    if not _is_int(created_epoch) or created_epoch < 0:
        raise PendingError("created_epoch must be a non-negative integer")
    if not isinstance(action_digest, str):
        raise PendingError("action_digest must be lowercase hex")
    cert = PendingCertificate(
        cert_id=secrets.token_hex(16),
        action_class=action_class,
        action_digest=_hex_text(action_digest.lower(), "action_digest", 64),
        nonce=secrets.token_hex(16),
        threshold=threshold,
        created_epoch=created_epoch,
        expiry_epoch=created_epoch + ttl_epochs,
        veto_window=veto_window,
        vetoable=vetoable,
    )
    return _validate_certificate(cert)


def canonical_json(value: object) -> bytes:
    try:
        return json.dumps(
            value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise PendingJournalError("journal value is not canonical JSON") from exc


def _record_mac(mac_key: bytes, seq: int, prev: str, op: str, payload: dict) -> str:
    body = {"seq": seq, "prev": prev, "op": op, "payload": payload}
    return hmac.new(
        mac_key, b"bubble-pending-journal-v1|" + canonical_json(body), hashlib.sha256
    ).hexdigest()


def _fsync_dir(path: pathlib.Path) -> None:
    """Best-effort directory fsync; not supported on Windows."""
    try:
        fd = os.open(str(path), os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


@contextmanager
def _journal_lock(path: pathlib.Path):
    key = os.path.normcase(os.path.abspath(str(path)))
    with _LOCKS_GUARD:
        lock = _LOCKS.setdefault(key, threading.RLock())
    with lock:
        if fcntl is None and msvcrt is None:  # pragma: no cover
            raise PendingJournalError("no OS file lock available; refusing journal access")
        lock_path = path.with_name(path.name + ".lock")
        fd = None
        handle = None
        locked = False
        try:
            try:
                fd = os.open(str(lock_path), os.O_RDWR | os.O_CREAT
                             | getattr(os, "O_NOFOLLOW", 0), 0o600)
                handle = os.fdopen(fd, "r+b")
                fd = None
            except OSError as exc:
                raise PendingJournalError("cannot open journal lock") from exc
            try:
                if fcntl is not None:
                    fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
                    locked = True
                else:  # pragma: no cover - Windows
                    handle.seek(0, os.SEEK_END)
                    if handle.tell() == 0:
                        handle.write(b"\0")
                        handle.flush()
                    while True:
                        try:
                            handle.seek(0)
                            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
                            break
                        except OSError:
                            time.sleep(0.02)
                    locked = True
            except OSError as exc:
                raise PendingJournalError("cannot lock journal") from exc
            yield
        finally:
            try:
                if locked and handle is not None:
                    if fcntl is not None:
                        fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
                    else:  # pragma: no cover - Windows
                        handle.seek(0)
                        msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
            finally:
                if handle is not None:
                    handle.close()
                elif fd is not None:
                    os.close(fd)


class PendingJournal:
    """Append-only HMAC journal with an anchored head and replayable state."""

    def __init__(self, path: pathlib.Path | str, *, mac_key: bytes,
                 anchor_path: pathlib.Path | str, expected_head: dict | None = None,
                 recover: bool = False):
        if not isinstance(recover, bool):
            raise PendingJournalError("recover must be a bool")
        self.path = pathlib.Path(os.path.abspath(str(path)))
        self.anchor_path = pathlib.Path(os.path.abspath(str(anchor_path)))
        if not isinstance(mac_key, (bytes, bytearray)) or len(mac_key) < 32:
            raise PendingJournalError("mac_key must be at least 32 bytes")
        self._mac_key = bytes(mac_key)
        if expected_head is not None:
            if type(expected_head) is not dict or set(expected_head) != {"seq", "mac"}:
                raise PendingJournalError("expected_head must be a seq/mac dict")
            if not _is_int(expected_head["seq"]) or expected_head["seq"] < 0:
                raise PendingJournalError("expected_head seq is malformed")
            try:
                _hex_text(expected_head["mac"], "expected head mac", 64)
            except PendingError as exc:
                raise PendingJournalError("expected_head mac is malformed") from exc
            self._expected_head = dict(expected_head)
        else:
            self._expected_head = None
        self._validate_paths()
        with _journal_lock(self.path):
            if recover:
                self._recover_anchor_locked()
                self._load()
            else:
                self._load()
                if not self.anchor_path.exists():
                    # Establish an empty anchor before the first append so a
                    # first-append crash still has a valid prefix to recover to.
                    self._write_anchor(0, _EMPTY_PREV)

    @classmethod
    def recover(cls, path: pathlib.Path | str, *, mac_key: bytes,
                anchor_path: pathlib.Path | str,
                expected_head: dict | None = None) -> "PendingJournal":
        """Open a journal after a crash between journal fsync and anchor replace.

        This is the fresh-process form of :meth:`recover_anchor`: the full
        chain is verified and the existing anchor must be a prefix of it before
        the anchor is rewritten. A missing anchor is refused when the journal
        is non-empty; the returned instance is then reopened with the normal
        anchor check.
        """
        return cls(
            path, mac_key=mac_key, anchor_path=anchor_path,
            expected_head=expected_head, recover=True,
        )

    def _validate_paths(self) -> None:
        if not self.path.parent.is_dir():
            raise PendingJournalError("journal parent directory does not exist")
        if not self.anchor_path.parent.is_dir():
            raise PendingJournalError("anchor parent directory does not exist")
        if os.path.islink(self.path) or os.path.islink(self.anchor_path):
            raise PendingJournalError("journal and anchor must not be symlinks")
        if self.path.exists() and not self.path.is_file():
            raise PendingJournalError("journal must be a regular file")
        if self.anchor_path.exists() and not self.anchor_path.is_file():
            raise PendingJournalError("anchor must be a regular file")
        if os.path.realpath(self.path) == os.path.realpath(self.anchor_path):
            raise PendingJournalError("anchor_path resolves to the journal path")
        if self.path.exists() and self.anchor_path.exists():
            try:
                pst, ast = os.stat(self.path), os.stat(self.anchor_path)
                if (pst.st_dev, pst.st_ino) == (ast.st_dev, ast.st_ino):
                    raise PendingJournalError("journal and anchor are the same file")
            except OSError as exc:
                raise PendingJournalError("cannot stat journal or anchor") from exc

    def _read_anchor(self) -> dict | None:
        if os.path.islink(self.anchor_path):
            raise PendingJournalError("anchor must not be a symlink")
        if not self.anchor_path.exists():
            return None
        try:
            fd = os.open(
                str(self.anchor_path),
                os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0),
            )
            try:
                chunks = []
                while True:
                    chunk = os.read(fd, 65536)
                    if not chunk:
                        break
                    chunks.append(chunk)
                    if sum(len(c) for c in chunks) > 65536:
                        raise PendingJournalError("anchor is too large")
            finally:
                os.close(fd)
            raw = json.loads(b"".join(chunks).decode("utf-8"))
        except PendingJournalError:
            raise
        except Exception as exc:
            raise PendingJournalError("anchor is malformed") from exc
        if type(raw) is not dict or set(raw) != {"seq", "mac"}:
            raise PendingJournalError("anchor fields are malformed")
        if not _is_int(raw["seq"]) or raw["seq"] < 0:
            raise PendingJournalError("anchor seq is malformed")
        _hex_text(raw["mac"], "anchor mac", 64)
        if raw["seq"] == 0 and raw["mac"] != _EMPTY_PREV:
            raise PendingJournalError("empty anchor must carry the empty MAC")
        return raw

    def _write_anchor(self, seq: int, mac: str) -> None:
        tmp = self.anchor_path.with_name(
            f"{self.anchor_path.name}.tmp.{os.getpid()}.{secrets.token_hex(8)}"
        )
        data = canonical_json({"seq": seq, "mac": mac})
        fd = None
        created_tmp = False
        try:
            try:
                fd = os.open(
                    str(tmp),
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL
                    | getattr(os, "O_NOFOLLOW", 0),
                    0o600,
                )
                created_tmp = True
            except OSError as exc:
                raise PendingJournalError("cannot create journal anchor temp file") from exc
            try:
                self._write_all(fd, data)
                os.fsync(fd)
            finally:
                os.close(fd)
                fd = None
            os.replace(tmp, self.anchor_path)
            created_tmp = False
            _fsync_dir(self.anchor_path.parent)
        except PendingJournalError:
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
            if created_tmp:
                try:
                    if tmp.exists() and not tmp.is_symlink():
                        tmp.unlink()
                except OSError:
                    pass
            raise
        except OSError as exc:
            if created_tmp:
                try:
                    if tmp.exists() and not tmp.is_symlink():
                        tmp.unlink()
                except OSError:
                    pass
            raise PendingJournalError("cannot write journal anchor") from exc

    def _load(self, *, check_anchor: bool = True) -> list[dict]:
        self._validate_paths()
        records: list[dict] = []
        if not self.path.exists():
            anchor = self._read_anchor()
            if anchor is not None and (anchor["seq"] != 0 or anchor["mac"] != _EMPTY_PREV):
                raise PendingJournalError("journal missing but anchor is non-empty")
            if self._expected_head is not None:
                expected_seq = self._expected_head.get("seq")
                expected_mac = self._expected_head.get("mac")
                if expected_seq != 0 or not isinstance(expected_mac, str) or not hmac.compare_digest(expected_mac, _EMPTY_PREV):
                    raise PendingJournalError("expected head is ahead of an empty journal")
            return records
        try:
            fd = os.open(
                str(self.path),
                os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0),
            )
            try:
                st_fd = os.fstat(fd)
                try:
                    st_path = os.lstat(self.path)
                except OSError as exc:
                    raise PendingJournalError("cannot stat journal") from exc
                if stat.S_ISLNK(st_path.st_mode):
                    raise PendingJournalError("journal must not be a symlink")
                if not stat.S_ISREG(st_fd.st_mode):
                    raise PendingJournalError("journal must be a regular file")
                if (st_fd.st_dev, st_fd.st_ino) != (st_path.st_dev, st_path.st_ino):
                    raise PendingJournalError("journal path changed while being read")
                chunks = []
                total = 0
                while True:
                    chunk = os.read(fd, 65536)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > _MAX_JOURNAL_BYTES:
                        raise PendingJournalError("journal exceeds maximum size")
                    chunks.append(chunk)
            finally:
                os.close(fd)
            raw_bytes = b"".join(chunks)
        except PendingJournalError:
            raise
        except OSError as exc:
            raise PendingJournalError("cannot read journal") from exc
        if len(raw_bytes) > _MAX_JOURNAL_BYTES:
            raise PendingJournalError("journal exceeds maximum size")
        lines = raw_bytes.splitlines()
        if any(len(line) > _MAX_LINE_BYTES for line in lines):
            raise PendingJournalError("journal line exceeds maximum size")
        prev = _EMPTY_PREV
        for expected_seq, line in enumerate(lines, 1):
            if not line.strip():
                raise PendingJournalError("blank journal line")
            try:
                rec = json.loads(line.decode("utf-8"))
            except Exception as exc:
                raise PendingJournalError("journal line is not JSON") from exc
            if type(rec) is not dict or set(rec) != {"seq", "prev", "op", "payload", "mac"}:
                raise PendingJournalError("journal record fields are malformed")
            if type(rec["seq"]) is not int or rec["seq"] != expected_seq or rec["prev"] != prev:
                raise PendingJournalError("journal chain sequence or previous MAC mismatch")
            if rec["op"] not in OPS or type(rec["payload"]) is not dict:
                raise PendingJournalError("journal operation or payload is malformed")
            _hex_text(rec["mac"], "record mac", 64)
            expected_mac = _record_mac(
                self._mac_key, rec["seq"], rec["prev"], rec["op"], rec["payload"]
            )
            if not hmac.compare_digest(rec["mac"], expected_mac):
                raise PendingJournalError("journal MAC mismatch")
            records.append(rec)
            prev = rec["mac"]
        anchor = self._read_anchor()
        head = records[-1] if records else None
        if check_anchor:
            if head is None:
                if anchor is not None and anchor["seq"] != 0:
                    raise PendingJournalError("journal empty but anchor is non-empty")
            else:
                if anchor is None:
                    raise PendingJournalError("non-empty journal has no anchor")
                if anchor["seq"] != head["seq"] or not hmac.compare_digest(anchor["mac"], head["mac"]):
                    raise PendingJournalError("journal head does not match anchor (truncation or rollback)")
        if self._expected_head is not None:
            current = {"seq": head["seq"], "mac": head["mac"]} if head else {"seq": 0, "mac": _EMPTY_PREV}
            if (type(self._expected_head.get("seq")) is not int
                    or self._expected_head["seq"] != current["seq"]
                    or not hmac.compare_digest(str(self._expected_head.get("mac", "")), current["mac"])):
                raise PendingJournalError("journal head does not match expected external head")
        return records

    def _recover_anchor_locked(self) -> dict:
        records = self._load(check_anchor=False)
        anchor = self._read_anchor()
        head = records[-1] if records else None
        if head is None:
            if anchor is not None and (anchor["seq"] != 0 or anchor["mac"] != _EMPTY_PREV):
                raise PendingJournalError("journal empty but anchor is non-empty")
            target_seq, target_mac = 0, _EMPTY_PREV
        else:
            if anchor is None:
                raise PendingJournalError(
                    "non-empty journal has no anchor; refusing recovery without a prefix"
                )
            if anchor["seq"] != 0:
                if anchor["seq"] > len(records) or not hmac.compare_digest(
                    records[anchor["seq"] - 1]["mac"], anchor["mac"]
                ):
                    raise PendingJournalError("anchor is not a prefix of the journal chain")
            elif anchor["mac"] != _EMPTY_PREV:
                raise PendingJournalError("empty anchor must carry the empty MAC")
            target_seq, target_mac = head["seq"], head["mac"]
        self._write_anchor(target_seq, target_mac)
        return {"seq": target_seq, "mac": target_mac}

    def recover_anchor(self) -> dict:
        """Re-anchor after a crash between a journal append and anchor replace.

        The complete chain is re-verified under the lock first. Recovery is
        refused unless an existing anchor is a prefix of that chain, so a
        deleted/replaced anchor cannot silently bless a different history.
        A fresh process that cannot construct a normal journal after such a
        crash uses :meth:`PendingJournal.recover` instead.
        """
        with _journal_lock(self.path):
            return self._recover_anchor_locked()

    def verify(self) -> dict:
        with _journal_lock(self.path):
            records = self._load()
        if records:
            return {"seq": records[-1]["seq"], "mac": records[-1]["mac"]}
        return {"seq": 0, "mac": _EMPTY_PREV}

    def records(self) -> list[dict]:
        with _journal_lock(self.path):
            return self._load()

    def _replay(self, records: list[dict]) -> dict:
        certs: dict[str, PendingCertificate] = {}
        issued_nonces: set[str] = set()
        vetoes: dict[str, set[str]] = {}
        finalized: dict[str, dict] = {}
        consumed_nonces: set[str] = set()
        rates: dict[str, int] = {}
        rate_epochs: dict[str, dict[int, int]] = {}
        for rec in records:
            op, payload = rec["op"], rec["payload"]
            if op == "cert":
                cert = PendingCertificate.from_dict(payload)
                if cert.cert_id in certs:
                    raise PendingJournalError("duplicate certificate in journal")
                if cert.nonce in issued_nonces or cert.nonce in consumed_nonces:
                    raise PendingJournalError("reused certificate nonce")
                certs[cert.cert_id] = cert
                issued_nonces.add(cert.nonce)
            elif op == "veto":
                if set(payload) != {"cert_id", "voter_id", "epoch"}:
                    raise PendingJournalError("veto payload is malformed")
                cert_id, voter_id = payload["cert_id"], payload["voter_id"]
                if cert_id not in certs:
                    raise PendingJournalError("veto references unknown certificate")
                cert = certs[cert_id]
                if cert_id in finalized:
                    raise PendingJournalError("veto after finalization")
                if not cert.vetoable:
                    raise PendingJournalError("veto on non-vetoable certificate")
                if not isinstance(voter_id, str) or not voter_id:
                    raise PendingJournalError("veto voter_id is malformed")
                if not _is_int(payload["epoch"]):
                    raise PendingJournalError("veto epoch is malformed")
                if not (cert.created_epoch <= payload["epoch"]
                        < cert.created_epoch + cert.veto_window):
                    raise PendingJournalError("veto epoch outside the veto window")
                if voter_id in vetoes.get(cert_id, set()):
                    raise PendingJournalError("duplicate veto by voter")
                vetoes.setdefault(cert_id, set()).add(voter_id)
            elif op == "finalize":
                if set(payload) != {"cert_id", "epoch", "accepted_count"}:
                    raise PendingJournalError("finalize payload is malformed")
                cert_id = payload["cert_id"]
                if cert_id not in certs:
                    raise PendingJournalError("finalize references unknown certificate")
                if cert_id in finalized:
                    raise PendingJournalError("finalize references unknown or already-finalized certificate")
                cert = certs[cert_id]
                if vetoes.get(cert_id):
                    raise PendingJournalError("finalize after veto")
                if not _is_int(payload["epoch"]):
                    raise PendingJournalError("finalize epoch is malformed")
                if payload["epoch"] < cert.created_epoch + cert.veto_window:
                    raise PendingJournalError("finalize before veto window elapsed")
                if payload["epoch"] >= cert.expiry_epoch:
                    raise PendingJournalError("finalize after certificate expiry")
                if (not _is_int(payload["accepted_count"])
                        or payload["accepted_count"] < cert.threshold
                        or payload["accepted_count"] > MAX_ACCEPTED_BREATHS):
                    raise PendingJournalError("finalize did not meet the certificate threshold")
                finalized[cert_id] = dict(payload)
                consumed_nonces.add(cert.nonce)
            elif op == "rate":
                if set(payload) != {"bucket", "epoch"} or not isinstance(payload["bucket"], str):
                    raise PendingJournalError("rate payload is malformed")
                if not _is_int(payload["epoch"]):
                    raise PendingJournalError("rate epoch is malformed")
                bucket = payload["bucket"]
                rates[bucket] = rates.get(bucket, 0) + 1
                per_epoch = rate_epochs.setdefault(bucket, {})
                per_epoch[payload["epoch"]] = per_epoch.get(payload["epoch"], 0) + 1
        return {
            "certificates": certs,
            "vetoes": vetoes,
            "finalized": finalized,
            "consumed_nonces": consumed_nonces,
            "rates": rates,
            "rate_epochs": rate_epochs,
        }

    def state(self) -> dict:
        """Replay records into certificates, vetoes, consumed nonces and rates."""
        return self._replay(self.records())

    def _write_all(self, fd: int, data: bytes) -> None:
        view = memoryview(data)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise PendingJournalError("short write to journal")
            view = view[written:]

    def append(self, op: str, payload: dict) -> dict:
        if op not in OPS:
            raise PendingJournalError("unknown journal operation")
        if type(payload) is not dict:
            raise PendingJournalError("journal payload must be a dict")
        # Validate canonicalisability before taking the lock.
        canonical_json(payload)
        with _journal_lock(self.path):
            records = self._load()
            seq = len(records) + 1
            prev = records[-1]["mac"] if records else _EMPTY_PREV
            mac = _record_mac(self._mac_key, seq, prev, op, payload)
            record = {"seq": seq, "prev": prev, "op": op, "payload": payload, "mac": mac}
            # Validate the candidate state under the same lock as the write so
            # a malformed append is refused before it can poison the journal
            # and a veto cannot interleave with a finalisation.
            self._replay(records + [record])
            line = canonical_json(record) + b"\n"
            if len(line) > _MAX_LINE_BYTES:
                raise PendingJournalError("journal record exceeds maximum size")
            old_size = self.path.stat().st_size if self.path.exists() else 0
            try:
                self._validate_paths()
                existed = self.path.exists()
                fd = os.open(
                    str(self.path),
                    os.O_WRONLY | os.O_CREAT | os.O_APPEND
                    | getattr(os, "O_NOFOLLOW", 0),
                    0o600,
                )
                try:
                    self._write_all(fd, line)
                    os.fsync(fd)
                finally:
                    os.close(fd)
                if not existed:
                    _fsync_dir(self.path.parent)
            except OSError as exc:
                raise PendingJournalError("cannot append journal record") from exc
            try:
                self._write_anchor(seq, mac)
            except Exception:
                try:
                    rfd = os.open(
                        str(self.path),
                        os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0),
                    )
                    try:
                        os.ftruncate(rfd, old_size)
                        os.fsync(rfd)
                    finally:
                        os.close(rfd)
                    _fsync_dir(self.path.parent)
                except OSError as rollback_exc:
                    raise PendingJournalError(
                        "anchor write failed and journal rollback failed; run recover_anchor()"
                    ) from rollback_exc
                raise
            return record
