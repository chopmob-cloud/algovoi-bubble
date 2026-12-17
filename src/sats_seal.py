# SPDX-License-Identifier: Apache-2.0
"""
Signed evidence ledger for the SATS pipeline.

Provides utilities to generate a keypair, add signed stage records, add signed
reproduction records, and verify the entire ledger against a public key,
a risk threshold, and optional reproduction requirements.

Trust model: every block is signed with one operator key. The distinct-host
reproduction rule is an operator-attested consistency check, not cryptographic
proof that a second operator or machine exists; one key holder can create
multiple host labels. Genuine independence needs separately held keys or an
external attestation root.
"""

from __future__ import annotations

import json

import sats_canon as C
import sats_limits as LIM
import sats_domain as D
import hashlib
import math
import os
import re
import tempfile
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.hazmat.primitives import serialization as ser

# --------------------------------------------------------------------------- #
# Public constants
# --------------------------------------------------------------------------- #

REQUIRED_STAGES = ["plan", "build", "test", "validate", "security", "hack", "bench"]

# --------------------------------------------------------------------------- #
# Exceptions
# --------------------------------------------------------------------------- #

class SealError(Exception):
    """Raised when the ledger file cannot be parsed or is structurally invalid."""
    pass

# --------------------------------------------------------------------------- #
# Helper utilities
# --------------------------------------------------------------------------- #

def _sha256_hex(data: bytes) -> str:
    """Return the SHA‑256 hex digest of *data*."""
    return hashlib.sha256(data).hexdigest()


def _sha512_hex(data: bytes) -> str:
    """Return the SHA‑512 hex digest of *data*."""
    return hashlib.sha512(data).hexdigest()


def _is_probability(value: Any) -> bool:
    """True only for a finite real number in [0, 1] (never a bool, NaN or infinity)."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    try:
        return math.isfinite(float(value)) and 0.0 <= value <= 1.0
    except (OverflowError, ValueError):
        return False


def _read_file_bytes(path: str) -> bytes:
    """Read a file as bytes; raise SealError if unreadable or above the size cap.

    The descriptor is checked with fstat before reading, and the read itself is bounded to one
    byte past the cap, so a file that grows or is swapped after the check still cannot be read
    into memory without limit.
    """
    try:
        with open(path, "rb") as f:
            try:
                LIM.check_artefact_size(os.fstat(f.fileno()).st_size)
            except LIM.LimitError as exc:
                raise SealError(str(exc)) from exc
            data = f.read(LIM.MAX_ARTEFACT_BYTES + 1)
    except SealError:
        raise
    except Exception as exc:
        # A missing or unreadable artefact is a failed check, never a traceback: verify() reports
        # reasons and must not raise because a file was moved away after the ledger was written.
        raise SealError(f"Unable to read file '{path}': {exc}") from exc
    if len(data) > LIM.MAX_ARTEFACT_BYTES:
        raise SealError("artefact exceeds the maximum of %d bytes" % LIM.MAX_ARTEFACT_BYTES)
    return data


def _canonical_bytes(claim: Dict[str, Any]) -> bytes:
    """Canonical JSON representation of a claim (without sig / block_hash)."""
    return json.dumps(
        claim,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")


def _load_last_block_hash(ledger_path: str) -> str:
    """Return the block_hash of the last line in *ledger_path* or genesis hash."""
    genesis = "0" * 128
    if not os.path.exists(ledger_path):
        return genesis
    try:
        LIM.check_ledger_size(os.path.getsize(ledger_path))
        with open(ledger_path, "r", encoding="utf-8") as f:
            last_line = None
            count = 0
            for line in f:
                line = line.strip()
                if line:
                    count += 1
                    LIM.check_block_count(count)
                    last_line = line
            if last_line is None:
                return genesis
            block = C.loads(last_line)
            return block["block_hash"]
    except Exception as exc:
        raise SealError(f"Failed to read ledger for previous hash: {exc}") from exc


def _check_append_limits(ledger_path: str, new_line: str, existing_count: int) -> None:
    """Refuse an append that would leave the ledger over its size or block caps."""
    existing_size = os.path.getsize(ledger_path) if os.path.exists(ledger_path) else 0
    try:
        LIM.check_ledger_size(existing_size + len((new_line + "\n").encode("utf-8")))
    except LIM.LimitError as exc:
        raise SealError(f"ledger would exceed size cap: {exc}") from exc
    try:
        LIM.check_block_count(existing_count + 1)
    except LIM.LimitError as exc:
        raise SealError(f"ledger would exceed block cap: {exc}") from exc


LEDGER_LOCK_TIMEOUT = 30.0
LEDGER_LOCK_OFFSET = LIM.MAX_LEDGER_BYTES + 1  # never overlaps any valid ledger bytes


@contextmanager
def _ledger_lock(ledger_path: str):
    """Serialize the read-tail/sign/append critical section across threads and processes."""
    fh = open(ledger_path, "a+b")
    try:
        if os.name == "nt":
            import msvcrt
            deadline = time.monotonic() + LEDGER_LOCK_TIMEOUT
            while True:
                fh.seek(LEDGER_LOCK_OFFSET)
                try:
                    msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
                    break
                except OSError as exc:
                    if time.monotonic() >= deadline:
                        raise SealError("timed out waiting for the ledger lock") from exc
                    time.sleep(0.05)
            try:
                yield
            finally:
                try:
                    fh.seek(LEDGER_LOCK_OFFSET)
                    msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
                except OSError:
                    pass
        else:
            import fcntl
            deadline = time.monotonic() + LEDGER_LOCK_TIMEOUT
            while True:
                try:
                    fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError as exc:
                    if time.monotonic() >= deadline:
                        raise SealError("timed out waiting for the ledger lock") from exc
                    time.sleep(0.05)
                except OSError as exc:
                    raise SealError("failed to acquire the ledger lock") from exc
            try:
                yield
            finally:
                try:
                    fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
                except OSError:
                    pass
    finally:
        fh.close()


def _ledger_root(ledger_path: str) -> str:
    """Return absolute path of the directory containing the ledger."""
    return os.path.abspath(os.path.dirname(ledger_path))


def _store_path(path: str, ledger_path: str) -> str:
    """
    Convert *path* to a relative, POSIX‑style path rooted at the ledger directory.
    If the absolute path lies outside the ledger root, raise SealError.
    """
    root = _ledger_root(ledger_path)
    abs_path = os.path.abspath(path)
    # Ensure the path is inside the ledger root, resolving symlinks so a link inside the root
    # cannot point at a file outside it.
    real_root = os.path.realpath(root)
    real_path = os.path.realpath(abs_path)
    if not (real_path == real_root or real_path.startswith(real_root + os.sep)):
        raise SealError("path outside ledger root")
    if not (abs_path == root or abs_path.startswith(root + os.sep)):
        raise SealError("path outside ledger root")
    rel = os.path.relpath(abs_path, root)
    # Store POSIX separators and enforce the same limits verify applies to stored paths; otherwise a
    # freshly sealed ledger is immediately unverifiable.
    stored = Path(rel).as_posix()
    try:
        LIM.check_path(stored)
    except LIM.LimitError as exc:
        raise SealError(f"invalid stored path: {exc}") from exc
    return stored


def _resolve_path(stored: Optional[str], ledger_path: str) -> Optional[str]:
    """
    Resolve a stored path (relative or absolute) to an absolute path.
    If the resolved path escapes the ledger root, return None to indicate failure.
    """
    if not isinstance(stored, str):
        return None
    root = _ledger_root(ledger_path)
    if os.path.isabs(stored):
        # Legacy blocks may carry an absolute path. Keep the same root confinement, but apply
        # limits to the root-relative suffix because a real temporary root can exceed the
        # stored-relative 260-character budget on its own.
        if len(stored) > 4096 or any(ord(ch) < 0x20 or ord(ch) == 0x7f for ch in stored):
            return None
        abs_path = os.path.abspath(stored)
        if not (abs_path == root or abs_path.startswith(root + os.sep)):
            return None
        rel = os.path.relpath(abs_path, root)
        if rel in (".", ""):
            return None
        try:
            LIM.check_path(Path(rel).as_posix())
        except LIM.LimitError:
            return None
    else:
        # The stored string is attacker-controlled data from the ledger. Rule it out before it
        # reaches the filesystem: traversal, absolute forms, drive letters, device names,
        # over-long segments.
        try:
            LIM.check_path(stored)
        except LIM.LimitError:
            return None
        # stored uses forward slashes; convert to OS path before joining
        abs_path = os.path.abspath(os.path.join(root, stored))
        if abs_path == root:
            return None
    # Verify it stays within the root at resolution time; realpath defeats a symlink inside
    # the root that points out. Callers that must resist a concurrent local filesystem racer
    # swapping a symlink between this check and open need descriptor-level confinement; the
    # trust model here assumes the ledger directory is not being mutated mid-verification.
    if not (abs_path == root or abs_path.startswith(root + os.sep)):
        return None
    real_root = os.path.realpath(root)
    real_path = os.path.realpath(abs_path)
    if not (real_path == real_root or real_path.startswith(real_root + os.sep)):
        return None
    if real_path == real_root:
        return None
    return abs_path

# --------------------------------------------------------------------------- #
# Key handling
# --------------------------------------------------------------------------- #

def write_keypair(dirpath: str) -> Tuple[str, str]:
    """
    Generate an ML‑DSA‑87 keypair, write PEM files into *dirpath* and return their paths.

    Files written:
        key.priv.pem – PKCS8, unencrypted
        key.pub.pem  – SubjectPublicKeyInfo
    """
    dir_path = Path(dirpath)
    dir_path.mkdir(parents=True, exist_ok=True)

    priv_key = mldsa.MLDSA87PrivateKey.generate()
    pub_key = priv_key.public_key()

    priv_bytes = priv_key.private_bytes(
        encoding=ser.Encoding.PEM,
        format=ser.PrivateFormat.PKCS8,
        encryption_algorithm=ser.NoEncryption(),
    )
    pub_bytes = pub_key.public_bytes(
        encoding=ser.Encoding.PEM,
        format=ser.PublicFormat.SubjectPublicKeyInfo,
    )

    # On POSIX the private key is written to a fresh private temporary inode (mkstemp creates
    # it 0600) in the same directory, fsynced, and atomically renamed over key.priv.pem. An
    # existing path — even a permissive 0644 file or a symlink planted at key.priv.pem — is
    # replaced rather than written through, so the private key is never readable by group or
    # other even for an instant and a symlink cannot redirect the write. On Windows the mode
    # argument and chmod only carry read-only semantics; ACL hardening is inherited from the
    # operator's profile directory. os.replace over an existing file closes the old inode
    # rather than following it.
    priv_path = dir_path / "key.priv.pem"
    pub_path = dir_path / "key.pub.pem"

    def _write_atomic(dest: Path, data: bytes, mode: Optional[int], prefix: str) -> None:
        fd, tmp_name = tempfile.mkstemp(prefix=prefix, suffix=".tmp", dir=str(dir_path))
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
            if mode is not None and os.name == "posix":
                os.chmod(tmp_name, mode)
            os.replace(tmp_name, str(dest))
        except BaseException:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise

    _write_atomic(priv_path, priv_bytes, 0o600, ".key.priv.")
    _write_atomic(pub_path, pub_bytes, 0o644, ".key.pub.")

    return str(priv_path), str(pub_path)


def load_priv_bytes(data: bytes, source: str = "<memory>") -> mldsa.MLDSA87PrivateKey:
    """Load a private key from PEM bytes already read under custody checks."""
    try:
        key = ser.load_pem_private_key(data, password=None)
        if not isinstance(key, mldsa.MLDSA87PrivateKey):
            raise TypeError("Loaded key is not MLDSA87PrivateKey")
        return key
    except Exception as exc:
        raise SealError(f"Failed to load private key from '{source}': {exc}") from exc


def load_priv(path: str) -> mldsa.MLDSA87PrivateKey:
    """Load a private key from a PEM file."""
    return load_priv_bytes(_read_file_bytes(path), path)


def load_pub(path: str) -> mldsa.MLDSA87PublicKey:
    """Load a public key from a PEM file."""
    data = _read_file_bytes(path)
    try:
        key = ser.load_pem_public_key(data)
        if not isinstance(key, mldsa.MLDSA87PublicKey):
            raise TypeError("Loaded key is not MLDSA87PublicKey")
        return key
    except Exception as exc:
        raise SealError(f"Failed to load public key from '{path}': {exc}") from exc


# --------------------------------------------------------------------------- #
# Ledger manipulation
# --------------------------------------------------------------------------- #

def add_stage(
    ledger_path: str,
    priv: mldsa.MLDSA87PrivateKey,
    *,
    stage: str,
    artifact_path: str,
    gate_cmd: str,
    gate_rc: int,
    gate_log_path: Optional[str] = None,
    model_id: str,
    host: str,
    residual_risk: float,
) -> Dict[str, Any]:
    """
    Append a signed block for *stage* to the ledger at *ledger_path*.

    Returns the full block dictionary that was written.
    """
    if stage not in REQUIRED_STAGES:
        raise ValueError(f"Invalid stage '{stage}'. Must be one of {REQUIRED_STAGES}")

    if not _is_probability(residual_risk):
        raise SealError("residual_risk must be a finite number in [0, 1]")
    if isinstance(gate_rc, bool) or not isinstance(gate_rc, int):
        raise SealError("gate_rc must be an integer")
    if not isinstance(host, str) or not host.strip():
        raise SealError("host must be a non-empty string")

    # Resolve and store paths relative to ledger root
    try:
        stored_artifact_path = _store_path(artifact_path, ledger_path)
        abs_artifact_path = os.path.abspath(artifact_path)
    except SealError:
        raise

    if gate_log_path is not None:
        try:
            stored_gate_log_path = _store_path(gate_log_path, ledger_path)
            abs_gate_log_path = os.path.abspath(gate_log_path)
        except SealError:
            raise
        # A log that is empty, or missing, is not evidence. Sealing one records a stage as passed on
        # nothing: the shipped 2026-12-01 pack has block 4 (security) with the sha256 of the empty
        # string. Refuse at the boundary rather than rely on the reader to notice.
        if not os.path.isfile(abs_gate_log_path):
            raise SealError(f"gate log does not exist: {gate_log_path}")
        if os.path.getsize(abs_gate_log_path) == 0:
            raise SealError(
                f"gate log is empty: {gate_log_path} — an empty transcript cannot record a passed stage")
    else:
        stored_gate_log_path = None
        abs_gate_log_path = None

    # Compute hashes
    subject_bytes = _read_file_bytes(abs_artifact_path)
    subject_sha256 = _sha256_hex(subject_bytes)

    if abs_gate_log_path is not None:
        gate_log_bytes = _read_file_bytes(abs_gate_log_path)
        gate_log_sha256 = _sha256_hex(gate_log_bytes)
    else:
        gate_log_sha256 = None

    # Timestamp in UTC ISO‑8601 ending with Z
    ts = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")

    with _ledger_lock(ledger_path):
        # Determine previous hash
        prev_hash = _load_last_block_hash(ledger_path)
        if not isinstance(prev_hash, str) or not re.fullmatch(r"[0-9a-f]{128}", prev_hash):
            raise SealError("previous block_hash must be 128 lowercase hex characters")

        # Determine index (0‑based)
        if not os.path.exists(ledger_path):
            index = 0
        else:
            with open(ledger_path, "r", encoding="utf-8") as f:
                index = sum(1 for line in f if line.strip())

        claim: Dict[str, Any] = {
            "index": index,
            "prev_hash": prev_hash,
            "stage": stage,
            "artifact_path": stored_artifact_path,
            "subject_sha256": subject_sha256,
            "gate_cmd": gate_cmd,
            "gate_rc": gate_rc,
            "gate_log_path": stored_gate_log_path,
            "gate_log_sha256": gate_log_sha256,
            "model_id": model_id,
            "host": host,
            "ts": ts,
            "residual_risk": residual_risk,
            # No explicit kind for backward compatibility
            "sig_domain": D.TAGS["block"],
        }

        canonical = _canonical_bytes(claim)
        sig_bytes = D.sign(priv, "block", canonical)
        sig_hex = sig_bytes.hex()

        block_hash = _sha512_hex(bytes.fromhex(prev_hash) + canonical + sig_bytes)

        block = {**claim, "sig": sig_hex, "block_hash": block_hash}
        line = json.dumps(block, sort_keys=True)
        _check_append_limits(ledger_path, line, index)

        with open(ledger_path, "a", encoding="utf-8", newline="\n") as f:
            f.write(line + "\n")

    return block


def add_reproduction(
    ledger_path: str,
    priv: mldsa.MLDSA87PrivateKey,
    *,
    stage: str,
    host: str,
    verdict: str,
    transcript_sha256: str,
    transcript_path: Optional[str] = None,
    model_id: str = "",
    note: str = "",
) -> Dict[str, Any]:
    """
    Append a signed reproduction block to the ledger.

    The block references the original stage block via ``subject_block`` and records the
    root-relative path to the transcript file. ``transcript_path`` is required at runtime: the
    Optional default exists only so a missing value is reported as a ValueError rather than a
    TypeError at the call site.

    Reproduction evidence is signed by the same operator key as the stage; the ``host`` value
    is an operator-attested label, not proof of a separate machine or key holder.
    """
    if stage not in REQUIRED_STAGES:
        raise ValueError(f"Invalid stage '{stage}'. Must be one of {REQUIRED_STAGES}")

    if verdict not in ("PASS", "FAIL"):
        raise ValueError("verdict must be 'PASS' or 'FAIL'")

    if not isinstance(host, str) or not host.strip():
        raise ValueError("host must be a non-empty string")

    if not isinstance(transcript_sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", transcript_sha256):
        raise ValueError("transcript_sha256 must be 64 lowercase hex characters")

    if transcript_path is None:
        raise ValueError("transcript_path is required for a reproduction block")

    # Resolve and store the required transcript path
    stored_transcript_path = _store_path(transcript_path, ledger_path)

    # Load ledger to find the subject stage block and compute index / prev_hash
    if not os.path.exists(ledger_path):
        raise ValueError("Ledger does not exist; cannot add reproduction without stage blocks")

    with _ledger_lock(ledger_path):
        try:
            LIM.check_ledger_size(os.path.getsize(ledger_path))
        except LIM.LimitError as exc:
            raise SealError(f"ledger refused: {exc}") from exc
        # Read all blocks with the strict canonical parser, as verify() does.
        blocks = []
        with open(ledger_path, "r", encoding="utf-8") as f:
            for line_no, raw in enumerate(f, start=1):
                raw = raw.strip()
                if not raw:
                    continue
                try:
                    LIM.check_block_count(len(blocks) + 1)
                except LIM.LimitError as exc:
                    raise SealError(f"ledger refused at line {line_no}: {exc}") from exc
                try:
                    blk = C.loads(raw)
                except C.CanonError as exc:
                    raise SealError(f"non-canonical ledger line at line {line_no}: {exc}") from exc
                if not isinstance(blk, dict):
                    raise SealError(f"ledger block at line {line_no} is not a JSON object")
                blocks.append(blk)

        # Find the stage block (first occurrence) and require the complete ordered stage sequence so a
        # reproduction cannot be appended into a ledger verify() would refuse as premature.
        stage_sequence = []
        subject_block_hash: Optional[str] = None
        for blk in blocks:
            kind = blk.get("kind", "stage")
            if kind == "stage":
                stage_sequence.append(blk.get("stage"))
            if kind == "stage" and blk.get("stage") == stage and subject_block_hash is None:
                subject_block_hash = blk.get("block_hash")
                if not isinstance(subject_block_hash, str) or not re.fullmatch(r"[0-9a-f]{128}", subject_block_hash):
                    raise SealError("stage block_hash must be 128 lowercase hex characters")
        if stage_sequence != REQUIRED_STAGES:
            raise ValueError(
                "cannot add a reproduction before the complete stage sequence is sealed")
        if subject_block_hash is None:
            raise ValueError(f"Stage '{stage}' not found in ledger")

        # A reproduction transcript must exist and match the claimed digest at seal time, just as
        # add_stage() hashes the real artifact and gate log instead of trusting caller-supplied values.
        abs_transcript = _resolve_path(stored_transcript_path, ledger_path)
        if abs_transcript is None or not os.path.isfile(abs_transcript):
            raise SealError(f"transcript_path does not exist: {transcript_path}")
        transcript_bytes = _read_file_bytes(abs_transcript)
        if not transcript_bytes:
            raise SealError(f"transcript_path is empty: {transcript_path}")
        if _sha256_hex(transcript_bytes) != transcript_sha256:
            raise ValueError("transcript_sha256 does not match the transcript file")

        # Determine previous hash (last block in ledger)
        prev_hash = _load_last_block_hash(ledger_path)
        if not isinstance(prev_hash, str) or not re.fullmatch(r"[0-9a-f]{128}", prev_hash):
            raise SealError("previous block_hash must be 128 lowercase hex characters")

        # Determine index (next line number)
        index = len(blocks)

        ts = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")

        claim: Dict[str, Any] = {
            "kind": "reproduction",
            "index": index,
            "prev_hash": prev_hash,
            "stage": stage,
            "subject_block": subject_block_hash,
            "host": host,
            "verdict": verdict,
            "transcript_sha256": transcript_sha256,
            "transcript_path": stored_transcript_path,
            "model_id": model_id,
            "ts": ts,
        }
        if note:
            claim["note"] = note
        claim["sig_domain"] = D.TAGS["block"]

        canonical = _canonical_bytes(claim)
        sig_bytes = D.sign(priv, "block", canonical)
        sig_hex = sig_bytes.hex()

        block_hash = _sha512_hex(bytes.fromhex(prev_hash) + canonical + sig_bytes)

        block = {**claim, "sig": sig_hex, "block_hash": block_hash}
        line = json.dumps(block, sort_keys=True)
        _check_append_limits(ledger_path, line, len(blocks))

        with open(ledger_path, "a", encoding="utf-8", newline="\n") as f:
            f.write(line + "\n")

    return block


# --------------------------------------------------------------------------- #
# Verification
# --------------------------------------------------------------------------- #

def verify(
    ledger_path: str,
    pub,
    *,
    tau: float = 0.05,
    require_reproductions: bool = False,
    min_reproductions: int = 1,
) -> Dict[str, Any]:
    """
    Verify the entire ledger.

    `pub` may be a loaded MLDSA87PublicKey or a path to a public-key PEM file. Passing the path was
    the mistake a lane made twice: verify() then "failed" for a key that was correct, which reads as
    forgery. The interface now accepts both, so the wrong call cannot produce a false accusation.

    require_reproductions and min_reproductions  count operator-attested PASS reproductions whose
    ``host`` string differs from the stage host and whose transcript exists and matches its hash.
    They do not prove a second independent operator/key holder: all blocks share one signing key
    and a key holder can supply several host labels. Use separate keys or an external trust root
    when independence must be cryptographic.

    Returns a dict with keys:
        ok (bool) – overall acceptance,
        checks (list) – per-block verification results, one entry per ledger block,
        risk (float) – computed cumulative risk,
        reasons (list) – human‑readable failure explanations.
    """
    if not _is_probability(tau):
        raise ValueError("tau must be a finite number in [0, 1]")
    if isinstance(min_reproductions, bool) or not isinstance(min_reproductions, int) or min_reproductions < 1:
        raise ValueError("min_reproductions must be a positive integer")
    if isinstance(pub, (str, bytes)) or hasattr(pub, "__fspath__"):
        pub = load_pub(os.fspath(pub))
    if not os.path.exists(ledger_path):
        raise SealError(f"Ledger file '{ledger_path}' does not exist")

    ledger_bytes = os.path.getsize(ledger_path)
    try:
        LIM.check_ledger_size(ledger_bytes)
    except LIM.LimitError as exc:
        return {"ok": False, "checks": [], "risk": 1.0,
                "reasons": [f"ledger refused before parsing: {exc}"]}

    # Load all blocks preserving order
    raw_blocks: List[Dict[str, Any]] = []
    try:
        with open(ledger_path, "r", encoding="utf-8") as f:
            for line_no, raw in enumerate(f, start=1):
                raw = raw.strip()
                if not raw:
                    continue
                try:
                    LIM.check_block_count(len(raw_blocks) + 1)
                except LIM.LimitError as exc:
                    return {"ok": False, "checks": [], "risk": 1.0,
                            "reasons": [f"ledger refused at line {line_no}: {exc}"]}
                try:
                    # strict parse: a duplicate key, NaN or non-object line is refused here
                    # rather than silently resolved by json.loads into a different value.
                    # sats_canon wraps JSONDecodeError in CanonError, so no JSONDecodeError
                    # can escape this call.
                    blk = C.loads(raw)
                except C.CanonError as exc:
                    return {"ok": False, "checks": [], "risk": 1.0,
                            "reasons": [f"non-canonical line at line {line_no}: {exc}"]}
                if not isinstance(blk, dict):
                    return {"ok": False, "checks": [], "risk": 1.0,
                            "reasons": [f"ledger line at line {line_no} is not a JSON object"]}
                raw_blocks.append(blk)
    except SealError:
        raise
    except Exception as exc:
        raise SealError(f"Failed to read ledger: {exc}") from exc

    if not raw_blocks:
        raise SealError("Ledger is empty")

    # Containers for results
    checks: List[Dict[str, Any]] = []
    reasons: List[str] = []

    # Tracking structures
    prev_hash_expected = "0" * 128
    stage_order_seen: List[str] = []
    stage_blocks: Dict[str, Dict[str, Any]] = {}   # stage -> block (original)
    residuals: List[float] = []

    # For reproduction counting
    repro_counts: Dict[str, int] = {s: 0 for s in REQUIRED_STAGES}
    repro_hosts: Dict[str, set] = {s: set() for s in REQUIRED_STAGES}
    stage_hosts: Dict[str, str] = {}

    # State flags
    stages_completed = False   # becomes True after we have seen all REQUIRED_STAGES in order

    # Iterate over blocks
    for blk in raw_blocks:
        idx = blk.get("index")
        kind = blk.get("kind", "stage")   # missing kind => stage (backward compatibility)

        # Basic structural validation (missing keys)
        missing_keys = [k for k in ("block_hash", "sig", "prev_hash") if k not in blk]
        block_ok = True
        block_reasons: List[str] = []

        if missing_keys:
            block_ok = False
            block_reasons.append(f"block missing required key(s) {missing_keys} at index {idx}")

        # Verify prev_hash chain (if present)
        if "prev_hash" in blk and blk.get("prev_hash") != prev_hash_expected:
            block_ok = False
            block_reasons.append(f"prev_hash mismatch at index {idx}")

        # Verify block_hash recompute and signature (if possible)
        if "sig" in blk and "prev_hash" in blk and "block_hash" in blk:
            try:
                claim = {k: blk[k] for k in blk if k not in ("sig", "block_hash")}
                canonical = _canonical_bytes(claim)
                sig_hex = blk["sig"]
                sig_bytes = bytes.fromhex(sig_hex)
                if sig_bytes.hex() != sig_hex:
                    block_ok = False
                    block_reasons.append(f"non-canonical signature hex at index {idx}")
                recomputed_hash = _sha512_hex(bytes.fromhex(blk["prev_hash"]) + canonical + sig_bytes)
                if recomputed_hash != blk["block_hash"]:
                    block_ok = False
                    block_reasons.append(f"block_hash mismatch at index {idx}")
                # Signature verification. Blocks sealed from E2 on carry a domain tag inside the
                # signed claim; pre-E2 blocks have no tag and are verified the legacy way, because
                # their hashes are already committed to the archive and cannot be re-signed.
                claimed_domain = blk.get("sig_domain")
                if claimed_domain is None:
                    try:
                        pub.verify(sig_bytes, canonical)
                    except Exception:
                        block_ok = False
                        block_reasons.append(f"signature verification failed at index {idx}")
                elif claimed_domain != D.TAGS["block"]:
                    block_ok = False
                    block_reasons.append(
                        f"sig_domain {claimed_domain!r} is not the block domain at index {idx}")
                elif not D.verify(pub, "block", canonical, sig_bytes):
                    block_ok = False
                    block_reasons.append(
                        f"domain signature verification failed at index {idx}")
            except Exception as exc:
                block_ok = False
                block_reasons.append(f"hash/recompute error at index {idx}: {exc}")

        # Process according to kind
        if kind == "stage":
            # Resolve artifact_path
            stored_artifact_path = blk.get("artifact_path")
            resolved_artifact_path = _resolve_path(stored_artifact_path, ledger_path)
            if resolved_artifact_path is None:
                block_ok = False
                block_reasons.append(f"artifact_path escapes ledger root at index {idx}")
            else:
                try:
                    artifact_bytes = _read_file_bytes(resolved_artifact_path)
                    cur_sha = _sha256_hex(artifact_bytes)
                    if cur_sha != blk.get("subject_sha256"):
                        block_ok = False
                        block_reasons.append(f"artifact hash mismatch at index {idx}")
                except SealError as exc:
                    block_ok = False
                    block_reasons.append(str(exc))

            # 6. gate_rc == 0 (strict integer; False must not pass as zero)
            gate_rc = blk.get("gate_rc")
            if isinstance(gate_rc, bool) or not isinstance(gate_rc, int) or gate_rc != 0:
                block_ok = False
                block_reasons.append(f"gate_rc invalid or non‑zero at index {idx}")

            # 7. gate log hash if present
            gl_path_stored = blk.get("gate_log_path")
            gl_sha_stored = blk.get("gate_log_sha256")
            if gl_path_stored is not None:
                resolved_gl_path = _resolve_path(gl_path_stored, ledger_path)
                if resolved_gl_path is None:
                    block_ok = False
                    block_reasons.append(f"gate_log_path escapes ledger root at index {idx}")
                else:
                    try:
                        gl_bytes = _read_file_bytes(resolved_gl_path)
                        if len(gl_bytes) == 0:
                            block_ok = False
                            block_reasons.append(f"gate log is empty at index {idx}")
                        else:
                            cur_gl_sha = _sha256_hex(gl_bytes)
                            if cur_gl_sha != gl_sha_stored:
                                block_ok = False
                                block_reasons.append(f"gate log hash mismatch at index {idx}")
                    except SealError as exc:
                        block_ok = False
                        block_reasons.append(str(exc))
            else:
                if gl_sha_stored is not None:
                    block_ok = False
                    block_reasons.append(f"gate_log_sha256 should be null when path is null at index {idx}")

            # Record stage order and data; stage must be a known string before it is a dict key.
            stage_name = blk.get("stage")
            stage_host = blk.get("host")
            if not isinstance(stage_host, str) or not stage_host.strip():
                block_ok = False
                block_reasons.append(f"invalid host in stage at index {idx}")
            if not isinstance(stage_name, str) or stage_name not in REQUIRED_STAGES:
                block_ok = False
                block_reasons.append(f"invalid stage {stage_name!r} at index {idx}")
                stage_order_seen.append("")
            else:
                stage_order_seen.append(stage_name)
                stage_blocks[stage_name] = blk
                if isinstance(stage_host, str) and stage_host.strip():
                    stage_hosts[stage_name] = stage_host
            residual = blk.get("residual_risk")
            if not _is_probability(residual):
                block_ok = False
                block_reasons.append(f"invalid residual_risk at index {idx}: must be in [0, 1]")
            else:
                residuals.append(float(residual))

        elif kind == "reproduction":
            # Reproduction‑specific validation
            if not stages_completed:
                block_ok = False
                block_reasons.append(f"reproduction before stage sequence completed at index {idx}")

            repro_stage = blk.get("stage")
            if not isinstance(repro_stage, str) or repro_stage not in REQUIRED_STAGES:
                block_ok = False
                block_reasons.append(f"invalid stage '{repro_stage}' in reproduction at index {idx}")
                expected_subject = None
            else:
                expected_subject = stage_blocks.get(repro_stage, {}).get("block_hash")

            subject_block = blk.get("subject_block")
            if expected_subject is None:
                block_ok = False
                block_reasons.append(f"subject stage '{repro_stage}' not found for reproduction at index {idx}")
            elif subject_block != expected_subject:
                block_ok = False
                block_reasons.append(f"subject_block mismatch for reproduction at index {idx}")

            verdict = blk.get("verdict")
            if verdict not in ("PASS", "FAIL"):
                block_ok = False
                block_reasons.append(f"invalid verdict '{verdict}' in reproduction at index {idx}")

            repro_host = blk.get("host")
            if not isinstance(repro_host, str) or not repro_host.strip():
                block_ok = False
                block_reasons.append(f"invalid host in reproduction at index {idx}")

            transcript = blk.get("transcript_sha256")
            if not isinstance(transcript, str) or not re.fullmatch(r"[0-9a-f]{64}", transcript):
                block_ok = False
                block_reasons.append(f"invalid transcript_sha256 in reproduction at index {idx}")

            transcript_path_stored = blk.get("transcript_path")
            if transcript_path_stored is None:
                block_ok = False
                block_reasons.append(
                    f"transcript_path missing in reproduction at index {idx}"
                )
            else:
                resolved_transcript_path = _resolve_path(transcript_path_stored, ledger_path)
                if resolved_transcript_path is None:
                    block_ok = False
                    block_reasons.append(
                        f"transcript_path escapes ledger root for stage '{repro_stage}' at index {idx}"
                    )
                elif not os.path.exists(resolved_transcript_path):
                    block_ok = False
                    block_reasons.append(
                        f"transcript file missing for stage '{repro_stage}' host '{blk.get('host')}'"
                    )
                else:
                    try:
                        file_bytes = _read_file_bytes(resolved_transcript_path)
                        if len(file_bytes) == 0:
                            block_ok = False
                            block_reasons.append(
                                f"transcript file is empty for stage '{repro_stage}' host '{blk.get('host')}'"
                            )
                        else:
                            file_hash = _sha256_hex(file_bytes)
                            if file_hash != transcript:
                                block_ok = False
                                block_reasons.append(
                                    f"transcript hash mismatch for stage '{repro_stage}' host '{blk.get('host')}'"
                                )
                    except SealError as exc:
                        block_ok = False
                        block_reasons.append(str(exc))

            # Count operator-attested PASS reproductions from distinct alternate host labels,
            # only when the original stage host is itself valid and present.
            if (block_ok and isinstance(repro_stage, str) and repro_stage in REQUIRED_STAGES
                    and verdict == "PASS" and isinstance(repro_host, str) and repro_host.strip()):
                orig_host = stage_hosts.get(repro_stage)
                if (isinstance(orig_host, str) and orig_host.strip()
                        and repro_host != orig_host and repro_host not in repro_hosts[repro_stage]):
                    repro_hosts[repro_stage].add(repro_host)
                    repro_counts[repro_stage] += 1

        else:
            # Unknown kind – generic block, already validated chain & signatures above.
            pass

        # Append a check entry for *every* block
        checks.append({
            "index": idx,
            "kind": kind,
            "stage": blk.get("stage"),
            "ok": block_ok,
        })

        # Update chain expectation for next block
        if "block_hash" in blk:
            prev_hash_expected = blk["block_hash"]
        else:
            prev_hash_expected = None

        # After processing, check if stage sequence is now complete
        if not stages_completed and stage_order_seen == REQUIRED_STAGES:
            stages_completed = True

        if not block_ok:
            reasons.extend(block_reasons)

    # Stage order validation (only relevant for stage blocks)
    if stage_order_seen != REQUIRED_STAGES:
        reasons.append(f"Stage order invalid: expected {REQUIRED_STAGES}, got {stage_order_seen}")

    # Reproduction requirement checks
    if require_reproductions:
        if not stages_completed:
            reasons.append("Ledger does not contain a complete stage sequence")
        for stg in REQUIRED_STAGES:
            cnt = repro_counts.get(stg, 0)
            if cnt < min_reproductions:
                reasons.append(
                    f"stage '{stg}' has {cnt} distinct-host reproduction(s); need {min_reproductions}"
                )

    # Risk calculation (only from stage residuals)
    if residuals:
        prod = math.prod([1.0 - r for r in residuals])
        risk = 1.0 - prod
    else:
        risk = 0.0

    # Overall decision: any reason (including reproduction policy failures) makes it False
    overall_ok = (risk <= tau) and all(chk["ok"] for chk in checks) and (stage_order_seen == REQUIRED_STAGES) and (not reasons)

    if risk > tau:
        reasons.append(f"Cumulative risk {risk:.6f} exceeds threshold {tau}")

    return {
        "ok": overall_ok,
        "checks": checks,
        "risk": risk,
        "reasons": reasons,
    }
