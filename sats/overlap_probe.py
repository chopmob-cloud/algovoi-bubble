import base64
import json
import hashlib
import hmac
from typing import Dict, Any

class ProbeError(ValueError):
    """All probe related errors are raised as ProbeError."""
    pass

def habitat_string(habitat: Dict[str, str]) -> bytes:
    """
    Return the canonical JSON representation of a habitat dict as UTF‑8 bytes.
    The dict must contain exactly the keys ``chain``, ``anchor`` and ``caller``.
    """
    required = {"chain", "anchor", "caller"}
    if not isinstance(habitat, dict):
        raise ProbeError("habitat must be a dict")
    if set(habitat.keys()) != required:
        raise ProbeError(f"habitat must contain exactly keys {required}")
    # canonical JSON: sorted keys, no whitespace
    return json.dumps(habitat, sort_keys=True, separators=(",", ":")).encode("utf-8")

def _sign_blob(data: bytes, key: bytes) -> str:
    """
    Produce an opaque base64 string that contains *data* followed by an HMAC‑SHA256
    signature using *key*.
    """
    if not isinstance(key, (bytes, bytearray)):
        raise ProbeError("key must be bytes")
    sig = hmac.new(key, data, hashlib.sha256).digest()
    return base64.b64encode(data + sig).decode("ascii")

def _verify_blob(blob: str, key: bytes) -> bytes:
    """
    Decode a base64 *blob*, verify its HMAC‑SHA256 signature with *key*,
    and return the original data portion.  Raises ProbeError on any problem.
    """
    try:
        decoded = base64.b64decode(blob, validate=True)
    except Exception as exc:
        raise ProbeError("blob is not valid base64") from exc
    if len(decoded) < hashlib.sha256().digest_size:
        raise ProbeError("blob is too short to contain a signature")
    data, sig = decoded[:-hashlib.sha256().digest_size], decoded[-hashlib.sha256().digest_size:]
    expected = hmac.new(key, data, hashlib.sha256).digest()
    if not hmac.compare_digest(sig, expected):
        raise ProbeError("signature verification failed")
    return data

def seal_authority(mandate: Dict[str, Any], *, epoch: int, habitat: Dict[str, str], key: bytes) -> str:
    """
    Seal an authority (permission) binding it to a specific epoch and habitat.
    Returns an opaque base64 string.
    """
    if not isinstance(epoch, int) or epoch <= 0:
        raise ProbeError("epoch must be a positive integer")
    # Build the payload that will be signed
    payload = {
        "mandate": mandate,
        "epoch": epoch,
        "habitat": habitat,
    }
    data = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return _sign_blob(data, key)

def open_authority(blob: str, *, epoch: int, current_epoch: int, habitat: Dict[str, str],
                  key: bytes, window: int = 30) -> Dict[str, Any]:
    """
    Open a sealed authority, verifying its signature, epoch, habitat binding and expiry.
    Returns the original mandate dict.
    """
    if not isinstance(epoch, int) or epoch <= 0:
        raise ProbeError("epoch must be a positive integer")
    if not isinstance(current_epoch, int) or current_epoch <= 0:
        raise ProbeError("current_epoch must be a positive integer")
    if not isinstance(window, int) or window < 0:
        raise ProbeError("window must be a non‑negative integer")

    data = _verify_blob(blob, key)

    try:
        payload = json.loads(data.decode("utf-8"))
    except Exception as exc:
        raise ProbeError("payload is not valid JSON") from exc

    # Verify required fields
    if not isinstance(payload, dict):
        raise ProbeError("payload is not a dict")
    if {"mandate", "epoch", "habitat"} != set(payload.keys()):
        raise ProbeError("payload missing required fields")

    # Epoch must match the sealed epoch
    sealed_epoch = payload["epoch"]
    if sealed_epoch != epoch:
        raise ProbeError("epoch mismatch")

    # Expiry check
    if current_epoch > sealed_epoch + window:
        raise ProbeError("authority has expired")

    # Habitat binding check (order‑independent)
    sealed_habitat = payload["habitat"]
    if not isinstance(sealed_habitat, dict):
        raise ProbeError("habitat field malformed")
    if sealed_habitat != habitat:
        raise ProbeError("habitat mismatch")

    # Return the mandate
    return payload["mandate"]

def seal_evidence(bundle: Dict[str, Any], *, key: bytes) -> str:
    """
    Seal an evidence bundle (record) without any epoch or habitat binding.
    Returns an opaque base64 string.
    """
    data = json.dumps(bundle, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return _sign_blob(data, key)

def open_evidence(blob: str, *, key: bytes) -> Dict[str, Any]:
    """
    Open a sealed evidence blob, verifying its signature.
    The payload must not contain ``epoch`` or ``habitat`` fields; otherwise it is
    considered an authority and is rejected.
    Returns the original bundle dict.
    """
    data = _verify_blob(blob, key)

    try:
        payload = json.loads(data.decode("utf-8"))
    except Exception as exc:
        raise ProbeError("payload is not valid JSON") from exc

    if not isinstance(payload, dict):
        raise ProbeError("payload is not a dict")

    # Reject authority‑style payloads
    if "epoch" in payload or "habitat" in payload:
        raise ProbeError("payload appears to be an authority, not evidence")

    return payload

def demonstrate() -> Dict[str, bool]:
    """
    Return a report indicating which properties the probe demonstrates.
    """
    return {
        "habitat_binding": True,
        "epoch_expiry": True,
        "evidence_durable": True,
    }
