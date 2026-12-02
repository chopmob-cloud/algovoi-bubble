import json
import random
import sys
from typing import Dict, List

import sats_vectors as V

class RefParseError(Exception):
    """Raised when the envelope does not conform to the SATS wire format."""
    pass

def _read_exact(buf: memoryview, offset: int, length: int) -> bytes:
    if offset + length > len(buf):
        raise RefParseError("unexpected end of data")
    return buf[offset:offset + length].tobytes()

def parse(blob: bytes) -> Dict:
    """
    Parse a SATS envelope according to the wire format.

    Returns a dict with keys:
        version, suite, sender, recipient, seq, timestamp,
        txn_id, payload, sig
    """
    buf = memoryview(blob)
    i = 0
    total_len = len(buf)

    # version
    if total_len - i < 1:
        raise RefParseError("missing version")
    version = buf[i]
    i += 1
    if version != 1:
        raise RefParseError(f"unsupported version {version}")

    # suite (length-prefixed UTF-8)
    if total_len - i < 4:
        raise RefParseError("missing suite length")
    suite_len = int.from_bytes(buf[i:i+4], "big")
    i += 4
    if total_len - i < suite_len:
        raise RefParseError("suite length exceeds buffer")
    suite_bytes = buf[i:i+suite_len]
    i += suite_len
    try:
        suite = suite_bytes.tobytes().decode("utf-8")
    except UnicodeDecodeError as e:
        raise RefParseError("suite not valid UTF-8") from e

    # sender (16 bytes)
    sender = _read_exact(buf, i, 16)
    i += 16

    # recipient (16 bytes)
    recipient = _read_exact(buf, i, 16)
    i += 16

    # seq (8 bytes)
    if total_len - i < 8:
        raise RefParseError("missing seq")
    seq = int.from_bytes(buf[i:i+8], "big")
    i += 8

    # timestamp (8 bytes)
    if total_len - i < 8:
        raise RefParseError("missing timestamp")
    timestamp = int.from_bytes(buf[i:i+8], "big")
    i += 8

    # txn_id (16 bytes)
    txn_id = _read_exact(buf, i, 16)
    i += 16

    # payload (length-prefixed, max 1 MiB)
    if total_len - i < 4:
        raise RefParseError("missing payload length")
    payload_len = int.from_bytes(buf[i:i+4], "big")
    i += 4
    if payload_len > 1048576:
        raise RefParseError("payload length exceeds maximum")
    if total_len - i < payload_len:
        raise RefParseError("payload length exceeds buffer")
    payload = buf[i:i+payload_len].tobytes()
    i += payload_len

    # sig (length-prefixed, max 8192)
    if total_len - i < 4:
        raise RefParseError("missing sig length")
    sig_len = int.from_bytes(buf[i:i+4], "big")
    i += 4
    if sig_len > 8192:
        raise RefParseError("sig length exceeds maximum")
    if total_len - i < sig_len:
        raise RefParseError("sig length exceeds buffer")
    sig = buf[i:i+sig_len].tobytes()
    i += sig_len

    # No trailing bytes
    if i != total_len:
        raise RefParseError("trailing bytes after envelope")

    return {
        "version": version,
        "suite": suite,
        "sender": sender,
        "recipient": recipient,
        "seq": seq,
        "timestamp": timestamp,
        "txn_id": txn_id,
        "payload": payload,
        "sig": sig,
    }

def differential(n: int, seed: int = 20261202) -> Dict:
    """
    Perform a differential sweep against sats_core.decode_envelope.

    Returns a report dict with keys:
        checked, accepted, refused, disagreements
    """
    rng = random.Random(seed)
    golden_cases = V.golden()
    core_mod = __import__("sats_core")
    core_decode = core_mod.decode_envelope

    report = {
        "checked": n,
        "accepted": 0,
        "refused": 0,
        "disagreements": [],
    }

    for _ in range(n):
        case = rng.choice(golden_cases)
        original_blob = bytearray.fromhex(case["hex"])
        flips = []
        num_flips = rng.randint(1, 3)
        for _ in range(num_flips):
            pos = rng.randint(0, len(original_blob) - 1)
            old = original_blob[pos]
            new = rng.randint(0, 255)
            original_blob[pos] = new
            flips.append({"pos": pos, "old": old, "new": new})
        mutated = bytes(original_blob)

        # Core result
        try:
            core_res = core_decode(mutated)
            core_ok = True
            core_exc = None
        except Exception as e:
            core_res = None
            core_ok = False
            core_exc = type(e).__name__

        # Ref result
        try:
            ref_res = parse(mutated)
            ref_ok = True
            ref_exc = None
        except Exception as e:
            ref_res = None
            ref_ok = False
            ref_exc = type(e).__name__

        # Determine agreement
        if core_ok and ref_ok:
            if core_res == ref_res:
                report["accepted"] += 1
                continue  # agreement
            else:
                # disagreement: both accepted but differ
                mismatched = [k for k in core_res if core_res.get(k) != ref_res.get(k)]
                report["disagreements"].append({
                    "case": case.get("id", "?"),
                    "flips": flips,
                    "core": "ok",
                    "ref": "ok",
                    "mismatched_fields": mismatched,
                })
        elif not core_ok and not ref_ok:
            report["refused"] += 1
            continue  # agreement on refusal
        else:
            # one succeeded, the other failed
            report["disagreements"].append({
                "case": case.get("id", "?"),
                "flips": flips,
                "core": "ok" if core_ok else core_exc,
                "ref": "ok" if ref_ok else ref_exc,
            })

        if len(report["disagreements"]) >= 20:
            # we have enough to report; continue counting but stop storing more details
            continue

    return report

def main() -> None:
    report = differential(5000, seed=20261202)
    print(json.dumps(report, default=str))
    sys.exit(0 if not report["disagreements"] else 1)

if __name__ == "__main__":
    main()
