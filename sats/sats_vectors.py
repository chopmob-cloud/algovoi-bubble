import json
import sys
import random
import sats_core as C

# Helper to create deterministic random bytes
def _randbytes(rnd, n):
    return bytes(rnd.getrandbits(8) for _ in range(n))

def golden():
    """
    Return a list of pinned golden envelope vectors.
    Each entry is a dict with keys:
        id, why, hex, fields
    """
    defaults = {
        "suite": "a",
        "sender": b"\x00" * 16,
        "recipient": b"\x00" * 16,
        "txn_id": b"\x00" * 16,
        "seq": 0,
        "timestamp": 0,
        "payload": b"",
        "sig": b"",
    }

    cases = []

    # 1. empty payload & sig, zero seq/timestamp, suite "a"
    fields1 = defaults.copy()
    fields1["suite"] = "a"
    blob1 = C.encode_envelope(fields1)
    decoded1 = C.decode_envelope(blob1)
    cases.append({
        "id": "empty-all-zero",
        "why": "covers empty payload and signature with zero sequence and timestamp",
        "hex": blob1.hex(),
        "fields": decoded1,
    })

    # 2. 1‑byte payload, empty sig, max seq, zero timestamp, suite "b"
    fields2 = defaults.copy()
    fields2.update({
        "suite": "b",
        "payload": b"\x01",
        "seq": 0xFFFFFFFFFFFFFFFF,
    })
    blob2 = C.encode_envelope(fields2)
    decoded2 = C.decode_envelope(blob2)
    cases.append({
        "id": "one-byte-payload",
        "why": "covers minimal non‑empty payload with maximum sequence number",
        "hex": blob2.hex(),
        "fields": decoded2,
    })

    # 3. max payload (4096 bytes), empty sig, zero seq, max timestamp, suite "c"
    payload3 = b"\x55" * 4096
    fields3 = defaults.copy()
    fields3.update({
        "suite": "c",
        "payload": payload3,
        "timestamp": 0xFFFFFFFFFFFFFFFF,
    })
    blob3 = C.encode_envelope(fields3)
    decoded3 = C.decode_envelope(blob3)
    cases.append({
        "id": "max-payload",
        "why": "covers maximum allowed payload size with maximum timestamp",
        "hex": blob3.hex(),
        "fields": decoded3,
    })

    # 4. empty payload, 1‑byte sig, zero seq/timestamp, suite "d"
    fields4 = defaults.copy()
    fields4.update({
        "suite": "d",
        "sig": b"\xFF",
    })
    blob4 = C.encode_envelope(fields4)
    decoded4 = C.decode_envelope(blob4)
    cases.append({
        "id": "one-byte-sig",
        "why": "covers minimal non‑empty signature with empty payload",
        "hex": blob4.hex(),
        "fields": decoded4,
    })

    # 5. empty payload, max sig (8192 bytes), max seq/timestamp, suite "e"
    sig5 = b"\xAA" * 8192
    fields5 = defaults.copy()
    fields5.update({
        "suite": "e",
        "sig": sig5,
        "seq": 0xFFFFFFFFFFFFFFFF,
        "timestamp": 0xFFFFFFFFFFFFFFFF,
    })
    blob5 = C.encode_envelope(fields5)
    decoded5 = C.decode_envelope(blob5)
    cases.append({
        "id": "max-sig",
        "why": "covers maximum allowed signature size with maximum sequence and timestamp",
        "hex": blob5.hex(),
        "fields": decoded5,
    })

    # 6. suite of length 1 character (different from previous)
    fields6 = defaults.copy()
    fields6.update({
        "suite": "Z",
    })
    blob6 = C.encode_envelope(fields6)
    decoded6 = C.decode_envelope(blob6)
    cases.append({
        "id": "suite-1char",
        "why": "covers shortest suite identifier of one character",
        "hex": blob6.hex(),
        "fields": decoded6,
    })

    # 7. suite of length 32 characters
    suite32 = "x" * 32
    fields7 = defaults.copy()
    fields7.update({
        "suite": suite32,
    })
    blob7 = C.encode_envelope(fields7)
    decoded7 = C.decode_envelope(blob7)
    cases.append({
        "id": "suite-32char",
        "why": "covers longest suite identifier of thirty‑two characters",
        "hex": blob7.hex(),
        "fields": decoded7,
    })

    # 8. mixed small payload and sig, typical seq/timestamp, suite "mix"
    fields8 = defaults.copy()
    fields8.update({
        "suite": "mix",
        "payload": b"\x00\x01",
        "sig": b"\x02\x03",
        "seq": 12345,
        "timestamp": 67890,
    })
    blob8 = C.encode_envelope(fields8)
    decoded8 = C.decode_envelope(blob8)
    cases.append({
        "id": "mix",
        "why": "covers mixed small payload and signature with typical sequence and timestamp",
        "hex": blob8.hex(),
        "fields": decoded8,
    })

    # Ensure at least 8 cases (we have exactly 8)
    return cases

def conform(n: int, seed: int = 20261202) -> dict:
    rnd = random.Random(seed)

    # Fixed suite list for random generation
    suite_list = ["A", "B", "C", "D", "E", "suite32_" + "y" * 26]  # last entry length 32

    mismatched = 0
    mismatch_examples = []

    for i in range(n):
        suite = rnd.choice(suite_list)
        sender = _randbytes(rnd, 16)
        recipient = _randbytes(rnd, 16)
        txn_id = _randbytes(rnd, 16)
        seq = rnd.randrange(0, 1 << 64)
        timestamp = rnd.randrange(0, 1 << 64)
        payload_len = rnd.randrange(0, 4097)  # 0..4096
        payload = _randbytes(rnd, payload_len)
        sig_len = rnd.randrange(0, 8193)      # 0..8192
        sig = _randbytes(rnd, sig_len)

        fields = {
            "suite": suite,
            "sender": sender,
            "recipient": recipient,
            "txn_id": txn_id,
            "seq": seq,
            "timestamp": timestamp,
            "payload": payload,
            "sig": sig,
        }

        try:
            encoded = C.encode_envelope(fields)
            decoded = C.decode_envelope(encoded)
            reencoded = C.encode_envelope(decoded)
            if encoded != reencoded:
                mismatched += 1
                if len(mismatch_examples) < 5:
                    mismatch_examples.append({
                        "index": i,
                        "original_hex": encoded.hex(),
                        "reencoded_hex": reencoded.hex(),
                    })
        except Exception:
            # Any exception counts as a mismatch (should not happen with valid data)
            mismatched += 1
            if len(mismatch_examples) < 5:
                mismatch_examples.append({
                    "index": i,
                    "error": "exception during encode/decode",
                })

    # Mutation sweep over golden blobs
    golden_cases = golden()
    mutations = 0
    escaped = 0
    escape_examples = []

    for case in golden_cases:
        original_blob = bytes.fromhex(case["hex"])
        original_fields = case["fields"]
        for idx in range(len(original_blob)):
            mutations += 1
            mutant = bytearray(original_blob)
            mutant[idx] ^= 0x01
            try:
                got = C.decode_envelope(bytes(mutant))
                if got == original_fields:
                    escaped += 1
                    if len(escape_examples) < 5:
                        escape_examples.append({
                            "id": case["id"],
                            "index": idx,
                        })
            except Exception:
                continue

    report = {
        "golden": len(golden_cases),
        "round_trips": n,
        "mismatched": mismatched,
        "mutations": mutations,
        "escaped": escaped,
        "mismatch_examples": mismatch_examples,
        "escape_examples": escape_examples,
    }
    return report

def main():
    report = conform(200)
    print(json.dumps(report, default=str))
    exit_code = 0 if (report["mismatched"] == 0 and report["escaped"] == 0) else 1
    sys.exit(exit_code)

if __name__ == "__main__":
    main()
