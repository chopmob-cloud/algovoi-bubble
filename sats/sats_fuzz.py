"""Seeded hardening fuzz for SATS core.

Invariants under attack:
  1. Every malformed input surfaces as a `sats_core.SatsError`, never as a raw
     codec/struct/crypto exception (ValueError, KeyError, UnicodeDecodeError,
     binascii.Error, struct.error, cryptography exceptions).
  2. Mutated authenticated data never decrypts (`false_accepts` must stay 0).
  3. Any envelope that `decode_envelope` accepts must re-encode to the same
     bytes (canonical form, no silent leniency).

All randomness comes from `random.Random(seed)`, so a seed reproduces exactly.
The implementation is called through the module (`S.name(...)`) so the gate can
monkeypatch `S.aead_decrypt` / `S.decode_envelope` to prove the harness is live.
"""
from __future__ import annotations

import json
import random
import struct
import sys
import time

import sats_core as S

SEED = 1
DEFAULT_CASES = 500
KINDS = ("envelope", "hello", "tag", "nonce", "suite", "length")


def _fields() -> dict:
    return {
        "suite": S.SUITE,
        "sender": b"S" * 16,
        "recipient": b"R" * 16,
        "seq": 7,
        "timestamp": 1_790_000_000,
        "txn_id": b"T" * 16,
        "payload": b"hardening",
        "sig": b"sig" * 8,
    }


def _fail(failures: list, case: int, kind: str, exc: BaseException | None, detail: str) -> None:
    failures.append({
        "case": case,
        "kind": kind,
        "exc": type(exc).__name__ if exc is not None else "None",
        "detail": detail[:200],
    })


def _expect_sats(failures: list, case: int, kind: str, fn) -> bool:
    """PASS iff fn raises a SatsError. Anything else is recorded."""
    try:
        result = fn()
    except S.SatsError:
        return True
    except BaseException as e:  # noqa: BLE001 - the point of the test
        _fail(failures, case, kind, e, str(e))
        return False
    _fail(failures, case, kind, None, f"accepted silently: {type(result).__name__}")
    return False


def _flip(data: bytes, pos: int) -> bytes:
    b = bytearray(data)
    b[pos] ^= 0x01 << (pos % 8)
    return bytes(b)


def fuzz(seed: int = SEED, cases: int = DEFAULT_CASES) -> dict:
    rnd = random.Random(seed)
    import hashlib

    t0 = time.time()
    failures: list = []
    kinds_seen: set = set()
    mutations = 0
    false_accepts = 0

    # ---- clean control: the valid path must work end to end ----
    try:
        ch_state, ch_blob = S.client_hello([S.SUITE])
        sh_state, sh_blob = S.server_hello(ch_blob, [S.SUITE])
        cf_state, fin_blob = S.client_finish(ch_state, sh_blob)
        S.server_finish(sh_state, fin_blob)
        env = S.encode_envelope(_fields())
        if S.encode_envelope(S.decode_envelope(env)) != env:
            raise S.SatsError("clean envelope does not round-trip")
    except BaseException as e:  # noqa: BLE001
        _fail(failures, -1, "clean", e, f"clean path broke: {e}")
        kinds_seen.add("clean")

    # keep a valid server hello so both parsers can be swept
    st_ch, _ch = S.client_hello([S.SUITE])
    _, sh_blob = S.server_hello(_ch, [S.SUITE])
    key = hashlib.sha256(b"fuzz-key").digest()
    aad = b"sats-fuzz"
    blob = S.aead_encrypt(key, b"pay" * 10, aad)
    _, ch_blob = S.client_hello([S.SUITE])

    hello_no = 0
    for case in range(cases):
        kind = KINDS[case % len(KINDS)] if case < len(KINDS) * 2 else rnd.choice(KINDS)
        kinds_seen.add(kind)

        if kind == "envelope":
            env = S.encode_envelope(_fields())
            mutations += 1
            pos = rnd.randrange(len(env))
            mutated = _flip(env, pos)
            try:
                decoded = S.decode_envelope(mutated)
            except S.SatsError:
                continue
            except BaseException as e:  # noqa: BLE001
                _fail(failures, case, kind, e, str(e))
                continue
            mutations += 1
            try:
                if S.encode_envelope(decoded) != mutated:
                    _fail(failures, case, kind, None, "non-canonical envelope accepted")
            except BaseException as e:  # noqa: BLE001
                _fail(failures, case, kind, e, str(e))

        elif kind == "hello":
            mutations += 1
            structural = 12 + len(S.SUITE.encode())  # tag + suites length + suite string
            mode = hello_no % 4
            hello_no += 1
            if mode == 0:
                mutated = _flip(ch_blob, rnd.randrange(8))
                _expect_sats(failures, case, kind,
                             lambda m=mutated: S.server_hello(m, [S.SUITE]))
            elif mode == 1:
                mutated = _flip(ch_blob, rnd.randrange(8, structural))
                _expect_sats(failures, case, kind,
                             lambda m=mutated: S.server_hello(m, [S.SUITE]))
            elif mode == 2:
                # exhaustive-ish sweep of every truncation length that matters
                n = 1 + (hello_no // 4) % 96
                _expect_sats(failures, case, kind,
                             lambda n=n: S.server_hello(ch_blob[:n], [S.SUITE]))
            else:
                n = 1 + (hello_no // 4) % 96
                _expect_sats(failures, case, kind,
                             lambda n=n: S.client_finish(st_ch, sh_blob[:n]))

        elif kind == "suite":
            mutations += 1
            # find the suite string inside the hello and corrupt it
            idx = ch_blob.find(S.SUITE.encode())
            if idx < 0:
                continue
            mode = case % 2
            if mode == 0:
                mutated = ch_blob[:idx] + b"\xff" + ch_blob[idx + 1:]  # invalid UTF-8
            else:
                mutated = ch_blob[:idx] + b"sats-9" + ch_blob[idx + len(S.SUITE):]  # unknown suite
            _expect_sats(failures, case, kind, lambda m=mutated: S.server_hello(m, [S.SUITE]))

        elif kind == "length":
            env = S.encode_envelope(_fields())
            mutations += 1
            variant = case % 3
            if variant == 0:
                new_len = 0
            elif variant == 1:
                new_len = 2**31 - 1
            else:
                new_len = len(env) + rnd.randrange(1, 512)
            mutated = struct.pack(">I", new_len) + env[4:]
            _expect_sats(failures, case, kind, lambda m=mutated: S.decode_envelope(m))

        elif kind in ("tag", "nonce"):
            mutations += 1
            pos = rnd.randrange(len(blob)) if kind == "tag" else rnd.randrange(12)
            if kind == "tag":
                pos = len(blob) - 16 + rnd.randrange(16)
            mutated = _flip(blob, pos)
            try:
                S.aead_decrypt(key, mutated, aad)
            except S.SatsError:
                continue
            except BaseException as e:  # noqa: BLE001
                _fail(failures, case, kind, e, str(e))
                continue
            false_accepts += 1
            _fail(failures, case, kind, None, "mutated ciphertext decrypted")

    return {
        "seed": seed,
        "cases": cases,
        "mutations": mutations,
        "kinds": sorted(kinds_seen),
        "failures": failures,
        "false_accepts": false_accepts,
        "duration_s": round(time.time() - t0, 3),
    }


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    seed, cases = SEED, DEFAULT_CASES
    if "--seed" in argv:
        seed = int(argv[argv.index("--seed") + 1])
    if "--cases" in argv:
        cases = int(argv[argv.index("--cases") + 1])
    r = fuzz(seed=seed, cases=cases)
    print(json.dumps(r))
    return 0 if not r["failures"] and r["false_accepts"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
