"""SATS/1 primitive + protocol benchmark.

Portable: runs on any host with Python 3.11+ and `cryptography` 45+, including
the GPU worker VMs (8020/8021). Emits JSON so results from several machines can
be compared directly.

    python bench_sats.py            # human summary + bench-<host>.json
"""
from __future__ import annotations

import json
import os
import platform
import statistics
import sys
import time
import uuid

import sats_core as S
from cryptography.hazmat.primitives.asymmetric import mlkem, mldsa, x448
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def _time(fn, n: int) -> dict:
    samples = []
    for _ in range(n):
        t0 = time.perf_counter()
        fn()
        samples.append((time.perf_counter() - t0) * 1000.0)
    return {
        "n": n,
        "median_ms": round(statistics.median(samples), 3),
        "mean_ms": round(statistics.fmean(samples), 3),
        "p95_ms": round(sorted(samples)[min(len(samples) - 1, int(n * 0.95))], 3),
        "ops_per_s": round(1000.0 / statistics.fmean(samples), 1) if statistics.fmean(samples) else None,
    }


def main() -> int:
    rng = os.urandom
    kem = mlkem.MLKEM1024PrivateKey.generate()
    kem_pub_bytes = kem.public_key().public_bytes_raw()
    sig_key = mldsa.MLDSA87PrivateKey.generate()
    data = rng(64)

    results: dict[str, object] = {
        "host": platform.node(),
        "platform": platform.platform(),
        "python": sys.version.split()[0],
        "cpu_count": os.cpu_count(),
    }

    results["mlkem1024_keygen"] = _time(lambda: mlkem.MLKEM1024PrivateKey.generate(), 50)
    results["mlkem1024_encapsulate"] = _time(lambda: kem.public_key().encapsulate(), 50)
    ss, ct = kem.public_key().encapsulate()
    results["mlkem1024_decapsulate"] = _time(lambda: kem.decapsulate(ct), 50)

    results["mldsa87_keygen"] = _time(lambda: mldsa.MLDSA87PrivateKey.generate(), 50)
    sig = sig_key.sign(data)
    results["mldsa87_sign_64B"] = _time(lambda: sig_key.sign(data), 50)
    pub = sig_key.public_key()
    results["mldsa87_verify_64B"] = _time(lambda: pub.verify(sig, data), 50)

    a = x448.X448PrivateKey.generate()
    b = x448.X448PrivateKey.generate()
    bpub = b.public_key()
    results["x448_exchange"] = _time(lambda: a.exchange(bpub), 200)

    key = rng(32)
    nonce = rng(12)
    aead = AESGCM(key)
    payload = rng(1024 * 1024)
    blob = aead.encrypt(nonce, payload, b"aad")
    n_big = 10
    t0 = time.perf_counter()
    for _ in range(n_big):
        aead.encrypt(nonce, payload, b"aad")
    enc_s = (time.perf_counter() - t0) / n_big
    t0 = time.perf_counter()
    for _ in range(n_big):
        aead.decrypt(nonce, blob, b"aad")
    dec_s = (time.perf_counter() - t0) / n_big
    results["aesgcm_1MiB_encrypt"] = {"mb_per_s": round(1.0 / enc_s, 1), "median_ms": round(enc_s * 1000, 2)}
    results["aesgcm_1MiB_decrypt"] = {"mb_per_s": round(1.0 / dec_s, 1), "median_ms": round(dec_s * 1000, 2)}

    results["hkdf_derive"] = _time(lambda: S.derive_key(ss, "ctx", 64), 500)

    def one_handshake() -> None:
        cs, ch = S.client_hello(["sats/1"])
        ss_srv, sh = S.server_hello(ch, ["sats/1"])
        _, cf = S.client_finish(cs, sh)
        S.server_finish(ss_srv, cf)

    results["full_handshake"] = _time(one_handshake, 30)

    env = {
        "version": 1,
        "suite": "sats/1",
        "sender": uuid.uuid4().bytes,
        "recipient": uuid.uuid4().bytes,
        "seq": 7,
        "timestamp": int(time.time() * 1000),
        "txn_id": uuid.uuid4().bytes,
        "payload": b"x" * 256,
        "sig": b"",
    }
    results["envelope_encode_256B"] = _time(lambda: S.encode_envelope(env), 1000)
    blob_env = S.encode_envelope({**env, "sig": sig_key.sign(S.encode_envelope(env))})
    results["envelope_decode_256B"] = _time(lambda: S.decode_envelope(blob_env), 1000)

    def signed_txn() -> None:
        s = S.sign_transaction(sig_key, env)
        S.verify_transaction(pub, env, s)

    results["sign_verify_transaction"] = _time(signed_txn, 100)

    out = f"bench-{platform.node().replace(' ', '_')}.json"
    with open(out, "w", encoding="utf-8") as fh:
        json.dump(results, fh, indent=2)

    print(f"SATS/1 benchmark on {results['host']} ({results['platform']}, py{results['python']})")
    for k, v in results.items():
        if isinstance(v, dict) and "ops_per_s" in v:
            print(f"  {k:<26} median {v['median_ms']:>9.3f} ms   {v['ops_per_s']:>8} ops/s")
        elif isinstance(v, dict) and "mb_per_s" in v:
            print(f"  {k:<26} {v['mb_per_s']:>9.1f} MB/s")
    print(f"  full handshake             {results['full_handshake']['ops_per_s']} handshakes/s")
    print(f"written {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
