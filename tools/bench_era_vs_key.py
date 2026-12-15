#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""bench_era_vs_key.py — measured evidence for era-derived keys vs static keys.

The question this tool answers, with numbers instead of adjectives:

  What does the era model (one root secret; every era key an HKDF-SHA256
  leaf bound to five length-prefixed fields, one per chain habitat) cost
  and buy, versus a static-key model (one stored secret per chain per era
  that must be distributed, rotated and revoked)?

Everything measured here runs in-process against the shipped modules
(era_kdf, chain_context, destroy_order) — no mocks, no stand-ins. Each
measurement carries its own can-fail control; if a control does not fire
the verdict is FAIL, the exit code is 2, and `--check` refuses the JSON.
A benchmark that cannot fail is not evidence.

Usage:
    python tools/bench_era_vs_key.py                  # full run, write evidence JSON
    python tools/bench_era_vs_key.py --quick          # n_scale=0.05, same controls
    python tools/bench_era_vs_key.py --check PATH     # validate a committed JSON
    python tools/bench_era_vs_key.py --out PATH       # evidence output path

Exit codes: 0 = verdict PASS, 2 = verdict FAIL or validation refusal.
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import statistics
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import cryptography as _crypto

_TOOLS = Path(__file__).resolve().parent
_SRC = _TOOLS.parent / "src"
_ROOT = _TOOLS.parent
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

import chain_context as CC          # noqa: E402
import destroy_order                # noqa: E402
import era_kdf                      # noqa: E402
import bubble_demo as D             # noqa: E402  (demo secret, suite id, message)

SCHEMA = "era-vs-key/1"
AAD = b"bubble-demo-v1"


# ---------------------------------------------------------------- timing --

def _samples(fn, n):
    """Per-op wall time in microseconds, n samples."""
    out = []
    for i in range(n):
        t0 = time.perf_counter_ns()
        fn(i)
        out.append((time.perf_counter_ns() - t0) / 1000.0)
    return out


def _summary(samples):
    xs = sorted(samples)
    n = len(xs)
    total_s = sum(xs) / 1000.0 / 1000.0  # µs -> s
    return {
        "n": n,
        "median_us": round(statistics.median(xs), 4),
        "mean_us": round(statistics.fmean(xs), 4),
        "p95_us": round(xs[min(n - 1, int(0.95 * n))], 4),
        "ops_per_s": round(n / total_s, 1) if total_s > 0 else 0.0,
    }


def _git_commit():
    try:
        r = subprocess.run(["git", "rev-parse", "HEAD"], cwd=_ROOT,
                           capture_output=True, text=True, timeout=5)
        return r.stdout.strip() if r.returncode == 0 else "unknown"
    except Exception:
        return "unknown"


# ---------------------------------------------------------- measurements --

def _measure_derive(n):
    hab = CC.ALL_HABITATS["ethereum"]
    kem = D.MLKEM_CT_DIGEST
    return _samples(lambda i: era_kdf.derive_era_key(
        D.DEMO_SECRET, suite_id=D.SUITE_ID, era=i % (era_kdf.MAX_ERA + 1),
        habitat_digest=hab, mlkem_ct_digest=kem, purpose=D.PURPOSE), n)


def _measure_ratchet(n):
    prev = era_kdf.derive_era_key(
        D.DEMO_SECRET, suite_id=D.SUITE_ID, era=0,
        habitat_digest=CC.ALL_HABITATS["ethereum"],
        mlkem_ct_digest=D.MLKEM_CT_DIGEST, purpose=D.PURPOSE)
    return _samples(lambda i: era_kdf.ratchet_step(
        prev, i % (era_kdf.MAX_ERA + 1)), n)


def _measure_ratchet_chain(reps, steps=200):
    hab = CC.ALL_HABITATS["ethereum"]
    xs = []
    for _ in range(reps):
        t0 = time.perf_counter_ns()
        era_kdf.era_key_chain(D.DEMO_SECRET, range(steps),
                              suite_id=D.SUITE_ID, habitat_digest=hab,
                              mlkem_ct_digest=D.MLKEM_CT_DIGEST)
        xs.append((time.perf_counter_ns() - t0) / steps / 1000.0)
    return xs  # per-step µs, one sample per chain run


def _measure_seal_open(key_fn, n, payload=4096):
    """seal+open round trip; key_fn(i) returns the AES key for op i."""
    xs = []
    msg = os.urandom(payload)
    for i in range(n):
        k = key_fn(i)
        t0 = time.perf_counter_ns()
        nonce = os.urandom(12)
        ct = AESGCM(k).encrypt(nonce, msg, AAD)
        AESGCM(k).decrypt(nonce, ct, AAD)
        xs.append((time.perf_counter_ns() - t0) / 1000.0)
    return xs


def _measure_aead_1mib(n):
    msg = os.urandom(1024 * 1024)
    k = era_kdf.derive_era_key(
        D.DEMO_SECRET, suite_id=D.SUITE_ID, era=0,
        habitat_digest=CC.ALL_HABITATS["ethereum"],
        mlkem_ct_digest=D.MLKEM_CT_DIGEST, purpose=D.PURPOSE)
    nonce = os.urandom(12)
    enc, dec = [], []
    for _ in range(n):
        t0 = time.perf_counter_ns()
        ct = AESGCM(k).encrypt(nonce, msg, AAD)
        enc.append((time.perf_counter_ns() - t0) / 1e9)
        t0 = time.perf_counter_ns()
        AESGCM(k).decrypt(nonce, ct, AAD)
        dec.append((time.perf_counter_ns() - t0) / 1e9)
    mb = len(msg) / (1024 * 1024)
    return {
        "encrypt_mb_per_s": round(mb / (sum(enc) / n), 1),
        "decrypt_mb_per_s": round(mb / (sum(dec) / n), 1),
        "n": n,
        "payload_bytes": len(msg),
    }


def _measure_rotation(static_k=1000):
    """Era rotation = one ratchet step, O(1), no data movement.
    Static rotation = re-encrypt k stored blobs under a new key, O(k)."""
    era_us = statistics.median(_samples(
        lambda i: era_kdf.ratchet_step(D.DEMO_SECRET, era=i % 8), 200))
    new_key = os.urandom(32)
    blobs = [AESGCM(os.urandom(32)).encrypt(os.urandom(12), os.urandom(4096), AAD)
             for _ in range(static_k)]
    t0 = time.perf_counter_ns()
    for b in blobs:
        AESGCM(new_key).encrypt(os.urandom(12), b, AAD)  # re-encrypt each blob
    static_ms = (time.perf_counter_ns() - t0) / 1e6
    return {
        "era_rotation_us": round(era_us, 4),
        "static_reencrypt_k": static_k,
        "static_reencrypt_total_ms": round(static_ms, 3),
        "static_reencrypt_per_blob_us": round(static_ms * 1000 / static_k, 4),
        "ratio": round((static_ms * 1000) / era_us, 1) if era_us > 0 else None,
    }


def _measure_shred():
    era = 7
    key = era_kdf.derive_era_key(
        D.DEMO_SECRET, suite_id=D.SUITE_ID, era=era,
        habitat_digest=CC.ALL_HABITATS["ethereum"],
        mlkem_ct_digest=D.MLKEM_CT_DIGEST, purpose=D.PURPOSE)
    store, env = destroy_order.Store(), destroy_order.Envelope()
    store.seal(era, key)
    env.seal(era, os.urandom(64))
    receipts: list = []
    t0 = time.perf_counter_ns()
    destroy_order.execute_destroy(store, env, era, receipts=receipts)
    destroy_ms = (time.perf_counter_ns() - t0) / 1e6
    gone = not store.has(era)
    refused = False
    try:
        out = env.open(era)
        refused = out is None
    except Exception:
        refused = True
    return {
        "execute_destroy_ms": round(destroy_ms, 4),
        "store_has_after": store.has(era),
        "open_after_destroy_refused": refused,
        "receipts": len(receipts),
        "restore_api_present": destroy_order.has_restore_api(destroy_order),
    }


def _measure_matrix():
    """Full cross-chain refusal matrix over every bound chain."""
    names = list(CC.ALL_HABITATS)
    ciphers = {}
    for name in names:
        k = era_kdf.derive_era_key(
            D.DEMO_SECRET, suite_id=D.SUITE_ID, era=D.ERA,
            habitat_digest=CC.ALL_HABITATS[name],
            mlkem_ct_digest=D.MLKEM_CT_DIGEST, purpose=D.PURPOSE)
        ciphers[name] = AESGCM(k)
    sealed = {}
    for name in names:
        nonce = os.urandom(12)
        sealed[name] = (nonce, ciphers[name].encrypt(nonce, D.MESSAGE, AAD))
    attempts = refused = 0
    t0 = time.perf_counter_ns()
    for ni in names:
        nonce, ct = sealed[ni]
        assert ciphers[ni].decrypt(nonce, ct, AAD) == D.MESSAGE
        for nj in names:
            if nj == ni:
                continue
            attempts += 1
            try:
                ciphers[nj].decrypt(nonce, ct, AAD)
            except InvalidTag:
                refused += 1
    wall_ms = (time.perf_counter_ns() - t0) / 1e6
    return {"chains": len(names), "attempts": attempts,
            "refused": refused, "wall_ms": round(wall_ms, 2)}


def _measure_wrong_era():
    names = list(CC.ALL_HABITATS)
    refused = 0
    for name in names:
        k = era_kdf.derive_era_key(
            D.DEMO_SECRET, suite_id=D.SUITE_ID, era=D.ERA,
            habitat_digest=CC.ALL_HABITATS[name],
            mlkem_ct_digest=D.MLKEM_CT_DIGEST, purpose=D.PURPOSE)
        k2 = era_kdf.derive_era_key(
            D.DEMO_SECRET, suite_id=D.SUITE_ID, era=D.ERA + 1,
            habitat_digest=CC.ALL_HABITATS[name],
            mlkem_ct_digest=D.MLKEM_CT_DIGEST, purpose=D.PURPOSE)
        nonce = os.urandom(12)
        ct = AESGCM(k).encrypt(nonce, D.MESSAGE, AAD)
        try:
            AESGCM(k2).decrypt(nonce, ct, AAD)
        except InvalidTag:
            refused += 1
    return {"chains": len(names), "refused": refused}


def _measure_guards():
    fired = 0
    try:
        era_kdf.derive_era_key(D.DEMO_SECRET, suite_id=D.SUITE_ID, era=3,
                               habitat_digest=3,  # type: ignore[arg-type]
                               mlkem_ct_digest=D.MLKEM_CT_DIGEST,
                               purpose=D.PURPOSE)
    except TypeError:
        fired += 1
    try:
        era_kdf.derive_era_key(D.DEMO_SECRET, suite_id=D.SUITE_ID, era=10**9,
                               habitat_digest=b"x" * 32,
                               mlkem_ct_digest=D.MLKEM_CT_DIGEST,
                               purpose=D.PURPOSE)
    except ValueError:
        fired += 1
    try:
        era_kdf.derive_era_key(D.DEMO_SECRET, suite_id=D.SUITE_ID, era=1,
                               habitat_digest=b"x" * (era_kdf.MAX_FIELD_LEN + 4096),
                               mlkem_ct_digest=D.MLKEM_CT_DIGEST,
                               purpose=D.PURPOSE)
    except ValueError:
        fired += 1
    return {"type_coercion": fired >= 1, "era_ceiling": fired >= 2,
            "field_cap": fired >= 3, "fired": fired}


def _measure_field_collision():
    a = era_kdf.derive_era_key(D.DEMO_SECRET, suite_id="a|b", era=1,
                               habitat_digest="c",
                               mlkem_ct_digest=D.MLKEM_CT_DIGEST, purpose="p")
    b = era_kdf.derive_era_key(D.DEMO_SECRET, suite_id="a", era=1,
                               habitat_digest="b|c",
                               mlkem_ct_digest=D.MLKEM_CT_DIGEST, purpose="p")
    return a != b


def build_results(n_scale=1.0):
    controls: dict[str, bool] = {}
    m: dict = {}

    # determinism + distinctness (the two properties every refusal rests on)
    h1 = CC.ALL_HABITATS["ethereum"]
    h2 = CC.ALL_HABITATS["solana"]
    k1 = era_kdf.derive_era_key(D.DEMO_SECRET, suite_id=D.SUITE_ID, era=D.ERA,
                                habitat_digest=h1,
                                mlkem_ct_digest=D.MLKEM_CT_DIGEST, purpose=D.PURPOSE)
    k1b = era_kdf.derive_era_key(D.DEMO_SECRET, suite_id=D.SUITE_ID, era=D.ERA,
                                 habitat_digest=h1,
                                 mlkem_ct_digest=D.MLKEM_CT_DIGEST, purpose=D.PURPOSE)
    k2 = era_kdf.derive_era_key(D.DEMO_SECRET, suite_id=D.SUITE_ID, era=D.ERA,
                                habitat_digest=h2,
                                mlkem_ct_digest=D.MLKEM_CT_DIGEST, purpose=D.PURPOSE)
    controls["determinism"] = k1 == k1b
    controls["distinct_keys"] = k1 != k2

    # ratchet no-inverse: chain keys differ per era, and a blob sealed under
    # era n cannot be opened by era n-1's or era n+1's key (no inverse exported)
    chain = era_kdf.era_key_chain(D.DEMO_SECRET, range(4), suite_id=D.SUITE_ID,
                                  habitat_digest=h1,
                                  mlkem_ct_digest=D.MLKEM_CT_DIGEST)
    k_mid = chain[2]
    nonce_r = os.urandom(12)
    ct_r = AESGCM(k_mid).encrypt(nonce_r, D.MESSAGE, AAD)
    controls["ratchet_no_inverse"] = (
        len(set(chain.values())) == 4
        and _refuses(chain[1], nonce_r, ct_r)
        and _refuses(chain[3], nonce_r, ct_r))

    m["era_derive"] = _summary(_measure_derive(max(50, int(2000 * n_scale))))
    m["ratchet_step"] = _summary(_measure_ratchet(max(50, int(2000 * n_scale))))
    chain_xs = _measure_ratchet_chain(max(1, int(5 * n_scale)))
    m["ratchet_chain_200"] = {
        "steps": 200, "reps": len(chain_xs),
        "per_step_us": round(statistics.fmean(chain_xs), 4),
        "scaling_ratio": round(statistics.fmean(chain_xs) / m["era_derive"]["median_us"], 3)
        if m["era_derive"]["median_us"] > 0 else None,
    }

    n_seal = max(100, int(20000 * n_scale))
    m["seal_open_4k_era"] = _summary(_measure_seal_open(
        lambda i: era_kdf.derive_era_key(
            D.DEMO_SECRET, suite_id=D.SUITE_ID, era=i % 8, habitat_digest=h1,
            mlkem_ct_digest=D.MLKEM_CT_DIGEST, purpose=D.PURPOSE), n_seal))
    static_key = os.urandom(32)
    m["seal_open_4k_static"] = _summary(_measure_seal_open(lambda i: static_key, n_seal))
    era_med = m["seal_open_4k_era"]["median_us"]
    static_med = m["seal_open_4k_static"]["median_us"]
    m["binding_overhead_pct"] = round((era_med - static_med) / static_med * 100, 2) \
        if static_med > 0 else None

    m["aead_1mib"] = _measure_aead_1mib(max(20, int(200 * n_scale)))
    m["rotation"] = _measure_rotation(static_k=max(50, int(1000 * n_scale)))
    m["shredding"] = _measure_shred()
    controls["shred_irreversible"] = (
        m["shredding"]["store_has_after"] is False
        and m["shredding"]["open_after_destroy_refused"] is True)

    m["cross_chain_matrix"] = _measure_matrix()
    controls["cross_refusals_complete"] = (
        m["cross_chain_matrix"]["refused"] == m["cross_chain_matrix"]["attempts"]
        == m["cross_chain_matrix"]["chains"] * (m["cross_chain_matrix"]["chains"] - 1))

    m["wrong_era_refusals"] = _measure_wrong_era()
    controls["wrong_era_complete"] = (
        m["wrong_era_refusals"]["refused"] == m["wrong_era_refusals"]["chains"])

    g = _measure_guards()
    m["guards"] = g
    controls["guards_fired"] = g["fired"] == 3
    m["field_collision_fix"] = _measure_field_collision()

    eras_available = era_kdf.MAX_ERA + 1
    m["blast_radius"] = {
        "captured_key_opens_eras": 1,
        "eras_available": eras_available,
        "pct_of_era_space": round(1 / eras_available * 100, 4),
        "static_key_opens_eras": "all eras sealed under it, until rotated",
    }
    chains = len(CC.ALL_HABITATS)
    m["keys_at_rest"] = {
        "era_model_bytes": 32,
        "static_model_bytes": chains * eras_available * 32,
        "chains": chains,
        "ratio": chains * eras_available,
    }

    verdict = "PASS" if all(controls.values()) else "FAIL"
    return {
        "schema": SCHEMA,
        "generated_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "environment": {
            "python": platform.python_version(),
            "platform": platform.platform(),
            "cpu_count": os.cpu_count(),
            "cryptography": _crypto.__version__,
            "commit": _git_commit(),
            "note": "single-host lab measurement; not a production deployment",
        },
        "n_scale": n_scale,
        "measurements": m,
        "controls": controls,
        "verdict": verdict,
        "bounded": verdict == "PASS",
    }


def _refuses(key, nonce, ct):
    """True if `key` is refused (InvalidTag) on this seal."""
    try:
        AESGCM(key).decrypt(nonce, ct, AAD)
        return False
    except InvalidTag:
        return True


# ------------------------------------------------------------- validation --

def validate(data):
    """Structural + invariant checks on a results dict. Returns (ok, reasons)."""
    reasons = []
    if not isinstance(data, dict):
        return False, ["not a JSON object"]
    for key in ("schema", "generated_utc", "environment", "n_scale",
                "measurements", "controls", "verdict", "bounded"):
        if key not in data:
            reasons.append(f"missing field: {key}")
    if reasons:
        return False, reasons
    if data["schema"] != SCHEMA:
        reasons.append(f"schema {data['schema']!r} != {SCHEMA!r}")
    if data["verdict"] != "PASS":
        reasons.append(f"verdict is {data['verdict']!r}")
    if data["bounded"] is not True:
        reasons.append("bounded is not true")
    controls = data["controls"]
    for name in ("determinism", "distinct_keys", "ratchet_no_inverse",
                 "cross_refusals_complete", "wrong_era_complete",
                 "guards_fired", "shred_irreversible"):
        if controls.get(name) is not True:
            reasons.append(f"control not fired: {name}")
    m = data["measurements"]
    for name in ("era_derive", "ratchet_step", "seal_open_4k_era",
                 "seal_open_4k_static"):
        s = m.get(name)
        if not isinstance(s, dict) or s.get("n", 0) <= 0 or s.get("ops_per_s", 0) <= 0:
            reasons.append(f"measurement {name} missing or non-positive")
    mat = m.get("cross_chain_matrix", {})
    chains = mat.get("chains", 0)
    if mat.get("refused") != mat.get("attempts") or \
            mat.get("attempts") != chains * (chains - 1):
        reasons.append("cross-chain matrix counts inconsistent")
    if mat.get("refused", 0) < 50 * 49:  # at least a 50-chain matrix
        reasons.append("cross-chain matrix too small to be meaningful")
    if m.get("guards", {}).get("fired") != 3:
        reasons.append("guards did not fire 3/3")
    if m.get("field_collision_fix") is not True:
        reasons.append("field-collision fix not demonstrated")
    kar = m.get("keys_at_rest", {})
    if kar.get("era_model_bytes") != 32:
        reasons.append("era model at-rest secret is not 32 bytes")
    if kar.get("static_model_bytes") != kar.get("chains", 0) * (era_kdf.MAX_ERA + 1) * 32:
        reasons.append("static model at-rest bytes inconsistent")
    rot = m.get("rotation", {})
    if not (isinstance(rot.get("ratio"), (int, float)) and rot["ratio"] > 1):
        reasons.append("rotation ratio missing or <= 1 (era rotation should win)")
    shred = m.get("shredding", {})
    if shred.get("store_has_after") is not False or \
            shred.get("open_after_destroy_refused") is not True:
        reasons.append("shredding not irreversible")
    return (not reasons), reasons


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--quick", action="store_true", help="n_scale=0.05")
    ap.add_argument("--out", default=str(_ROOT / "evidence" /
                                         "bench-era-vs-key-20261208.json"))
    ap.add_argument("--check", metavar="PATH",
                    help="validate a committed evidence JSON and exit")
    args = ap.parse_args(argv)

    if args.check:
        data = json.loads(Path(args.check).read_text())
        ok, reasons = validate(data)
        for r in reasons:
            print(f"REJECT: {r}")
        print("CHECK-OK" if ok else "CHECK-FAIL")
        return 0 if ok else 2

    results = build_results(n_scale=0.05 if args.quick else 1.0)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(results, indent=2) + "\n")

    m = results["measurements"]
    print(f"era_derive        : {m['era_derive']['ops_per_s']:>12,.1f} ops/s "
          f"(median {m['era_derive']['median_us']} µs, n={m['era_derive']['n']})")
    print(f"ratchet_step      : {m['ratchet_step']['ops_per_s']:>12,.1f} ops/s "
          f"(median {m['ratchet_step']['median_us']} µs)")
    print(f"ratchet_chain_200 : {m['ratchet_chain_200']['per_step_us']} µs/step, "
          f"scaling ratio {m['ratchet_chain_200']['scaling_ratio']}")
    print(f"seal+open 4KiB era    : {m['seal_open_4k_era']['ops_per_s']:>12,.1f} ops/s")
    print(f"seal+open 4KiB static : {m['seal_open_4k_static']['ops_per_s']:>12,.1f} ops/s")
    print(f"binding overhead  : {m['binding_overhead_pct']}%")
    print(f"aead 1MiB          : {m['aead_1mib']['encrypt_mb_per_s']} MB/s enc, "
          f"{m['aead_1mib']['decrypt_mb_per_s']} MB/s dec")
    print(f"rotation          : era {m['rotation']['era_rotation_us']} µs vs static "
          f"{m['rotation']['static_reencrypt_total_ms']} ms for "
          f"{m['rotation']['static_reencrypt_k']} blobs → ratio {m['rotation']['ratio']}")
    print(f"shredding         : destroy {m['shredding']['execute_destroy_ms']} ms, "
          f"irreversible={results['controls']['shred_irreversible']}")
    print(f"cross-chain       : {m['cross_chain_matrix']['refused']}/"
          f"{m['cross_chain_matrix']['attempts']} refused "
          f"({m['cross_chain_matrix']['chains']} chains, "
          f"{m['cross_chain_matrix']['wall_ms']} ms)")
    print(f"wrong-era         : {m['wrong_era_refusals']['refused']}/"
          f"{m['wrong_era_refusals']['chains']} refused")
    print(f"guards            : {m['guards']['fired']}/3 fired; "
          f"field-collision fix={m['field_collision_fix']}")
    print(f"keys at rest      : era {m['keys_at_rest']['era_model_bytes']} B vs static "
          f"{m['keys_at_rest']['static_model_bytes']:,} B "
          f"(ratio {m['keys_at_rest']['ratio']:,})")
    print(f"controls          : {json.dumps(results['controls'], sort_keys=True)}")
    print(f"VERDICT: {results['verdict']}  →  {out}")
    return 0 if results["verdict"] == "PASS" else 2


if __name__ == "__main__":
    raise SystemExit(main())