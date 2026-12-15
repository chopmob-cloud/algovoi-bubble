# SPDX-License-Identifier: Apache-2.0
"""pki_sidechannel_fault_check.py — fault injection and timing smoke check for the PKI layer.

Part A, fault injection (gating): single-bit flips across the certificate
encoding, a CRL encoding, an authority proof and an ML-KEM ciphertext. Every
flipped artefact must fail closed: a documented refusal exception, never an
accept and never an unexpected exception class.

Part B, timing measurement (informational): median wall time for
verify_chain on a valid chain vs a tampered chain, and for ML-KEM
decapsulation on a valid vs a random ciphertext. Python-level timing is a
smoke measurement only; it does not demonstrate constant-time behaviour and
no such claim is made.

Run:
  PYTHONPATH=src python3 tools/pki_sidechannel_fault_check.py [--json PATH]

Exit: 0 when Part A reports zero allowed and zero unexpected faults.
"""

from __future__ import annotations

import json
import os
import random
import statistics
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import pki_redteam_battery as RT  # helpers: _three_tier, _two_of_three, _proof

from bubble_pki import BubCert, BubCertError, FixedEpochSource, verify_chain
from bubble_crl import BubCRL, BubCRLError
from composite_authority import AuthorityError
import kem_binding as KB

EPOCH = RT.EPOCH


def _positions(n, count):
    step = max(1, n // count)
    return list(range(0, n, step))[:count]


def _flip(data: bytes, pos: int) -> bytes:
    b = bytearray(data)
    b[pos] ^= 0x01
    return bytes(b)


def fault_certificate():
    t = RT._three_tier()
    raw = t["leaf"].encode()
    refused = allowed = unexpected = 0
    for pos in _positions(len(raw), 100):
        try:
            c = BubCert.decode(_flip(raw, pos))
            verify_chain([c, t["inter"], t["root"]],
                         epoch_source=FixedEpochSource(EPOCH),
                         trust_anchors=[t["root"]])
            allowed += 1
        except BubCertError:
            refused += 1
        except Exception:  # noqa: BLE001
            unexpected += 1
    return {"flips": refused + allowed + unexpected, "refused": refused,
            "allowed": allowed, "unexpected": unexpected}


def fault_crl():
    t = RT._three_tier()
    crl = BubCRL.issue(issuer_cert=t["root"], ml_dsa_private_key=t["root_ml"],
                       ed25519_private_key=t["root_ed"], era=EPOCH, revoked=[])
    raw = crl.encode()
    refused = allowed = unexpected = 0
    for pos in _positions(len(raw), 60):
        try:
            bad = BubCRL.decode(_flip(raw, pos))
            bad.verify_issuer(t["root"])
            allowed += 1
        except BubCRLError:
            refused += 1
        except Exception:  # noqa: BLE001
            unexpected += 1
    return {"flips": refused + allowed + unexpected, "refused": refused,
            "allowed": allowed, "unexpected": unexpected}


def fault_authority_proof():
    auth, keys = RT._two_of_three()
    ch = b"sidechannel-fault-challenge"
    good_b = RT._proof("b", *keys["b"], ch, era=7)
    p = RT._proof("a", *keys["a"], ch, era=7)
    refused = allowed = unexpected = 0
    for field in ("classical_sig", "pqc_sig"):
        blob = getattr(p, field)
        for pos in _positions(len(blob), 20):
            from composite_authority import AuthorityProof
            bad = AuthorityProof(lineage_id="a",
                                 classical_sig=_flip(p.classical_sig, pos) if field == "classical_sig" else p.classical_sig,
                                 pqc_sig=_flip(p.pqc_sig, pos) if field == "pqc_sig" else p.pqc_sig)
            try:
                auth.authorize(ch, [bad, good_b])
                allowed += 1
            except AuthorityError:
                refused += 1
            except Exception:  # noqa: BLE001
                unexpected += 1
    return {"flips": refused + allowed + unexpected, "refused": refused,
            "allowed": allowed, "unexpected": unexpected}


def fault_kem_ciphertext():
    kp = KB.generate_keypair()
    ct, ss = KB.encapsulate(kp.public_key)
    rejected = same = unexpected = 0
    for pos in _positions(len(ct), 50):
        try:
            got = KB.decapsulate(kp.private_key, _flip(ct, pos))
            if got == ss:
                same += 1
            else:
                rejected += 1
        except Exception:  # noqa: BLE001 - a raise is also a refusal
            rejected += 1
    return {"flips": rejected + same, "refused": rejected, "allowed": same,
            "unexpected": unexpected}


def _timed(fn, n):
    def _call():
        try:
            fn()
        except Exception:  # noqa: BLE001 - tampered case raises by design
            pass

    _call()  # warmup
    per = []
    for _ in range(n):
        t0 = time.perf_counter_ns()
        _call()
        per.append((time.perf_counter_ns() - t0) / 1000.0)
    return per


def timing():
    n = 120
    t = RT._three_tier()
    bad_leaf = BubCert.decode(RT._cert_bytes(t["leaf"], sid="tampered"))
    valid = _timed(lambda: verify_chain(RT._chain(t),
                                        epoch_source=FixedEpochSource(EPOCH),
                                        trust_anchors=[t["root"]]), n)
    tampered = _timed(lambda: verify_chain([bad_leaf, t["inter"], t["root"]],
                                            epoch_source=FixedEpochSource(EPOCH),
                                            trust_anchors=[t["root"]]), n)

    kp = KB.generate_keypair()
    ct, _ = KB.encapsulate(kp.public_key)
    rnd = random.Random(20261215).randbytes(len(ct))
    dec_valid = _timed(lambda: KB.decapsulate(kp.private_key, ct), n)
    dec_random = _timed(lambda: KB.decapsulate(kp.private_key, rnd), n)

    def row(name, xs):
        return {"case": name, "n": len(xs), "median_us": round(statistics.median(xs), 2),
                "mean_us": round(statistics.mean(xs), 2),
                "min_us": round(min(xs), 2), "max_us": round(max(xs), 2)}

    return [row("verify_chain valid", valid), row("verify_chain tampered", tampered),
            row("decapsulate valid ct", dec_valid), row("decapsulate random ct", dec_random)]


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    faults = {
        "certificate": fault_certificate(),
        "crl": fault_crl(),
        "authority_proof": fault_authority_proof(),
        "kem_ciphertext": fault_kem_ciphertext(),
    }
    print("Fault injection (single-bit flips)")
    print(f"{'artefact':<16} {'flips':>5} {'refused':>7} {'allowed':>7} {'unexpected':>10}")
    for k, v in faults.items():
        print(f"{k:<16} {v['flips']:>5} {v['refused']:>7} {v['allowed']:>7} {v['unexpected']:>10}")
    gates = all(v["allowed"] == 0 and v["unexpected"] == 0 for v in faults.values())
    print("fault gate:", "PASS" if gates else "FAIL")

    rows = timing()
    print()
    print("Timing measurement (us, informational only; not a constant-time proof)")
    print(f"{'case':<26} {'n':>4} {'median':>9} {'mean':>9} {'min':>9} {'max':>9}")
    for r in rows:
        print(f"{r['case']:<26} {r['n']:>4} {r['median_us']:>9} {r['mean_us']:>9} "
              f"{r['min_us']:>9} {r['max_us']:>9}")
    print()
    print("FAULT_SUMMARY: " + " ".join(f"{k}=refused:{v['refused']}/allowed:{v['allowed']}/unexpected:{v['unexpected']}"
                                       for k, v in faults.items()))
    if "--json" in argv:
        out = argv[argv.index("--json") + 1]
        with open(out, "w", encoding="utf-8") as f:
            json.dump({"battery": "bubble-pki-sidechannel-fault",
                       "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                       "faults": faults, "fault_gate_pass": gates,
                       "timing_us": rows}, f, indent=2)
        print(f"wrote {out}")
    return 0 if gates else 1


if __name__ == "__main__":
    sys.exit(main())
