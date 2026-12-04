"""Adversarial pass on the delivered bubble/sats tree.

Every attack is paired with a positive control (the honest case must succeed first),
and every refusal is recorded with the exception type the module actually raised.
An unexpected exception type counts as a FAILURE of fail-closed behaviour, not a block.
"""
import json
import os
import struct
import sys
import tempfile
import time

if len(sys.argv) < 2:
    sys.exit("usage: redteam.py TREE [OUT.json]   (TREE is the repository root)")
TREE = sys.argv[1]
sys.path.insert(0, os.path.join(TREE, "sats"))

import bubble_life as L
import epoch_store as E
import sats_core as C
import strand as S
from cryptography.hazmat.primitives.asymmetric import mldsa

RESULTS = []
CONTROLS = []


def control(name, fn):
    try:
        fn()
        CONTROLS.append({"control": name, "ok": True})
    except Exception as e:
        CONTROLS.append({"control": name, "ok": False, "err": f"{type(e).__name__}: {e}"})


def attack(name, fn, expect):
    """expect: tuple of acceptable exception types. 'landed' means the attack succeeded."""
    try:
        out = fn()
        RESULTS.append({"attack": name, "verdict": "LANDED", "detail": repr(out)[:160]})
    except expect as e:
        RESULTS.append({"attack": name, "verdict": "blocked", "type": type(e).__name__,
                        "detail": str(e)[:120]})
    except Exception as e:
        RESULTS.append({"attack": name, "verdict": "WRONG-TYPE", "type": type(e).__name__,
                        "detail": str(e)[:160]})


SEED = bytes(range(32))
OTHER = bytes(range(32, 64))
HAB = b"host:device-a/tenant:lab"
HAB2 = b"host:device-a/tenant:other"
PT = b"the bubble's central promise: yesterday does not open today"

# ---------------------------------------------------------------- bubble_life
k3 = L.key_at(SEED, 3)
blob3 = L.seal(k3, PT, epoch=3, habitat=HAB)
control("honest open at era 3 / same habitat", lambda: L.open_(k3, blob3, epoch=3, habitat=HAB))
attack("era swap: open era-3 blob as era 2", lambda: L.open_(k3, blob3, epoch=2, habitat=HAB), (L.LifeError,))
attack("habitat swap", lambda: L.open_(k3, blob3, epoch=3, habitat=HAB2), (L.LifeError,))
attack("habitat prefix truncation", lambda: L.open_(k3, blob3, epoch=3, habitat=HAB[:-1]), (L.LifeError,))
attack("wrong seed, same era", lambda: L.open_(L.key_at(OTHER, 3), blob3, epoch=3, habitat=HAB), (L.LifeError,))
blob1 = L.seal(SEED, PT, epoch=1, habitat=HAB)
attack("era-1 blob opened at era 5", lambda: L.open_(L.key_at(SEED, 5), blob1, epoch=5, habitat=HAB), (L.LifeError,))

# bit-flip sweep over every byte of nonce||ct||tag
flips_landed = []
for i in range(len(blob3)):
    bad = bytearray(blob3)
    bad[i] ^= 0x01
    try:
        L.open_(k3, bytes(bad), epoch=3, habitat=HAB)
        flips_landed.append(i)
    except L.LifeError:
        pass
    except Exception as e:
        flips_landed.append((i, type(e).__name__))
RESULTS.append({"attack": f"bit-flip sweep ({len(blob3)} positions)",
                "verdict": "blocked" if not flips_landed else "LANDED",
                "detail": f"{len(blob3) - len(flips_landed)}/{len(blob3)} refused; landed={flips_landed[:5]}"})

# truncation sweep
trunc_landed = []
for n in range(0, len(blob3)):
    try:
        L.open_(k3, blob3[:n], epoch=3, habitat=HAB)
        trunc_landed.append(n)
    except L.LifeError:
        pass
    except Exception as e:
        trunc_landed.append((n, type(e).__name__))
RESULTS.append({"attack": f"truncation sweep ({len(blob3)} lengths)",
                "verdict": "blocked" if not trunc_landed else "LANDED",
                "detail": f"landed={trunc_landed[:5]}"})

nonces = {L.seal(k3, PT, epoch=3, habitat=HAB)[:12] for _ in range(500)}
RESULTS.append({"attack": "nonce reuse across 500 seals",
                "verdict": "blocked" if len(nonces) == 500 else "LANDED",
                "detail": f"{len(nonces)} distinct nonces of 500"})

# ---------------------------------------------------------------- strand / store
s5 = S.Strand.start(SEED).advance_to(5)
blob5 = L.seal(s5.key, PT, epoch=5, habitat=HAB)
forged = struct.pack(">Q", 5) + L.key_at(SEED, 1)
attack("forged strand token: era field 5, era-1 key",
       lambda: L.open_(S.Strand.resume(forged).key, blob5, epoch=5, habitat=HAB), (L.LifeError,))
attack("strand token one byte short", lambda: S.Strand.resume(forged[:-1]), (S.StrandError,))

with tempfile.TemporaryDirectory() as td:
    vault = os.urandom(32)
    st = E.EpochStore(td, window=2)
    st.put(3, k3, vault_key=vault)
    control("honest store round-trip", lambda: st.get(3, vault_key=vault))
    st.prune(10, vault_key=vault)
    attack("resurrect a destroyed era", lambda: st.put(3, k3, vault_key=vault), (E.StoreError,))
    attack("read a destroyed era", lambda: st.get(3, vault_key=vault), (E.StoreError,))
    st.put(9, L.key_at(SEED, 9), vault_key=vault)
    attack("read with the wrong vault key", lambda: st.get(9, vault_key=os.urandom(32)), (E.StoreError,))
    p = st._era_path(9)
    raw = bytearray(open(p, "rb").read())
    raw[-1] ^= 0x01
    open(p, "wb").write(bytes(raw))
    attack("tamper the stored era ciphertext", lambda: st.get(9, vault_key=vault), (E.StoreError,))

# ---------------------------------------------------------------- sats_core
w = C.ReplayWindow()
control("fresh sequence accepted", lambda: (w.accept(7) or (_ for _ in ()).throw(AssertionError("fresh refused"))))
RESULTS.append({"attack": "replay of an accepted sequence", "verdict": "blocked" if not w.accept(7) else "LANDED",
                "detail": "second accept(7) returned False"})
RESULTS.append({"attack": "negative sequence", "verdict": "blocked" if not w.accept(-1) else "LANDED", "detail": "accept(-1)"})
RESULTS.append({"attack": "bool sequence", "verdict": "blocked" if not w.accept(True) else "LANDED", "detail": "accept(True)"})
over = w.accept(2**64)
RESULTS.append({"attack": "sequence beyond u64 (2**64)", "verdict": "LANDED" if over else "blocked",
                "detail": f"accept(2**64) = {over}; the wire carries u64 only"})

ids = C.IdempotencyStore()
ids.check_and_set(b"txn-1")
try:
    again = ids.check_and_set(bytearray(b"txn-1"))
    RESULTS.append({"attack": "idempotency: same id as bytearray",
                    "verdict": "blocked" if not again else "LANDED", "detail": f"returned {again}"})
except Exception as e:
    RESULTS.append({"attack": "idempotency: same id as bytearray", "verdict": "CRASH",
                    "type": type(e).__name__, "detail": str(e)[:140]})
try:
    mv = ids.check_and_set(memoryview(b"txn-1"))
    RESULTS.append({"attack": "idempotency: same id as memoryview",
                    "verdict": "blocked" if not mv else "LANDED", "detail": f"returned {mv}"})
except Exception as e:
    RESULTS.append({"attack": "idempotency: same id as memoryview", "verdict": "CRASH",
                    "type": type(e).__name__, "detail": str(e)[:140]})
try:
    ids.check_and_set("txn-1")
    RESULTS.append({"attack": "idempotency: same id as str", "verdict": "LANDED", "detail": "str accepted"})
except TypeError:
    RESULTS.append({"attack": "idempotency: same id as str", "verdict": "blocked", "type": "TypeError", "detail": "bytes-only contract"})

attack("suite downgrade: client sats/0 vs server sats/1", lambda: C.select_suite(["sats/0"], ["sats/1"]), (C.DowngradeError,))

# oversized declared suites length
ch_state, ch_blob = C.client_hello(["sats/1"])
hostile = b"SATS-CH|" + struct.pack(">I", 0xFFFFFFFF) + ch_blob[12:]
t0 = time.time()
attack("client hello declaring 4 GiB of suites", lambda: C._parse_client_hello(hostile), (C.DecodeError,))
RESULTS[-1]["detail"] += f" (took {time.time() - t0:.3f}s)"

# AEAD aad swap
key = os.urandom(32)
ct = C.aead_encrypt(key, PT, b"aad-one")
control("honest AEAD round-trip", lambda: C.aead_decrypt(key, ct, b"aad-one"))
attack("AEAD with a different AAD", lambda: C.aead_decrypt(key, ct, b"aad-two"), (C.AuthError,))

# full handshake, then confirm-tag substitution
cs, ch = C.client_hello(["sats/1"])
ss, sh = C.server_hello(ch, ["sats/1"])
cf, fin = C.client_finish(cs, sh)
control("honest handshake completes", lambda: C.server_finish(ss, fin))
tampered = sh[:-1] + bytes([sh[-1] ^ 0x01])
attack("server confirm tag flipped", lambda: C.client_finish(dict(cs), tampered), (C.AuthError, C.DecodeError))
attack("client finish confirm flipped", lambda: C.server_finish(dict(ss), fin[:-1] + bytes([fin[-1] ^ 0x01])), (C.AuthError,))

# cross-session: a finish from another handshake
cs2, ch2 = C.client_hello(["sats/1"])
ss2, sh2 = C.server_hello(ch2, ["sats/1"])
cf2, fin2 = C.client_finish(cs2, sh2)
attack("finish from a different session", lambda: C.server_finish(dict(ss), fin2), (C.AuthError,))

# ML-DSA transaction
sk = mldsa.MLDSA87PrivateKey.generate()
fields = dict(version=1, suite="sats/1", sender=b"A" * 16, recipient=b"B" * 16,
              seq=1, timestamp=2, txn_id=b"T" * 16, payload=b"pay")
sig = C.sign_transaction(sk, fields)
control("honest transaction verifies", lambda: C.verify_transaction(sk.public_key(), fields, sig))
attack("payload substituted after signing", lambda: C.verify_transaction(sk.public_key(), {**fields, "payload": b"PAY"}, sig), (C.AuthError,))
attack("recipient substituted after signing", lambda: C.verify_transaction(sk.public_key(), {**fields, "recipient": b"C" * 16}, sig), (C.AuthError,))
attack("seq substituted after signing", lambda: C.verify_transaction(sk.public_key(), {**fields, "seq": 2}, sig), (C.AuthError,))
attack("wrong public key", lambda: C.verify_transaction(mldsa.MLDSA87PrivateKey.generate().public_key(), fields, sig), (C.AuthError,))
attack("signature bit flipped", lambda: C.verify_transaction(sk.public_key(), fields, sig[:-1] + bytes([sig[-1] ^ 1])), (C.AuthError,))

# ---------------------------------------------------------------- report
blocked = sum(1 for r in RESULTS if r["verdict"] == "blocked")
landed = [r for r in RESULTS if r["verdict"] == "LANDED"]
wrong = [r for r in RESULTS if r["verdict"] in ("WRONG-TYPE", "CRASH")]
print(f"controls: {sum(1 for c in CONTROLS if c['ok'])}/{len(CONTROLS)} honest cases succeeded")
for c in CONTROLS:
    if not c["ok"]:
        print("  CONTROL FAILED:", c)
print(f"attacks: {len(RESULTS)}  blocked={blocked}  landed={len(landed)}  wrong-type/crash={len(wrong)}")
for r in RESULTS:
    mark = {"blocked": "BLOCKED", "LANDED": "LANDED ", "WRONG-TYPE": "WRONGTYPE", "CRASH": "CRASH  "}[r["verdict"]]
    print(f"  {mark} {r['attack']}" + (f"  [{r.get('type', '')}] {r.get('detail', '')}" if r["verdict"] != "blocked" else f"  [{r.get('type', '')}]"))
out = {"controls": CONTROLS, "attacks": RESULTS,
       "summary": {"attacks": len(RESULTS), "blocked": blocked, "landed": len(landed), "wrong_type": len(wrong)}}
with open(sys.argv[2] if len(sys.argv) > 2 else "redteam.json", "w", encoding="utf-8") as fh:
    json.dump(out, fh, indent=1)
