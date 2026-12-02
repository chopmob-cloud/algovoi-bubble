import os
import struct
import sys
import random
import sats_core as S

# Deterministic RNG for non-key randomness
_rand = random.Random(1337)

# ----------------------------------------------------------------------
# Existing attacks (renamed to match required public names)
# ----------------------------------------------------------------------
def transcript():
    # transcript attack: flip a byte in server_hello
    ch_state, ch_blob = S.client_hello(["sats/1"])
    sh_state, sh_blob = S.server_hello(ch_blob, ["sats/1"])
    bad = bytearray(sh_blob)
    if len(bad) > 10:
        bad[10] ^= 0xFF
    try:
        S.client_finish(ch_state, bytes(bad))
    except Exception as e:
        return True, f"{type(e).__name__}"
    return False, "client_finish succeeded"


def replay():
    # replay attack: second accept should be False
    rw = S.ReplayWindow()
    _ = rw.accept(42)  # first time, should be True
    second = rw.accept(42)
    if second is False:
        return True, "False"
    else:
        return False, f"second accept returned {second}"


def downgrade():
    # downgrade attack: change suite to sats/0
    ch_state, ch_blob = S.client_hello(["sats/1"])
    sh_state, sh_blob = S.server_hello(ch_blob, ["sats/1"])
    prefix_len = len(b"SATS-SH|")
    suite_len = struct.unpack(">I", sh_blob[prefix_len:prefix_len + 4])[0]
    new_suite = b"sats/0"
    new_len = len(new_suite)
    new_blob = (
        sh_blob[:prefix_len]
        + struct.pack(">I", new_len)
        + new_suite
        + sh_blob[prefix_len + 4 + suite_len :]
    )
    try:
        S.client_finish(ch_state, new_blob)
    except Exception as e:
        return True, f"{type(e).__name__}"
    return False, "client_finish succeeded with modified suite"


def aead():
    # aead authentication tag flip
    key = os.urandom(32)
    pt = b"secret message"
    aad = b"aad"
    ct = S.aead_encrypt(key, pt, aad)
    bad = bytearray(ct)
    if len(bad) > 13:
        bad[13] ^= 0xFF
    try:
        S.aead_decrypt(key, bytes(bad), aad)
    except Exception as e:
        return True, f"{type(e).__name__}"
    return False, "decryption succeeded despite tampering"


def nonce():
    # nonce uniqueness
    key = os.urandom(32)
    pt = b"repeat"
    aad = b""
    ct1 = S.aead_encrypt(key, pt, aad)
    ct2 = S.aead_encrypt(key, pt, aad)
    n1, n2 = ct1[:12], ct2[:12]
    try:
        d1 = S.aead_decrypt(key, ct1, aad)
        d2 = S.aead_decrypt(key, ct2, aad)
    except Exception as e:
        return False, f"decryption failed: {type(e).__name__}"
    if n1 != n2 and d1 == pt and d2 == pt:
        return True, "True"
    else:
        return False, "nonces equal or decryption mismatch"


def length():
    # length attacks on envelope
    fields = {
        "suite": "sats/1",
        "sender": os.urandom(16),
        "recipient": os.urandom(16),
        "seq": 1,
        "timestamp": 1234567890,
        "txn_id": os.urandom(16),
        "payload": b"payload",
        "sig": b"signature",
    }
    env = S.encode_envelope(fields)
    truncated = env[:-1]
    extra = env + b"\x00"
    ok = True
    for blob in (truncated, extra):
        try:
            S.decode_envelope(blob)
            ok = False
        except S.DecodeError:
            continue
        except Exception:
            ok = False
    if ok:
        return True, "True"
    else:
        return False, "decode succeeded on malformed envelope"


def confirm():
    # confirm tag tampering
    ch_state, ch_blob = S.client_hello(["sats/1"])
    sh_state, sh_blob = S.server_hello(ch_blob, ["sats/1"])
    client_state, fin_blob = S.client_finish(ch_state, sh_blob)
    bad_fin = b"SATS-FIN|" + os.urandom(48)
    try:
        S.server_finish(sh_state, bad_fin)
    except Exception as e:
        return True, f"{type(e).__name__}"
    return False, "server_finish succeeded with bad confirm"


def signature():
    # signature verification with wrong key
    priv_a = S.mldsa.MLDSA87PrivateKey.generate()
    pub_b = S.mldsa.MLDSA87PrivateKey.generate().public_key()
    fields = {
        "suite": "sats/1",
        "sender": os.urandom(16),
        "recipient": os.urandom(16),
        "seq": 1,
        "timestamp": 1234567890,
        "txn_id": os.urandom(16),
        "payload": b"payload",
        "sig": b"",  # placeholder
    }
    sig = S.sign_transaction(priv_a, fields)
    fields["sig"] = sig
    try:
        S.verify_transaction(pub_b, fields, sig)
    except Exception as e:
        return True, f"{type(e).__name__}"
    return False, "verification succeeded with wrong key"


# ----------------------------------------------------------------------
# New attacks
# ----------------------------------------------------------------------
def cross_session():
    # Run two independent handshakes and try to reuse a finish blob across sessions
    # Session A
    ch_state_a, ch_blob_a = S.client_hello(["sats/1"])
    sh_state_a, sh_blob_a = S.server_hello(ch_blob_a, ["sats/1"])
    client_state_a, fin_blob_a = S.client_finish(ch_state_a, sh_blob_a)

    # Session B
    ch_state_b, ch_blob_b = S.client_hello(["sats/1"])
    sh_state_b, sh_blob_b = S.server_hello(ch_blob_b, ["sats/1"])
    client_state_b, fin_blob_b = S.client_finish(ch_state_b, sh_blob_b)

    # Attempt to feed A's finish blob into B's server_finish – should be rejected
    try:
        S.server_finish(sh_state_b, fin_blob_a)
    except S.SatsError:
        # Ensure B's own finish still works
        try:
            S.server_finish(sh_state_b, fin_blob_b)
        except Exception as e2:
            return False, f"B own finish failed: {type(e2).__name__}"
        return True, "SatsError"
    except Exception as e:
        return False, f"Unexpected exception: {type(e).__name__}"
    else:
        return False, "cross-session finish succeeded unexpectedly"


def field_substitution():
    # Sign a valid transaction, then modify a signed field and verify
    priv = S.mldsa.MLDSA87PrivateKey.generate()
    pub = priv.public_key()
    fields = {
        "suite": "sats/1",
        "sender": os.urandom(16),
        "recipient": os.urandom(16),
        "seq": 1,
        "timestamp": 1234567890,
        "txn_id": os.urandom(16),
        "payload": b"payload",
        "sig": b"",  # placeholder
    }
    sig = S.sign_transaction(priv, fields)
    fields["sig"] = sig

    # Substitute one signed field (choose seq)
    fields["seq"] = fields["seq"] + 1

    try:
        S.verify_transaction(pub, fields, sig)
    except S.SatsError:
        return True, "SatsError"
    except Exception as e:
        return False, f"Unexpected exception: {type(e).__name__}"
    else:
        return False, "verification succeeded despite field substitution"


# ----------------------------------------------------------------------
# Public interface
# ----------------------------------------------------------------------
ATTACKS = [
    (1, "transcript", transcript),
    (2, "replay", replay),
    (3, "downgrade", downgrade),
    (4, "aead", aead),
    (5, "nonce", nonce),
    (6, "length", length),
    (7, "confirm", confirm),
    (8, "signature", signature),
    (9, "cross_session", cross_session),
    (10, "field_substitution", field_substitution),
]


def run() -> int:
    blocked = 0
    for num, name, func in ATTACKS:
        ok, detail = func()
        if ok:
            blocked += 1
            print(f"ATTACK {num} {name}: BLOCKED ({detail})")
        else:
            print(f"ATTACK {num} {name}: BREACH ({detail})")
    print(f"SUMMARY: {blocked}/10 blocked")
    return 0 if blocked == 10 else 1


if __name__ == "__main__":
    sys.exit(run())
