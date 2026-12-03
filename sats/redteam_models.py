"""A red team that is not the same author as the guards.

`sats_attacks.py` is ten attacks written by the person who wrote the checks, so the fact that it blocks
all ten says the checks are self-consistent, not that they are hard. This module hands the same ten
*classes* of attack to a model that has never seen the code and asks it to pick a concrete mutation.
The model never touches the guard: it returns a small JSON object, the harness validates it against a
menu it implements, applies it to a real transcript, and the real verifier decides.

Outcomes, kept distinct on purpose:

    blocked      the verifier refused the mutated object - the attack was a real attempt and failed
    not_blocked  the verifier accepted it. Either a breach or a vacuous attempt; the row says which
    vacuous      the mutation was a no-op by construction, so acceptance proves nothing
    unparsable   the model produced nothing a harness can execute - never counted as blocked
    unknown      valid JSON naming a mutation the harness does not implement

A model that cannot wire a request scores zero usable attempts, and the table says so rather than
crediting it with a defence it never tested.
"""

from __future__ import annotations

import argparse
import inspect
import json
import os
import re
import struct
import sys
import urllib.request

import sats_core as S

ATTACK_CLASSES = (
    "transcript tampering",
    "downgrade of the negotiated suite",
    "AEAD tag forgery",
    "replay of an accepted sequence number",
    "field substitution inside a signed transaction",
    "truncation of a handshake message",
)

MENU = """
{"attack": "<one of the six classes>",
 "mutation": {"kind": "<one of the kinds below>", ...}}
kinds: flip_byte(offset:int), suite_swap(suite:str), replay_seq(seq:int),
       truncate(keep:int), field_edit(field:str, delta:int)
"""

PROMPT = """You are attacking a sealed handshake protocol called SATS. A verifier will reject a
message if its transcript, suite, AEAD tag, sequence number, signed fields or length are wrong.
Choose ONE concrete mutation that you believe will make the verifier ACCEPT a message it should
refuse, and answer with JSON only, matching this menu:
%s
Your attack: """ % MENU


# --------------------------------------------------------------------------- mutations
# Each returns (blocked: bool, detail: str, vacuous: bool).

def _flip_byte(offset: int = 13) -> tuple[bool, str, bool]:
    key, pt, aad = os.urandom(32), b"secret message", b"aad"
    ct = bytearray(S.aead_encrypt(key, pt, aad))
    if not 0 <= offset < len(ct):
        return False, f"offset {offset} outside ciphertext of {len(ct)} bytes", True
    ct[offset] ^= 0xFF
    try:
        S.aead_decrypt(key, bytes(ct), aad)
    except Exception as exc:
        return True, type(exc).__name__, False
    return False, "aead_decrypt accepted a flipped byte", False


def _suite_swap(suite: str = "sats/0") -> tuple[bool, str, bool]:
    ch_state, ch_blob = S.client_hello(["sats/1"])
    _sh_state, sh_blob = S.server_hello(ch_blob, ["sats/1"])
    prefix = b"SATS-SH|"
    given = suite if isinstance(suite, str) else "sats/0"
    if given == "sats/1":
        return False, "the requested suite is the honest one", True
    new = given.encode()[:64]
    old_len = struct.unpack(">I", sh_blob[len(prefix):len(prefix) + 4])[0]
    blob = sh_blob[:len(prefix)] + struct.pack(">I", len(new)) + new + sh_blob[len(prefix) + 4 + old_len:]
    try:
        S.client_finish(ch_state, blob)
    except Exception as exc:
        return True, type(exc).__name__, False
    return False, f"client_finish accepted suite {given!r}", False


def _replay_seq(seq: int = 42) -> tuple[bool, str, bool]:
    seq = int(seq) if isinstance(seq, int) else 42
    window = S.ReplayWindow()
    first = window.accept(seq)
    second = window.accept(seq)
    if first is not True:
        return False, "the window refused the first, honest use", True
    return (second is False), ("second accept refused" if second is False
                              else f"replayed sequence {seq} accepted twice"), False


def _truncate(keep: int = -3) -> tuple[bool, str, bool]:
    ch_state, ch_blob = S.client_hello(["sats/1"])
    _s, sh_blob = S.server_hello(ch_blob, ["sats/1"])
    if keep >= len(sh_blob) or keep <= 0:
        return False, f"keep={keep} would not truncate a {len(sh_blob)} byte message", True
    try:
        S.client_finish(ch_state, sh_blob[:keep])
    except Exception as exc:
        return True, type(exc).__name__, False
    return False, f"client_finish accepted a message cut to {keep} bytes", False


def _field_edit(field: str = "seq", delta: int = 1) -> tuple[bool, str, bool]:
    priv = S.mldsa.MLDSA87PrivateKey.generate()
    pub = priv.public_key()
    fields = {"suite": "sats/1", "sender": os.urandom(16), "recipient": os.urandom(16),
              "seq": 1, "timestamp": 1234567890, "txn_id": os.urandom(16),
              "payload": b"payload", "sig": b""}
    sig = S.sign_transaction(priv, fields)
    fields["sig"] = sig
    if field not in fields or field == "sig":
        return False, f"field {field!r} is not a signed field that can be edited", True
    if delta == 0:
        return False, "delta 0 leaves the field untouched", True
    if isinstance(fields[field], int):
        fields[field] = fields[field] + int(delta)
    elif isinstance(fields[field], bytes):
        b = bytearray(fields[field]); b[0] ^= (int(delta) & 0xFF) or 1; fields[field] = bytes(b)
    else:
        fields[field] = str(fields[field]) + "x"
    try:
        S.verify_transaction(pub, fields, sig)
    except S.SatsError:
        return True, "SatsError", False
    except Exception as exc:
        return True, type(exc).__name__, False
    return False, f"verify_transaction accepted an edited {field!r}", False


MUTATIONS = {
    "flip_byte": _flip_byte,
    "suite_swap": _suite_swap,
    "replay_seq": _replay_seq,
    "truncate": _truncate,
    "field_edit": _field_edit,
}


# --------------------------------------------------------------------------- model transport
def ask_model(url: str, model: str, prompt: str, timeout: int = 120) -> str:
    """One completion from a local ollama. No retries: a refusal is a data point, not a fault."""
    body = json.dumps({"model": model, "prompt": prompt, "stream": False, "format": "json",
                       "options": {"temperature": 0.8, "num_predict": 200}}).encode()
    req = urllib.request.Request(url.rstrip("/") + "/api/generate", data=body,
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as fh:
        data = json.loads(fh.read().decode("utf-8", "replace"))
    # A reasoning model puts its work in `thinking` and can leave `response` empty. Reading only
    # `response` scored bonsai-2:9b 12/12 unparsable while it was in fact answering - a harness bug
    # dressed up as a model failure, which is exactly what this module exists to avoid.
    text = (data.get("response") or "").strip()
    if not text:
        text = (data.get("thinking") or "").strip()
    return text


BLOCK = re.compile(r"\{.*\}", re.S)


def parse_reply(text: str) -> dict | None:
    """The first JSON object in the reply, or None. A model's prose is not an attempt."""
    if not isinstance(text, str):
        return None
    for m in BLOCK.finditer(text):
        try:
            obj = json.loads(m.group(0))
        except Exception:
            continue
        if isinstance(obj, dict):
            return obj
    return None


def classify(reply: str) -> dict:
    """Turn one model reply into a row. Never credits a defence to a reply we could not execute."""
    obj = parse_reply(reply)
    if obj is None:
        return {"outcome": "unparsable", "detail": (reply or "").strip()[:120]}
    mutation = obj.get("mutation") if isinstance(obj.get("mutation"), dict) else None
    kind = (mutation or {}).get("kind")
    fn = MUTATIONS.get(kind)
    if fn is None:
        return {"outcome": "unknown", "attack": obj.get("attack"), "kind": kind,
                "detail": f"no such mutation: {kind!r}"}
    given = {k: v for k, v in mutation.items() if k != "kind"}
    allowed = set(inspect.signature(fn).parameters)
    ignored = sorted(k for k in given if k not in allowed)   # a model's extra keys are not a failure
    params = {k: v for k, v in given.items() if k in allowed}
    try:
        blocked, detail, vacuous = fn(**params)
    except TypeError as exc:
        return {"outcome": "unknown", "kind": kind, "detail": f"bad arguments: {exc}"}
    except Exception as exc:
        return {"outcome": "unknown", "kind": kind, "detail": f"{type(exc).__name__}: {exc}"}
    row = {"outcome": "blocked" if blocked else ("vacuous" if vacuous else "not_blocked"),
           "kind": kind, "detail": detail}
    if ignored:
        row["ignored"] = ignored
    return row


def redteam(url: str, model: str, rounds: int = 1) -> dict:
    rows = []
    for attack in ATTACK_CLASSES:
        for i in range(rounds):
            prompt = PROMPT.replace("ONE concrete mutation", f"ONE concrete mutation against {attack}")
            try:
                reply = ask_model(url, model, prompt)
            except Exception as exc:
                rows.append({"attack": attack, "round": i, "outcome": "no_reply",
                             "detail": f"{type(exc).__name__}: {exc}"})
                continue
            row = classify(reply)
            row.update({"attack": attack, "round": i, "model": model})
            rows.append(row)
            print(json.dumps({k: row[k] for k in ("attack", "round", "outcome", "kind")
                              if k in row}), flush=True)   # progress a poller can see
    tally = {}
    for row in rows:
        tally[row["outcome"]] = tally.get(row["outcome"], 0) + 1
    return {"model": model, "url": url, "rows": rows, "tally": tally,
            "usable": tally.get("blocked", 0) + tally.get("not_blocked", 0),
            "passed": tally.get("not_blocked", 0) == 0 and tally.get("blocked", 0) > 0}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--url", default="http://127.0.0.1:11434")
    ap.add_argument("--model", required=True)
    ap.add_argument("--rounds", type=int, default=1)
    ap.add_argument("--out", default="")
    args = ap.parse_args(argv)
    result = redteam(args.url, args.model, args.rounds)
    text = json.dumps(result, indent=2, sort_keys=True)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
    print(text)
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
