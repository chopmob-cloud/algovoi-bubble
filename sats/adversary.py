"""Throwaway reference for gate validation only. Not shipped."""
from __future__ import annotations

import hashlib
import json
import os
import shutil

import bubble as B
import constellation as C
import sats_seal as L
import shards as S

STAGES = getattr(L, "REQUIRED_STAGES", ["plan", "build", "test", "hack", "security", "bench", "validate"])

ATTACKS = ["noop", "splice_foreign_block", "replay_block", "duplicate_block", "truncate_ledger",
           "repoint_child", "substitute_shard", "downgrade_k", "collapse_devices", "rewrite_audit"]
def operator_key_path() -> str:
    """Where the operator signing key lives. Outside the tree by contract; override with SATS_KEY_PATH."""
    import os as _os
    return _os.environ.get("SATS_KEY_PATH") or _os.path.join(
        _os.path.expanduser("~"), "sats-custody", "key.priv.pem")


def load_operator_key(path: str | None = None):
    """Custody-checked load. Refuses a key that resolves inside the shipped tree."""
    import sats_custody as CU
    chosen = path or operator_key_path()
    CU.assert_operator_key(chosen)
    return L.load_priv(chosen)


def _sha(path: str) -> str:
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def _make_leaf(root: str, hosts) -> str:
    os.makedirs(os.path.join(root, "logs"), exist_ok=True)
    priv_path, _ = L.write_keypair(root)
    priv = load_operator_key(priv_path)
    ledger = os.path.join(root, "ledger.jsonl")
    for st in STAGES:
        art = os.path.join(root, f"{st}.bin")
        with open(art, "wb") as fh:
            fh.write((st + "".join(hosts)).encode() * 4)
        log = os.path.join(root, "logs", f"{st}-{hosts[0]}.log")
        with open(log, "w", encoding="utf-8") as fh:
            fh.write(f"gate {st} on {hosts[0]}\nOK\n")
        L.add_stage(ledger, priv, stage=st, artifact_path=art, gate_cmd=f"gate-{st}",
                    gate_rc=0, gate_log_path=log, model_id="gpt-oss:120b", host=hosts[0],
                    residual_risk=0.005)
    for st in STAGES:
        for h in hosts:
            log = os.path.join(root, "logs", f"{st}-{h}.log")
            if not os.path.exists(log):
                with open(log, "w", encoding="utf-8") as fh:
                    fh.write(f"gate {st} on {h}\nOK\n")
            L.add_reproduction(ledger, priv, stage=st, host=h, verdict="PASS",
                               transcript_sha256=_sha(log), transcript_path=log,
                               model_id="gpt-oss:120b")
    return ledger


def build_fixture(dest: str) -> dict:
    os.makedirs(dest, exist_ok=True)
    bb1 = os.path.join(dest, "bubbles", "bb1")
    bb2 = os.path.join(dest, "bubbles", "bb2")
    led1 = _make_leaf(bb1, ("8020", "8021", "workstation"))
    led2 = _make_leaf(bb2, ("8021", "8020", "workstation"))

    mk = os.path.join(dest, "bubbles", "mergekeys")
    os.makedirs(mk, exist_ok=True)
    mpriv, _ = L.write_keypair(mk)
    merged = os.path.join(dest, "bubbles", "merged")
    B.merge([bb1, bb2], mpriv, merged, threshold=2)

    con = os.path.join(dest, "constellation")
    os.makedirs(con, exist_ok=True)
    kpriv, kpub = L.write_keypair(con)
    pem = open(kpriv, "rb").read()
    parts = S.split(pem, 3, 2)
    devs = ["8020", "8021", "workstation"]
    shard_dirs = []
    for i, (sh, dev) in enumerate(zip(parts["shards"], devs)):
        d = os.path.join(con, "shards", f"shard-{i}")
        os.makedirs(d, exist_ok=True)
        open(os.path.join(d, "shard.bin"), "wb").write(sh)
        open(os.path.join(d, "commitment.txt"), "w").write(parts["commitments"][i] + "\n")
        open(os.path.join(d, "device.txt"), "w").write(dev + "\n")
        shard_dirs.append(d)
    opd = os.path.join(con, "operator")
    os.makedirs(opd, exist_ok=True)
    opriv, _ = L.write_keypair(opd)
    root = {"pub_pem": open(kpub).read(), "commitments": parts["commitments"],
            "devices": devs, "n": 3, "k": 2}
    rootdir = os.path.join(con, "root")
    C.publish(rootdir, root, opriv)

    audit = os.path.join(con, "audit.jsonl")
    C.reconstruct(rootdir, shard_dirs[:2], os.path.join(con, "live.pem"),
                  operator="fixture", reason="fixture build", audit_path=audit)

    return {"ledger": led1, "ledger_pub": os.path.join(bb1, "key.pub.pem"),
            "ledger2": led2, "merged": os.path.join(merged, "ledger.jsonl"),
            "merged_pub": os.path.join(merged, "key.pub.pem"),
            "root": rootdir, "shards": shard_dirs, "audit": audit}


def _lines(path):
    return open(path, encoding="utf-8").read().splitlines()


def _write_lines(path, lines):
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")


def _verdict(recheck) -> list:
    kind = recheck["kind"]
    if kind == "ledger":
        return L.verify(recheck["path"], L.load_pub(recheck["pub"]),
                        require_reproductions=True, min_reproductions=2)["reasons"]
    if kind == "bubble":
        return B.verify(recheck["path"], recheck["pub"])["reasons"]
    if kind == "constellation":
        return C.verify(recheck["path"], recheck["shards"])["reasons"]
    return C.verify_audit(recheck["path"])["reasons"]


def run(dest: str, attack: str) -> dict:
    fx = build_fixture(dest) if not os.path.isdir(os.path.join(dest, "bubbles")) else None
    fx = fx or _read_fixture(dest)
    work = os.path.join(dest, f"run-{attack}")
    shutil.rmtree(work, True)
    os.makedirs(work)

    if attack == "noop":
        recheck = {"kind": "ledger", "path": fx["ledger"], "pub": fx["ledger_pub"], "shards": []}
    elif attack in ("splice_foreign_block", "replay_block", "duplicate_block", "truncate_ledger"):
        target = os.path.join(work, "bb1")
        shutil.copytree(os.path.dirname(fx["ledger"]), target)
        led = os.path.join(target, "ledger.jsonl")
        mine, theirs = _lines(led), _lines(fx["ledger2"])
        if attack == "splice_foreign_block":
            mine[3] = theirs[3]
        elif attack == "replay_block":
            mine.append(theirs[3])
        elif attack == "duplicate_block":
            mine.insert(3, mine[2])
        else:
            mine = mine[:-2]
        _write_lines(led, mine)
        recheck = {"kind": "ledger", "path": led, "pub": os.path.join(target, "key.pub.pem"), "shards": []}
    elif attack == "repoint_child":
        target = os.path.join(work, "merged")
        shutil.copytree(os.path.dirname(fx["merged"]), target)
        led = os.path.join(target, "ledger.jsonl")
        lines = _lines(led)
        wrap = json.loads(lines[0])
        wrap["manifest"]["children"][0]["path"] = wrap["manifest"]["children"][1]["path"]
        lines[0] = json.dumps(wrap, sort_keys=True, separators=(",", ":"))
        _write_lines(led, lines)
        recheck = {"kind": "bubble", "path": led, "pub": os.path.join(target, "key.pub.pem"), "shards": []}
    elif attack == "substitute_shard":
        rd = os.path.join(work, "root")
        shutil.copytree(fx["root"], rd)
        sd = []
        for d in fx["shards"]:
            c = os.path.join(work, os.path.basename(d))
            shutil.copytree(d, c)
            sd.append(c)
        foreign = S.split(b"x" * 128, 3, 2)["shards"][0]
        open(os.path.join(sd[0], "shard.bin"), "wb").write(foreign)
        # the substituted shard only matters when it is needed: present it plus one genuine
        recheck = {"kind": "constellation", "path": rd, "pub": "", "shards": [sd[0], sd[1]]}
    elif attack == "downgrade_k":
        rd = os.path.join(work, "root")
        shutil.copytree(fx["root"], rd)
        p = os.path.join(rd, "root.json")
        obj = json.loads(open(p).read())
        obj["k"] = 1
        open(p, "w").write(json.dumps(obj, sort_keys=True, separators=(",", ":")))
        recheck = {"kind": "constellation", "path": rd, "pub": "", "shards": fx["shards"]}
    elif attack == "collapse_devices":
        rd = os.path.join(work, "root")
        shutil.copytree(fx["root"], rd)
        a = os.path.join(work, "shard-a")
        b = os.path.join(work, "shard-b")
        shutil.copytree(fx["shards"][0], a)
        shutil.copytree(fx["shards"][1], b)
        open(os.path.join(b, "device.txt"), "w").write("8020\n")     # claims to be the first device
        recheck = {"kind": "constellation", "path": rd, "pub": "", "shards": [a, b]}
    elif attack == "rewrite_audit":
        p = os.path.join(work, "audit.jsonl")
        shutil.copy(fx["audit"], p)
        lines = _lines(p)
        rec = json.loads(lines[0])
        rec["reason"] = "edited by attacker"
        lines[0] = json.dumps(rec, sort_keys=True, separators=(",", ":"))
        _write_lines(p, lines)
        recheck = {"kind": "audit", "path": p, "pub": "", "shards": []}
    else:
        raise ValueError(f"unknown attack {attack!r}")

    reasons = _verdict(recheck)
    return {"attack": attack, "caught": bool(reasons), "check": reasons[0] if reasons else "",
            "detail": "; ".join(reasons[:3]), "recheck": recheck}


def _read_fixture(dest: str) -> dict:
    bb1 = os.path.join(dest, "bubbles", "bb1")
    return {"ledger": os.path.join(bb1, "ledger.jsonl"),
            "ledger_pub": os.path.join(bb1, "key.pub.pem"),
            "ledger2": os.path.join(dest, "bubbles", "bb2", "ledger.jsonl"),
            "merged": os.path.join(dest, "bubbles", "merged", "ledger.jsonl"),
            "merged_pub": os.path.join(dest, "bubbles", "merged", "key.pub.pem"),
            "root": os.path.join(dest, "constellation", "root"),
            "shards": [os.path.join(dest, "constellation", "shards", f"shard-{i}") for i in range(3)],
            "audit": os.path.join(dest, "constellation", "audit.jsonl")}


def run_all(dest: str) -> dict:
    results = [run(dest, a) for a in ATTACKS]
    missed = [r["attack"] for r in results if r["attack"] != "noop" and not r["caught"]]
    noop = next(r for r in results if r["attack"] == "noop")
    ok = not missed and not noop["caught"]
    caught = sum(1 for r in results if r["attack"] != "noop" and r["caught"])
    return {"ok": ok, "caught": caught, "missed": missed, "results": results}
