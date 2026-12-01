"""Seal the SATS pipeline.

For each stage: run its gate, capture the real transcript as a log, hash the
artifact, sign the claim, append to the ledger. Then re-verify the whole ledger
from disk. The verdict is computed, not asserted.

    python seal_process.py            # build/append the ledger and verify it
    python seal_process.py --verify   # verify only
"""
from __future__ import annotations

import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.dirname(HERE)
sys.path.insert(0, HERE)

import sats_seal as L  # noqa: E402

LOGS = os.path.join(HERE, "logs")
KEYS = os.path.join(HERE, "keys")
LEDGER = os.path.join(HERE, "ledger.jsonl")

# stage, artifact (relative to BASE), gate command, cwd (relative to BASE), residual risk
STAGES = [
    ("plan", "sats/secure-transaction-plan.md",
     "python -m unittest -q test_plan", "sats", 0.01),
    ("build", "sats/sats_core.py",
     "python -m unittest -q test_sats test_harden && python sats_fuzz.py --seed 1 --cases 2000", "sats", 0.005),
    ("test", "sats/test_sats.py",
     "python -m unittest -q test_sats test_harden && python sats_fuzz.py --seed 1 --cases 2000", "sats", 0.005),
    ("validate", "sats/test_seal.py",
     "python -m unittest -q test_seal test_repro test_port", "sats", 0.005),
    ("security", "sats/sats_security_review.md",
     "python -c \"import pathlib,sys; d=pathlib.Path(sys.argv[1]).read_text(encoding='utf-8').lower(); assert 'reference implementation, not production crypto' in d; assert len(d) > 1500\" sats_security_review.md",
     "sats", 0.01),
    ("hack", "sats/sats_attacks.py",
     "python -m unittest -q test_hack_gate test_redteam", "sats", 0.005),
    ("bench", "sats/bench-cg66.json",
     "python bench_sats.py", "sats", 0.005),
]


REPRO_HOSTS = ("8020", "8021")
REPRO_STAGES = [s[0] for s in STAGES]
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


def repro_verdict(log_path: str) -> str:
    text = open(log_path, encoding="utf-8", errors="replace").read()
    good = ("OK" in text or "PASS" in text or "review ok" in text or "written bench" in text)
    bad = ("FAILED" in text or "Traceback (most recent call last)" in text or "BREACH" in text)
    return "PASS" if good and not bad else "FAIL"


def add_reproductions() -> None:
    priv = load_operator_key()
    for stage in REPRO_STAGES:
        for host in REPRO_HOSTS:
            log = os.path.join(LOGS, f"repro-{stage}-{host}.log")
            if not os.path.exists(log):
                print(f"  {stage:<10} {host}: no transcript, skipped")
                continue
            import hashlib
            sha = hashlib.sha256(open(log, "rb").read()).hexdigest()
            v = repro_verdict(log)
            L.add_reproduction(LEDGER, priv, stage=stage, host=host, verdict=v,
                               transcript_sha256=sha, transcript_path=log,
                               model_id="gpt-oss:120b")
            print(f"  {stage:<10} {host}: {v}")


def verify_only(strict: bool | None = None) -> int:
    pub = L.load_pub(os.path.join(KEYS, "key.pub.pem"))
    if strict is None:
        strict = "--strict" in sys.argv
    r = L.verify(LEDGER, pub, require_reproductions=strict,
                 min_reproductions=(2 if strict else 1))
    print(f"VERDICT: {'PASS' if r['ok'] else 'FAIL'}  risk={r['risk']:.4f}  blocks={len(r['checks'])}"
          + ("  [strict k=2]" if strict else ""))
    for c in r["checks"]:
        print(f"  [{c['index']}] {c['stage']:<10} {'ok' if c['ok'] else 'FAIL'}")
    for why in r["reasons"]:
        print(f"  ! {why}")
    return 0 if r["ok"] else 1


def build() -> int:
    os.makedirs(LOGS, exist_ok=True)
    if not os.path.exists(os.path.join(KEYS, "key.priv.pem")):
        L.write_keypair(KEYS)
        print(f"keypair written to {KEYS}")
    if os.path.exists(LEDGER):
        os.remove(LEDGER)
    priv = load_operator_key()

    for stage, artifact, gate, cwd, risk in STAGES:
        log_path = os.path.join(LOGS, f"{stage}.log")
        p = subprocess.run(gate, shell=True, cwd=os.path.join(BASE, cwd),
                           capture_output=True, text=True, timeout=1800)
        with open(log_path, "w", encoding="utf-8") as fh:
            fh.write(p.stdout or "")
            fh.write(p.stderr or "")
        blk = L.add_stage(
            LEDGER, priv,
            stage=stage,
            artifact_path=os.path.join(BASE, artifact),
            gate_cmd=gate,
            gate_rc=p.returncode,
            gate_log_path=log_path,
            model_id="gpt-oss:120b",
            host=os.uname().nodename if hasattr(os, "uname") else os.environ.get("COMPUTERNAME", "unknown"),
            residual_risk=risk,
        )
        tail = (p.stdout or p.stderr or "").strip().splitlines()[-1:] or [""]
        print(f"  {stage:<10} rc={p.returncode}  {tail[0][:60]}  block={blk['block_hash'][:16]}")
    return verify_only(False)


if __name__ == "__main__":
    if "--verify" in sys.argv:
        raise SystemExit(verify_only())
    rc = build()
    if rc == 0 and "--reproduce" in sys.argv:
        print("reproductions:")
        add_reproductions()
        rc = verify_only()
    raise SystemExit(rc)
