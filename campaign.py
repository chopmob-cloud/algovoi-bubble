"""Campaign runner: enforce ".239 builds, 8020/8021 prove".

Every tranche goes through the same three steps, and each fails closed:

    python campaign.py deploy sats/sats_core.py sats/sats_fuzz.py
    python campaign.py gate test --cmd "cd /opt/sats && python3 -m unittest -q test_sats test_harden"
    python campaign.py seal

`deploy` refuses to continue when the workers do not hold byte-identical files.
`gate` runs the command on both workers, writes sats/logs/repro-<stage>-<host>.log, and
returns non-zero if either host fails - a transcript is never written for a run that
did not happen.
`seal` rebuilds the ledger, records the reproductions and verifies at strict k=2.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import subprocess
import sys

try:  # drives the Proxmox host; absent from the SATS tree itself
    import pve_deploy as D
except ModuleNotFoundError:  # pragma: no cover - exercised by the deploy path only
    D = None


def _deploy():
    if D is None:
        raise SystemExit("pve_deploy is not installed: campaign.py drives VMs %s from the Proxmox host"
                         % (", ".join(WORKERS),))
    return D

WORKERS = ("8020", "8021")
REMOTE = "/opt/sats"
LOGS = pathlib.Path("sats/logs")
SEAL = pathlib.Path("sats")


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def cmd_deploy(files: list[str]) -> int:
    bad = []
    for f in files:
        p = pathlib.Path(f)
        if not p.exists():
            print(f"BLOCKED  {f}: missing locally")
            return 2
        data = p.read_bytes()
        want = sha(data)
        for w in WORKERS:
            rc = _deploy().put(w, data, f"{REMOTE}/{p.name}")
            if rc != 0:
                bad.append((f, w, "push refused"))
                continue
            _, out = _deploy().guest(w, f"sha256sum {REMOTE}/{p.name} | cut -d' ' -f1")
            got = out.strip().splitlines()[-1] if out.strip() else ""
            ok = got == want
            print(f"{'ok' if ok else 'MISMATCH'}  {p.name:<22} {w}  {got[:16] or '(none)'}")
            if not ok:
                bad.append((f, w, got[:16]))
    if bad:
        print(f"BLOCKED  {len(bad)} hash mismatch(es): nothing downstream may run")
        return 2
    print(f"deploy PASS  {len(files)} file(s) identical on {'/'.join(WORKERS)}")
    return 0


def cmd_gate(stage: str, command: str) -> int:
    LOGS.mkdir(parents=True, exist_ok=True)
    summary = {}
    for w in WORKERS:
        rc, out = _deploy().guest(w, command, timeout=1800)
        path = LOGS / f"repro-{stage}-{w}.log"
        if out:
            path.write_text(out, encoding="utf-8")
        verdict = "PASS" if rc == 0 else "FAIL"
        summary[w] = {"rc": rc, "verdict": verdict, "log": str(path)}
        tail = [l for l in out.strip().splitlines() if l.strip()][-1:] or [""]
        print(f"{verdict}  {w}  rc={rc}  {tail[0][:88]}")
    if any(v["verdict"] != "PASS" for v in summary.values()):
        print("gate FAIL  (no reproduction will be recorded for a failed host)")
        return 1
    print(f"gate PASS  {stage} on {'/'.join(WORKERS)}")
    return 0


def cmd_seal() -> int:
    r = subprocess.run([sys.executable, "seal_process.py", "--reproduce", "--strict"],
                       cwd=str(SEAL), capture_output=True, text=True, timeout=1800)
    tail = (r.stdout + r.stderr).strip().splitlines()[-14:]
    print("\n".join(tail))
    ok = r.returncode == 0
    print("seal PASS" if ok else "seal FAIL")
    return 0 if ok else 1


def cmd_status() -> int:
    results = sorted(pathlib.Path("results").glob("dispatch-*.json"))
    if not results:
        print("no dispatch results yet")
        return 0
    for path in results[-6:]:
        j = json.loads(path.read_text(encoding="utf-8"))
        print(f"{j.get('id', path.stem):<24} {str(j.get('verdict', '?')):<6} "
              f"attempts={len(j.get('attempts', []))} {float(j.get('wall_s', 0.0)):6.1f}s {path.name}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="what", required=True)
    d = sub.add_parser("deploy"); d.add_argument("files", nargs="+")
    g = sub.add_parser("gate"); g.add_argument("stage"); g.add_argument("--cmd", required=True)
    sub.add_parser("seal")
    sub.add_parser("status")
    a = ap.parse_args()
    if a.what == "deploy":
        return cmd_deploy(a.files)
    if a.what == "gate":
        return cmd_gate(a.stage, a.cmd)
    if a.what == "seal":
        return cmd_seal()
    return cmd_status()


if __name__ == "__main__":
    raise SystemExit(main())
