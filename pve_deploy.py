"""Run commands and push files into the GPU workers through the Proxmox host.

Transfers use base64 chunks over `qm guest exec` so no scp/ssh keys are needed
inside the VMs. Every command string is kept free of single quotes.
"""
from __future__ import annotations

import base64
import json
import sys
import time

import pve

WORKER = {"8020": "AI1", "8021": "AI2"}


def guest(vmid: str, cmd: str, timeout: int = 300, retries: int = 1) -> tuple[int, str]:
    """Run a command inside a worker through `qm guest exec`.

    Retries once when the *transport* failed (no exit code came back), not when the command failed.
    Both gate runs against 8021 returned rc=-1 with an empty transcript on the first attempt and
    succeeded on an identical retry minutes later, so a single retry is the difference between a real
    verdict and a flake that masquerades as one.
    """
    node = WORKER[str(vmid)]
    enc = base64.b64encode(cmd.encode()).decode()
    wrapped = f"qm guest exec {vmid} -- /bin/sh -c 'printf %s {enc} | base64 -d | sh'"
    attempt = 0
    while True:
        r = pve.run(node, wrapped, timeout=timeout)
        raw = r["out"].strip()
        try:
            d = json.loads(raw)
            return int(d.get("exitcode", -1)), (d.get("out-data") or "") + (d.get("err-data") or "")
        except Exception:
            if attempt >= retries:
                return r["rc"], raw + r["err"]
            attempt += 1
            time.sleep(3)


def put(vmid: str, data: bytes, remote: str, mode: str = "644") -> int:
    node = WORKER[str(vmid)]
    b64 = base64.b64encode(data).decode()
    chunk = 4000
    rc, _ = guest(vmid, f"mkdir -p $(dirname {remote}) && : > {remote}")
    if rc:
        return rc
    for i in range(0, len(b64), chunk):
        part = b64[i:i + chunk]
        op = ">>" if i else ">"
        rc, out = guest(vmid, f"printf %s {part} | base64 -d {op} {remote}")
        if rc:
            print("chunk failed:", out[:300])
            return rc
    rc, _ = guest(vmid, f"chmod {mode} {remote}")
    return rc


if __name__ == "__main__":
    vmid, cmd = sys.argv[1], sys.argv[2]
    rc, out = guest(vmid, cmd)
    print(f"[{vmid}] rc={rc}")
    print(out.strip()[:4000])
