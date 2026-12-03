"""Proxmox SSH lane: run commands on the six authorised nodes as root.

Reuses the owner-authorised credential resolver in hermes-christine-mcp:
credentials stay in server.txt, are written to an ACL-restricted temp file for
plink, and are never printed.
"""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, r"C:\Users\admin\local\hermes-christine-mcp")
import proxmox_connectivity as pc  # noqa: E402

PLINK = str(pc.PLINK)
HOSTS = pc.HOSTS


def _acl_lock(path: str) -> None:
    import csv
    import io

    ident = subprocess.run(["whoami.exe", "/user", "/fo", "csv", "/nh"],
                           capture_output=True, text=True, check=True, timeout=10)
    sid = next(csv.reader(io.StringIO(ident.stdout)))[1]
    r = subprocess.run(["icacls.exe", path, "/inheritance:r", "/grant:r", "*" + sid + ":F"],
                       capture_output=True, text=True, timeout=10)
    if r.returncode:
        raise RuntimeError("could not restrict temp password file")


def run(node: str, command: str, timeout: int = 300) -> dict:
    """Run `command` as root on node (AI1/AI2/vnode1..vnode4 or an IP)."""
    host = HOSTS.get(node, node)
    entries = pc.load_credentials()
    user, password = entries[host]
    fd, pwfile = tempfile.mkstemp(prefix="hermes-pve-", suffix=".pw")
    os.close(fd)
    try:
        _acl_lock(pwfile)
        Path(pwfile).write_text(password + "\n", encoding="utf-8")
        args = [PLINK, "-batch", "-noagent", "-no-antispoof", "-T", "-ssh", "-P", "22",
                "-l", user]
        pins = pc.trusted_fingerprints(host)
        for pin in pins:
            args.extend(["-hostkey", pin])
        args.extend(["-pwfile", pwfile, host, command])
        p = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
        out = pc.redact(p.stdout or "", entries)
        err = pc.redact(p.stderr or "", entries)
        return {"host": host, "rc": p.returncode, "out": out, "err": err}
    finally:
        try:
            os.remove(pwfile)
        except OSError:
            pass


if __name__ == "__main__":
    node = sys.argv[1] if len(sys.argv) > 1 else "AI1"
    cmd = sys.argv[2] if len(sys.argv) > 2 else "hostname; pveversion; qm list | head -5"
    r = run(node, cmd)
    print(f"[{node}] rc={r['rc']}")
    print(r["out"].strip())
    if r["err"].strip():
        print("STDERR:", r["err"].strip()[:400])
