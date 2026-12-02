"""Run a gate and write a transcript that proves the gate ran.

The shipped 2026-12-01 pack has a 0-byte `logs/security.log`, and its acceptance predicate compared
the hash of that empty file with the hash of the empty string and passed the stage. The gate itself
was a silent one-liner, so nothing in the record distinguished "ran and said nothing" from "never ran".

Every gate now goes through here: the transcript carries the exact command, the working directory,
start and end timestamps, the exit code — and `quiet` says plainly that the gate printed nothing.
"""

from __future__ import annotations

import datetime
import hashlib
import os
import shlex
import subprocess
import sys


def _now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _interpreter(cmd: str) -> str:
    """Point a leading bare `python` at the interpreter running this process.

    On Windows a bare `python` can resolve to the Store stub, which exits 0 and prints nothing — the
    transcript then records a gate that passed without running. The gate command stays readable; only
    the leading token is resolved.
    """
    head = cmd.lstrip()
    for name in ("python ", "python3 "):
        if head.startswith(name):
            return sys.executable + " " + head[len(name):]
    return cmd


def run_gate(cmd, log_path: str, *, cwd: str | None = None, timeout: float | None = None) -> dict:
    """Execute *cmd* and write a transcript to *log_path*. Returns the record the ledger should seal."""
    # A string command is handed to the shell on Windows: shlex cannot round-trip the quoting of a
    # python -c body, and a mis-split argv runs nothing, exits 0, and logs silence — the exact failure
    # this module exists to prevent. A list is run directly.
    use_shell = isinstance(cmd, str) and os.name == "nt"
    if use_shell:
        cmd = _interpreter(cmd)
    argv = cmd if use_shell else (shlex.split(cmd) if isinstance(cmd, str) else list(cmd))
    workdir = cwd or os.getcwd()
    started = _now()
    proc = subprocess.run(argv, cwd=workdir, capture_output=True, text=True, timeout=timeout,
                          shell=use_shell)
    ended = _now()

    body = (proc.stdout or "") + (proc.stderr or "")
    quiet = not body.strip()

    header = [
        "# cmd: %s" % (cmd if isinstance(cmd, str) else " ".join(argv)),
        "# cwd: %s" % workdir,
        "# started: %s" % started,
        "# ended: %s" % ended,
        "# rc: %d" % proc.returncode,
        "# quiet: %s" % ("true — the gate printed nothing" if quiet else "false"),
        "",
    ]
    data = "\n".join(header) + body
    if not data.endswith("\n"):
        data += "\n"
    os.makedirs(os.path.dirname(os.path.abspath(log_path)) or ".", exist_ok=True)
    with open(log_path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(data)

    return {
        "cmd": cmd if isinstance(cmd, str) else " ".join(argv),
        "cwd": workdir,
        "rc": proc.returncode,
        "started": started,
        "ended": ended,
        "quiet": quiet,
        "bytes": len(data.encode("utf-8")),
        "sha256": hashlib.sha256(data.encode("utf-8")).hexdigest(),
        "log_path": log_path,
    }


def main(argv) -> int:
    args = list(argv or ())
    if len(args) < 2:
        print("usage: gate_run.py <log_path> <command...>")
        return 2
    log_path, cmd = args[0], args[1:]
    record = run_gate(cmd, log_path)   # a list needs no quoting round-trip
    print("%s: rc=%d quiet=%s %d bytes -> %s"
          % (record["cmd"], record["rc"], record["quiet"], record["bytes"], log_path))
    return record["rc"]


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
