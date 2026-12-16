# SPDX-License-Identifier: Apache-2.0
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
import tempfile

MAX_OUTPUT_BYTES = 1 << 20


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


def _strip_quotes(token: str) -> str:
    """Strip one matching pair of outer quotes from a Windows-style token."""
    if len(token) >= 2 and token[0] == token[-1] and token[0] in ('"', "'"):
        return token[1:-1]
    return token


def _split_command(cmd) -> list[str]:
    """Split a command into argv without ever invoking a shell."""
    if isinstance(cmd, str):
        argv = shlex.split(cmd, posix=(os.name != "nt"))
        if os.name == "nt":
            argv = [_strip_quotes(t) for t in argv]
    else:
        argv = [str(x) for x in cmd]
    if not argv:
        raise ValueError("empty command")
    if argv[0] in ("python", "python3"):
        argv[0] = sys.executable
    return argv


def run_gate(cmd, log_path: str, *, cwd: str | None = None, timeout: float | None = None) -> dict:
    """Execute *cmd* and write a transcript to *log_path*. Returns the record the ledger should seal.

    Commands are always executed as an argv list with ``shell=False``. A string command is split with
    shlex (Windows tokens have outer quotes stripped); shell metacharacters such as ``&`` are passed
    literally and never interpreted, so an untrusted command cannot inject a second command.
    """
    argv = _split_command(cmd)
    display_cmd = cmd if isinstance(cmd, str) else " ".join(argv)
    workdir = cwd or os.getcwd()
    started = _now()
    timed_out = False
    with tempfile.TemporaryFile() as out_f, tempfile.TemporaryFile() as err_f:
        try:
            proc = subprocess.run(argv, cwd=workdir, stdout=out_f, stderr=err_f,
                                  timeout=timeout, shell=False)
            rc = proc.returncode
        except subprocess.TimeoutExpired:
            timed_out = True
            rc = 124
        except OSError as exc:
            rc = 127
            err_f.write(f"could not execute: {exc}\n".encode("utf-8", "replace"))
        out_f.seek(0)
        err_f.seek(0)
        stdout = out_f.read(MAX_OUTPUT_BYTES + 1)
        stderr = err_f.read(MAX_OUTPUT_BYTES + 1)
    truncated = len(stdout) > MAX_OUTPUT_BYTES or len(stderr) > MAX_OUTPUT_BYTES
    body = (stdout[:MAX_OUTPUT_BYTES] + stderr[:MAX_OUTPUT_BYTES]).decode("utf-8", "replace")
    if truncated:
        body += "\n[output truncated at %d bytes]\n" % MAX_OUTPUT_BYTES
    ended = _now()
    quiet = not body.strip()

    header = [
        "# cmd: %s" % display_cmd.replace("\r", " ").replace("\n", " "),
        "# cwd: %s" % workdir.replace("\r", " ").replace("\n", " "),
        "# started: %s" % started,
        "# ended: %s" % ended,
        "# rc: %d" % rc,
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
        "cmd": display_cmd,
        "cwd": workdir,
        "rc": rc,
        "started": started,
        "ended": ended,
        "quiet": quiet,
        "timed_out": timed_out,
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
