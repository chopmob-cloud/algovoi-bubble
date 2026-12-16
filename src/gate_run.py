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
import signal
import subprocess
import sys
import threading

MAX_OUTPUT_BYTES = 1 << 20


def _now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _strip_quotes(token: str) -> str:
    """Strip one matching pair of outer double quotes from a Windows-style token."""
    if len(token) >= 2 and token[0] == token[-1] and token[0] == '"':
        return token[1:-1]
    return token


def _split_command(cmd) -> list[str]:
    """Split a command into argv without ever invoking a shell."""
    if isinstance(cmd, str):
        if os.name == "nt":
            # Only double quotes group tokens on Windows; shlex still treats a bare apostrophe
            # as an opening quote and raises ValueError, so preserve it through the split.
            sentinel = "\ue000"
            argv = shlex.split(cmd.replace("'", sentinel), posix=False)
            argv = [_strip_quotes(t.replace(sentinel, "'")) for t in argv]
        else:
            argv = shlex.split(cmd, posix=True)
    else:
        argv = [str(x) for x in cmd]
    if not argv:
        raise ValueError("empty command")
    if os.name == "nt" and argv[0].lower().endswith((".bat", ".cmd")):
        raise ValueError("batch launchers are refused on Windows (the OS routes them through cmd.exe)")
    if argv[0] in ("python", "python3"):
        argv[0] = sys.executable
    return argv


def _read_capped(stream, limit: int, sink: list) -> None:
    """Keep at most *limit* bytes from *stream* and drain the rest without storing it."""
    buf = bytearray()
    try:
        while len(buf) < limit:
            chunk = stream.read(min(65536, limit - len(buf)))
            if not chunk:
                break
            buf.extend(chunk)
        while True:
            chunk = stream.read(65536)
            if not chunk:
                break
    except (OSError, ValueError):
        pass
    finally:
        try:
            stream.close()
        except Exception:
            pass
    sink.append(bytes(buf))


def _kill_process_tree(proc) -> None:
    """Terminate the child and any descendants it spawned after a timeout."""
    if os.name == "nt":
        try:
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
        except Exception:
            pass
        try:
            proc.kill()
        except Exception:
            pass
    else:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
    try:
        proc.wait(timeout=5)
    except Exception:
        pass


def run_gate(cmd, log_path: str, *, cwd: str | None = None, timeout: float | None = None) -> dict:
    """Execute *cmd* and write a transcript to *log_path*. Returns the record the ledger should seal.

    Commands are always executed as an argv list with ``shell=False``. A string command is split with
    shlex (Windows tokens have outer quotes stripped); shell metacharacters such as ``&`` are passed
    literally and never interpreted, so an untrusted command cannot inject a second command. On
    Windows, ``.bat`` and ``.cmd`` launchers are refused because the OS would route them through
    cmd.exe even with ``shell=False``.
    """
    split_error = None
    try:
        argv = _split_command(cmd)
    except ValueError as exc:
        if isinstance(cmd, str):
            argv = []
            split_error = str(exc)
        else:
            raise
    display_cmd = cmd if isinstance(cmd, str) else " ".join(argv)
    workdir = cwd or os.getcwd()
    started = _now()
    timed_out = False
    pre_err = f"could not split command: {split_error}\n".encode("utf-8", "replace") if split_error else b""
    stdout = b""
    stderr = b""
    try:
        if not argv:
            raise OSError(split_error or "empty command")
        popen_kwargs = {}
        if os.name == "nt":
            popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        else:
            popen_kwargs["start_new_session"] = True
        proc = subprocess.Popen(argv, cwd=workdir, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, shell=False, **popen_kwargs)
        sinks = ([], [])
        readers = []
        for stream, sink in ((proc.stdout, sinks[0]), (proc.stderr, sinks[1])):
            reader = threading.Thread(target=_read_capped,
                                      args=(stream, MAX_OUTPUT_BYTES + 1, sink), daemon=True)
            reader.start()
            readers.append(reader)
        try:
            rc = proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            rc = 124
            _kill_process_tree(proc)
        for reader in readers:
            reader.join(timeout=5)
        stdout = sinks[0][0] if sinks[0] else b""
        stderr = pre_err + (sinks[1][0] if sinks[1] else b"")
    except OSError as exc:
        rc = 127
        stderr = pre_err + f"could not execute: {exc}\n".encode("utf-8", "replace")
    combined = stdout + stderr
    truncated = len(combined) > MAX_OUTPUT_BYTES
    body = combined[:MAX_OUTPUT_BYTES].decode("utf-8", "replace")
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
