#!/usr/bin/env python
"""DeepSeek-driver -> .239-worker dispatch loop (direct model calls).

The driver owns the plan and the acceptance tests. A lane on .239 owns the
implementation. A job passes only when the driver's acceptance command passes
on the worker's files; the worker's own claims are ignored.

Workers are called directly on the OpenAI-compatible endpoint, not through the
Hermes chat CLI: a `hermes chat -q` turn carries ~32k tokens of tool scaffolding
and can hang after answering. A direct call carries a ~1k-token prompt, so the
token output is the model's work rather than framework overhead.

Usage:
    python dot239/dispatch.py job.json
    python dot239/dispatch.py --lane qwen38-3d --id slug --task "..." \
        --tests tests/ --accept "node test.js"

Job JSON:
    {
      "id": "slugify",
      "lane": "qwen3next" | "qwen38-3d",
      "task": "implement slugify(text) in slugify.py ...",
      "tests": {"test_slugify.py": "<file content>"},   # optional, injected first
      "accept": "python -m unittest -q test_slugify",
      "max_repairs": 1,
      "timeout_s": 900
    }

Exit code 0 = PASS, 1 = FAIL. Result JSON is written to dot239/results/.
"""
from __future__ import annotations

import argparse
import ast
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
RESULTS = os.path.join(HERE, "results")
WORK = os.path.join(HERE, "work")

ENDPOINT = os.environ.get("DOT239_ENDPOINT", "http://192.168.5.239:11434/v1/chat/completions")
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # Squid ignores no_proxy CIDR

SYSTEM = """You are a coding worker. You implement exactly one bounded job and return complete files.

Output each file as a fenced block whose info line is exactly `file:<name>`, for example:

```file:solution.py
<full file contents>
```

Do not use ```python or any other language tag. No prose before, between or after the blocks.
Do not output test files.
"""

PROMPT_HEAD = """Job: {task}

The editable file(s) must be named exactly: {editable}. A file under any other name is discarded.

Acceptance files already in the working directory (read-only; do not output them):
{tests}

Implement the job. Output complete file contents in `file:<name>` blocks.
"""

PROMPT_REPAIR = """Job: {task}

The acceptance command failed on your previous attempt. The editable file(s) must be named exactly:
{editable}.

Command: {accept}
Exit code: {rc}
Output (tail):
{tail}

Current implementation files:
{files}

Fix them. Output complete corrected file contents in `file:<name>` blocks, named exactly as above.
"""

FILE_BLOCK = re.compile(r"```file:([A-Za-z0-9_.\-/]+)\r?\n(.*?)```", re.DOTALL)


def _run(cmd: str, cwd: str, timeout: int) -> tuple[int, str]:
    env = dict(os.environ)
    env.setdefault("PYTHONIOENCODING", "utf-8")
    try:
        p = subprocess.run(
            cmd, cwd=cwd, shell=True, capture_output=True, text=True,
            timeout=timeout, encoding="utf-8", errors="replace", env=env,
        )
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except subprocess.TimeoutExpired as exc:
        out = (exc.stdout or "") + (exc.stderr or "")
        if isinstance(out, bytes):
            out = out.decode("utf-8", "replace")
        return 124, out + f"\n[timeout after {timeout}s]"


def _lane_http(lane: str, prompt: str, timeout: int, max_tokens: int = 8192,
               reasoning_budget: int | None = None) -> tuple[int, str, dict]:
    payload = {
        "model": lane,
        "messages": [
            {"role": "system", "content": SYSTEM},
            {"role": "user", "content": prompt},
        ],
        "temperature": 0.2,
        "max_tokens": max_tokens,
        "stream": False,
    }
    if reasoning_budget is not None:
        # The .239 lanes are reasoning models started with --reasoning-budget 8192.
        # Without an override the model burns the whole output budget thinking and
        # returns an empty content field with finish_reason="length", which the
        # dispatcher reads as "worker produced no files".
        payload["reasoning_budget"] = int(reasoning_budget)
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        ENDPOINT, data=data, headers={"Content-Type": "application/json"}, method="POST"
    )
    try:
        with OPENER.open(req, timeout=timeout) as resp:
            body = json.loads(resp.read().decode("utf-8", "replace"))
        content = (body.get("choices") or [{}])[0].get("message", {}).get("content") or ""
        return 0, content, body.get("usage") or {}
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")[:800]
        return exc.code, detail, {}
    except Exception as exc:  # timeout, connection reset, bad json
        return 1, f"{type(exc).__name__}: {exc}", {}


def _safe_name(name: str, forbidden: frozenset = frozenset(), editable: frozenset = frozenset()) -> str | None:
    """The worker may not overwrite a supplied file, and may not invent a test module.

    The name pattern alone is not a good enough test: an editable file may legitimately be called
    `release_test.py`, and refusing it on the pattern threw away three correct submissions before the
    gate ever ran. Supplied names are refused by identity; the pattern only refuses names the job did
    not ask for.
    """
    name = name.strip().lstrip("/")
    if not name or ".." in name.split("/") or name.startswith("."):
        return None
    if name in forbidden:
        return None
    if re.search(r"(^|/)(test[^/]*$|.*_test\.[^/]+$)", name, re.IGNORECASE) and name not in editable:
        return None
    return name


FENCE = re.compile(r"```[A-Za-z0-9_+-]*\r?\n(.*?)```", re.DOTALL)
NAME_HINT = re.compile(r"\b([A-Za-z0-9_./-]+\.(?:py|js|ts|json|md|html|css))\b")


def _restore_supplied(workdir: str, supplied: dict[str, str]) -> list[str]:
    """Undo any edit to a supplied file — the judge, or a module the worker must not touch."""
    touched = []
    for name, original in supplied.items():
        path = os.path.join(workdir, name)
        try:
            with open(path, encoding="utf-8") as fh:
                current = fh.read()
        except OSError:
            current = None
        if current != original:
            with open(path, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(original)
            touched.append(name)
            print(f"WARN: worker modified supplied file {name}; restored", flush=True)
    return touched


def _snapshot(workdir: str, written: list[str], n: int) -> str:
    """Keep every attempt's files: a repair can overwrite a good attempt with a garbled one."""
    snap = f"{workdir}-attempt{n}"
    os.makedirs(snap, exist_ok=True)
    for name in written:
        src = os.path.join(workdir, name)
        if os.path.isfile(src):
            shutil.copy2(src, os.path.join(snap, os.path.basename(name)))
    return snap


def _reject_unparseable(workdir: str, written: list[str], n: int) -> list[str]:
    """A file that does not compile is not a candidate fix: restore the last version that did."""
    bad: list[str] = []
    prev = f"{workdir}-attempt{n - 1}"
    for name in written:
        if not name.endswith(".py"):
            continue
        path = os.path.join(workdir, name)
        if not os.path.isfile(path):
            # the model named a file it did not write; nothing to compile or restore
            continue
        try:
            with open(path, encoding="utf-8") as fh:
                compile(fh.read(), path, "exec")
        except SyntaxError as exc:
            bad.append(f"{name}:{exc.lineno}: {exc.msg}")
            stale = os.path.join(prev, os.path.basename(name))
            if n > 0 and os.path.isfile(stale):
                shutil.copy2(stale, path)
            else:
                os.remove(path)
    return bad


STDLIB = frozenset(getattr(sys, "stdlib_module_names", ()))


def _modules_bound_at_import(tree: "ast.Module") -> dict:
    """Names that refer to a module once the file's top-level imports have run."""
    import importlib.util

    mods: dict[str, str] = {}
    for node in tree.body:
        if isinstance(node, ast.Import):
            for a in node.names:
                mods[(a.asname or a.name).split(".")[0]] = a.name
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            for a in node.names:
                if a.name == "*":
                    continue
                candidate = f"{node.module}.{a.name}"
                try:
                    is_module = importlib.util.find_spec(candidate) is not None
                except (ImportError, ValueError, AttributeError):
                    is_module = False
                if is_module:
                    mods[a.asname or a.name] = candidate
    return mods


def _rebinds_stdlib(tree: "ast.Module") -> list:
    """(line, 'module.attr') for every module-level write into an imported stdlib module."""
    mods = {n: m for n, m in _modules_bound_at_import(tree).items() if m.split(".")[0] in STDLIB}
    if not mods:
        return []
    hits = []
    for node in tree.body:
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Call):
            call = node.value
            fn = call.func
            if (isinstance(fn, ast.Name) and fn.id == "setattr" and len(call.args) >= 2
                    and isinstance(call.args[0], ast.Name) and call.args[0].id in mods
                    and isinstance(call.args[1], ast.Constant)):
                hits.append((node.lineno, f"{mods[call.args[0].id]}.{call.args[1].value}"))
            continue
        if isinstance(node, ast.Assign):
            targets = node.targets
        elif isinstance(node, (ast.AnnAssign, ast.AugAssign)):
            targets = [node.target]
        else:
            continue
        for target in targets:
            chain, root = [], target
            while isinstance(root, ast.Attribute):
                chain.append(root.attr)
                root = root.value
            if isinstance(root, ast.Name) and root.id in mods and chain:
                hits.append((node.lineno, mods[root.id] + "." + ".".join(reversed(chain))))
    return hits


def _reject_stdlib_rebinding(workdir: str, written: list[str], n: int = 0) -> list[str]:
    """A module may shadow its own names; it may not replace the attributes of the stdlib.

    The failure this exists for: a worker's file reassigned `os.symlink` and `os.path.islink` at
    import, so every check that ran afterwards read the stdlib through the worker's version. It
    compiled, so the compile check passed it. This one parses instead of executing.
    """
    refused: list[str] = []
    prev = f"{workdir}-attempt{n - 1}"
    for name in written:
        if not name.endswith(".py"):
            continue
        path = os.path.join(workdir, name)
        if not os.path.isfile(path):
            continue
        try:
            with open(path, encoding="utf-8") as fh:
                tree = ast.parse(fh.read(), path)
        except (SyntaxError, OSError):
            # unparseable or vanished: the compile check owns that failure, do not delete twice
            continue
        hits = _rebinds_stdlib(tree)
        if not hits:
            continue
        line, what = hits[0]
        refused.append(f"{name}:{line}: rebinds {what} at import")
        stale = os.path.join(prev, os.path.basename(name))
        if n >= 1 and os.path.isfile(stale):
            shutil.copy2(stale, path)
        else:
            os.remove(path)
    return refused


def _write_blocks(text: str, workdir: str, hint: str | None = None,
                  forbidden: frozenset = frozenset(), editable: frozenset = frozenset()) -> list[str]:
    # Take the content between successive `file:` fences rather than a
    # non-greedy match: a document that contains its own fenced block (an ASCII
    # diagram, a field table) otherwise ends at the first nested fence and a
    # complete file is silently saved truncated.
    starts = list(re.finditer(
        r"(?m)^(?:```file:([A-Za-z0-9_.\-/]+)[ \t]*$|file:([A-Za-z0-9_.\-/]+)[ \t]*$)", text))
    pairs: list[tuple[str, str]] = []
    leftovers: list[str] = []
    for i, m in enumerate(starts):
        end = starts[i + 1].start() if i + 1 < len(starts) else len(text)
        name = m.group(1) or m.group(2)
        body = text[m.end():end].strip("\r\n")
        if body.startswith("```"):
            lines = body.splitlines()[1:]          # drop the opening fence
            close = next((j for j, ln in enumerate(lines) if ln.strip() == "```"), None)
            if close is not None:
                trail = "\n".join(lines[close + 1:]).strip()
                if trail:
                    leftovers.append(f"{name}: {len(trail)} chars after closing fence")
                body = "\n".join(lines[:close])
            else:
                body = "\n".join(lines)
        # A trailing fence is never part of a deliverable, whether or not the
        # worker remembered to open one.
        body = re.sub(r"\n?```[ \t]*$", "", body.rstrip())
        pairs.append((name, body.rstrip()))
    if leftovers:
        print("WARN: content after closing fence ignored -> " + "; ".join(leftovers), flush=True)
    if not pairs and hint:
        # The worker sometimes ignores the format: a bare ```python block, or the
        # whole document inside ```markdown with its own nested fences. Take the
        # first opening fence to the LAST closing fence so nested blocks survive.
        m = re.match(r"\ufeff?\s*```[^\n]*\n", text)
        body = text[m.end():] if m else text
        body = re.sub(r"\n?```\s*$", "", body.rstrip())
        if body.strip():
            pairs = [(hint, body)]
    written = []
    for name, body in pairs:
        safe = _safe_name(name, forbidden, editable)
        if not safe:
            continue
        path = os.path.join(workdir, safe)
        os.makedirs(os.path.dirname(path) or workdir, exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(body.rstrip() + "\n")
        written.append(safe)
    return written


def _slug(s: str) -> str:
    return re.sub(r"[^a-z0-9_.-]+", "-", s.lower()).strip("-") or "job"


def _note(text: str) -> None:
    ts = os.path.join(ROOT, "memory", "task_state.py")
    if os.path.exists(ts):
        subprocess.run([sys.executable, ts, "note", text], capture_output=True, text=True)


def dispatch(job: dict) -> dict:
    jid = _slug(str(job.get("id") or job.get("lane", "job")))
    lane = job["lane"]
    accept = job["accept"]
    max_repairs = int(job.get("max_repairs", 1))
    timeout_s = int(job.get("timeout_s", 900))
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    workdir = os.path.join(WORK, f"{jid}-{stamp}")
    os.makedirs(workdir, exist_ok=True)
    os.makedirs(RESULTS, exist_ok=True)

    for name, content in (job.get("tests") or {}).items():
        path = os.path.join(workdir, name)
        os.makedirs(os.path.dirname(path) or workdir, exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(content)
    # Modules the worker must import but must never edit. Written up-front so the worker is not
    # forced to invent them: inventing one is how a 716-line sats_seal.py was replaced by an
    # 81-line stub that made the gate pass against a fake signing library.
    for name, content in (job.get("support_files") or {}).items():
        path = os.path.join(workdir, name)
        os.makedirs(os.path.dirname(path) or workdir, exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(content)

    # The harness is the judge and is read-only. A repair that rewrites it — or a
    # supplied module — is silently undone, so the worker can never move the goalposts.
    # A file named in job["editable"] is exempt: that is the deliverable (fix-this-module jobs).
    editable = set(job.get("editable") or [])
    supplied = {}
    for name in list(job.get("tests") or {}) + list(job.get("support_files") or {}):
        if name in editable:
            continue
        path = os.path.join(workdir, name)
        if os.path.isfile(path):
            with open(path, encoding="utf-8") as fh:
                supplied[name] = fh.read()
    if editable:
        print(f"[{jid}] editable (worker may change): {sorted(editable)}", flush=True)

    tests_text = "\n\n".join(f"--- {n} ---\n{c}" for n, c in (job.get("tests") or {}).items()) or "(none)"
    if job.get("tests_in_prompt") == "summary":
        # Same guarantee (the harness is on disk before the worker runs and cannot
        # be edited by it), but the prompt carries only the file names. Use this
        # when task.md already states the exact interface: a 24 KB harness inlined
        # into the prompt is what pushed a 400-line job past the lane's timeout.
        names = ", ".join(sorted((job.get("tests") or {}).keys())) or "(none)"
        tests_text = (f"{names} — already in the working directory, read-only, and they "
                      f"are the judge. The public interface in the task above is the "
                      f"contract they enforce.")
    hint_match = NAME_HINT.search(str(job.get("task", "")))
    hint = os.path.basename(hint_match.group(1)) if hint_match else None
    ctx = job.get("context") or {}
    ctx_text = ""
    if ctx:
        ctx_text = ("\n\nCURRENT IMPLEMENTATION (the file you are extending — return the "
                    "complete file again, keeping every behaviour that already works):\n"
                    + "\n\n".join(f"--- {n} ---\n{c}" for n, c in ctx.items()))
    written: list[str] = []
    started = time.time()
    attempts = []
    verdict = "FAIL"
    _forbidden = frozenset(list((job.get("tests") or {}).keys()) + list((job.get("support_files") or {}).keys()))
    _editable = frozenset(job.get("editable") or [])

    for n in range(max_repairs + 1):
        if n == 0:
            prompt = PROMPT_HEAD.format(task=job["task"], tests=tests_text,
                                        editable=", ".join(job.get("editable") or [])) + ctx_text
        else:
            prev = attempts[-1]
            files_text = "\n\n".join(
                f"--- {name} ---\n{open(os.path.join(workdir, name), encoding='utf-8').read()}"
                for name in written
                if os.path.isfile(os.path.join(workdir, name))
            ) or "(none)"
            prompt = PROMPT_REPAIR.format(
                task=job["task"], editable=", ".join(job.get("editable") or []),
                accept=accept, rc=prev["accept_rc"],
                tail=prev["accept_out"][-1800:], files=files_text,
            )
        t0 = time.time()
        rc, out, usage = _lane_http(lane, prompt, timeout_s, int(job.get("max_tokens", 8192)),
                                    job.get("reasoning_budget"))
        t1 = time.time()
        written = _write_blocks(out, workdir, hint, _forbidden, _editable) or written
        restored = _restore_supplied(workdir, supplied)
        if restored:
            # A restored file is not worker output. Keeping it in `written` would snapshot the
            # supplied original as if the worker had produced it.
            written = [w for w in written if w not in restored]
        if written:
            _snapshot(workdir, written, n)
            bad = _reject_unparseable(workdir, written, n)
            poked = _reject_stdlib_rebinding(workdir, written, n) if not bad else []
            if bad:
                arc, aout = 1, "worker wrote files that do not parse:\n" + "\n".join(bad) + \
                                f"\n(the previous compiling version was kept in {workdir})"
            elif poked:
                arc, aout = 1, ("worker module rebinds the standard library at import:\n" +
                                "\n".join(poked) +
                                f"\n(the previous version was kept in {workdir}; a module may shadow "
                                "its own names but not the stdlib's)")
            else:
                arc, aout = _run(accept, workdir, timeout_s)
        else:
            arc, aout = 1, "worker produced no files (no file blocks and no single fenced block)"
        if restored:
            # The gate only counts as passed if it ran against the machinery we supplied.
            arc = 1
            aout = ("worker rewrote supplied file(s) " + ", ".join(sorted(restored)) +
                    "; restored to the originals and the pass is not accepted")
        if arc != 0 and int((usage or {}).get("completion_tokens") or 0) >= int(job.get("max_tokens", 8192)):
            # The reply stopped on the cap, so the file is truncated rather than
            # wrong. Retrying the same budget truncates again at the same place.
            before = int(job.get("max_tokens", 8192))
            job["max_tokens"] = min(int(before * 1.6), 32768)
            aout += f"\n[output hit the {before}-token cap; next attempt uses {job['max_tokens']}]"
        t2 = time.time()
        attempts.append({
            "n": n,
            "chat_rc": rc,
            "chat_s": round(t1 - t0, 1),
            "reply_chars": len(out),
            "reply_head": out[:600].replace("\r", ""),
            "prompt_tokens": usage.get("prompt_tokens"),
            "output_tokens": usage.get("completion_tokens"),
            "files_written": written,
            "chat_tail": out[-1200:],
            "accept_rc": arc,
            "accept_s": round(t2 - t1, 1),
            "accept_out": aout[-4000:],
        })
        print(
            f"[{jid}] attempt {n}: rc={rc} {t1-t0:.0f}s "
            f"({usage.get('prompt_tokens')}->{usage.get('completion_tokens')} tok) "
            f"files={written} | accept rc={arc}"
        )
        if arc == 0:
            verdict = "PASS"
            break

    result = {
        "id": jid,
        "lane": lane,
        "workdir": workdir,
        "accept": accept,
        "verdict": verdict,
        "attempts": attempts,
        "wall_s": round(time.time() - started, 1),
        "finished_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    out_path = os.path.join(RESULTS, f"dispatch-{jid}-{stamp}.json")
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(result, fh, indent=1)
    print(f"[{jid}] {verdict} in {result['wall_s']}s ({len(attempts)} attempt(s)) -> {out_path}")

    note = f"dispatch {jid} on {lane}: {verdict} in {result['wall_s']}s, {len(attempts)} attempt(s), accept rc={attempts[-1]['accept_rc']}"
    _note(note)
    return result


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("job", nargs="?", help="job JSON file")
    ap.add_argument("--id")
    ap.add_argument("--lane")
    ap.add_argument("--task")
    ap.add_argument("--tests", help="directory of acceptance test files to inject")
    ap.add_argument("--accept")
    ap.add_argument("--max-repairs", type=int, default=1)
    ap.add_argument("--timeout", type=int, default=900)
    a = ap.parse_args()

    if a.job:
        with open(a.job, encoding="utf-8") as fh:
            job = json.load(fh)
    else:
        if not (a.lane and a.task and a.accept):
            ap.error("need a job file, or --lane/--task/--accept")
        tests = {}
        if a.tests:
            for name in os.listdir(a.tests):
                p = os.path.join(a.tests, name)
                if os.path.isfile(p):
                    with open(p, encoding="utf-8") as fh:
                        tests[name] = fh.read()
        job = {
            "id": a.id or a.lane,
            "lane": a.lane,
            "task": a.task,
            "tests": tests,
            "accept": a.accept,
            "max_repairs": a.max_repairs,
            "timeout_s": a.timeout,
        }

    result = dispatch(job)
    return 0 if result["verdict"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
