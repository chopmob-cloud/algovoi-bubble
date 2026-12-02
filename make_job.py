#!/usr/bin/env python3
"""Build a dispatch job.json from human-authored task.md + test_* files.

The acceptance tests are embedded into the job JSON so the dispatcher writes
them into the worker's workspace before the model runs: the worker cannot edit
the harness that judges it.

Usage:
  python dot239/make_job.py dot239/jobs/<id> \
      --lane qwen38-3d \
      --accept "node test_game.js" \
      --check-red

Files read from the job directory:
  task.md        the complete instruction sent to the worker
  test_*.py/js   acceptance tests (all top-level files starting with test_)

`--check-red` runs the acceptance command in an empty temp directory first and
fails if it passes there. A test that is green without a deliverable is not a
test. This is the cheapest guard against dispatching a bogus harness.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("jobdir")
    ap.add_argument("--id")
    ap.add_argument("--lane", required=True, choices=["qwen3next", "qwen38-3d", "inkling-2-mini", "gpt-oss:120b"])
    ap.add_argument("--accept", required=True)
    ap.add_argument("--max-tokens", type=int, default=8192)
    ap.add_argument("--reasoning-budget", type=int, default=None,
                    help="per-request thinking-token cap for the .239 reasoning "
                         "lanes; without it the model can spend the whole output "
                         "budget thinking and return empty content")
    ap.add_argument("--timeout", type=int, default=900)
    ap.add_argument("--max-repairs", type=int, default=2)
    ap.add_argument("--tests-in-prompt", choices=["full", "summary"], default="full",
                    help="full = paste the harness source into the prompt (default); "
                         "summary = name the harness files only, saving prompt tokens "
                         "on jobs whose task.md already states the exact interface")
    ap.add_argument("--context-file", action="append", default=[],
                    metavar="PATH",
                    help="Existing source the worker must extend (the current "
                         "implementation). Its contents go into the prompt because "
                         "the worker has no file access; it must return the whole "
                         "file again. Repeatable.")
    ap.add_argument("--check-red", action="store_true")
    a = ap.parse_args()

    jobdir = os.path.abspath(a.jobdir)
    task_path = os.path.join(jobdir, "task.md")
    if not os.path.isfile(task_path):
        print(f"ERROR: missing {task_path}", file=sys.stderr)
        return 2
    task = open(task_path, encoding="utf-8").read().strip()
    if len(task) < 120:
        print(f"ERROR: task.md is only {len(task)} chars; state the deliverable, "
              "its public interface and its constraints", file=sys.stderr)
        return 2

    tests = {}
    for name in sorted(os.listdir(jobdir)):
        path = os.path.join(jobdir, name)
        if os.path.isfile(path) and name.startswith("test_"):
            tests[name] = open(path, encoding="utf-8").read()
    if not tests:
        print("ERROR: no test_* files in the job directory", file=sys.stderr)
        return 2

    if a.check_red:
        tmp = tempfile.mkdtemp(prefix="redcheck-")
        try:
            for name, content in tests.items():
                with open(os.path.join(tmp, name), "w", encoding="utf-8") as fh:
                    fh.write(content)
            env = dict(os.environ, PYTHONIOENCODING="utf-8")
            r = subprocess.run(a.accept, shell=True, cwd=tmp, capture_output=True,
                               text=True, timeout=120, env=env)
            if r.returncode == 0:
                print("ERROR: acceptance command PASSES with no deliverable. "
                      "The harness is not testing anything. Refusing to build job.",
                      file=sys.stderr)
                return 3
            tail = (r.stdout + r.stderr).strip().splitlines()[-1:] or ["(no output)"]
            print(f"red check OK: rc={r.returncode} with no deliverable -> {tail[0][:160]}")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    job = {
        "id": a.id or os.path.basename(jobdir),
        "lane": a.lane,
        "task": task,
        "tests": tests,
        "accept": a.accept,
        "max_repairs": a.max_repairs,
        "timeout_s": a.timeout,
        "max_tokens": a.max_tokens,
        "reasoning_budget": a.reasoning_budget,
        "tests_in_prompt": a.tests_in_prompt,
        "context": {os.path.basename(p): open(p, encoding="utf-8").read()
                    for p in a.context_file},
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    out = os.path.join(jobdir, "job.json")
    with open(out, "w", encoding="utf-8") as fh:
        json.dump(job, fh, ensure_ascii=False, indent=1)
    print(f"wrote {out} {os.path.getsize(out)} bytes")
    print(f"id={job['id']} lane={job['lane']} tests={sorted(tests)} "
          f"task={len(task)} chars accept={job['accept']!r}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
