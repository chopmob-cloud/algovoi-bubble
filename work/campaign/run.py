"""Campaign runner: dispatch each job, promote only what passes its gate, stop on the first failure.

The order matters and is enforced here rather than hoped for: `usecases` imports `threat_model`, so its
support file is read from `sats/` at dispatch time — after the threat model has been promoted.

Every promotion is followed by re-running the gate inside `sats/`, because a lane's PASS is a report
about its own work, not proof that the file belongs in the estate.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
JOBS = os.path.join(ROOT, "jobs", "campaign")
SATS = os.path.join(ROOT, "sats")
DISPATCH = os.path.join(ROOT, "dispatch.py")
LOG = os.path.join(ROOT, "work", "campaign", "log.txt")
SUMMARY = os.path.join(ROOT, "work", "campaign", "summary.json")

QUEUE = [
    dict(id="threat-model", file="threat_model.py", gate="test_threat_model", worker="8020", support=[]),
    dict(id="bench-bubble", file="bench_bubble.py", gate="test_bench_bubble", worker="8020",
         support=["bubble_life.py", "bubble_header.py"]),
    dict(id="diagnose", file="diagnose.py", gate="test_diagnose", worker="8020", support=[]),
    dict(id="usecases", file="usecases.py", gate="test_usecases", worker="8021", support=["threat_model.py"]),
]


def log(msg: str) -> None:
    line = "%s %s" % (time.strftime("%H:%M:%S"), msg)
    print(line, flush=True)
    with open(LOG, "a", encoding="utf-8") as fh:
        fh.write(line + "\n")


def build_job(spec: dict) -> str:
    """Materialise the job JSON, reading support files from sats/ at the moment of dispatch."""
    task_path = os.path.join(JOBS, spec["id"] + ".md")
    test_path = os.path.join(JOBS, "test_" + spec["id"].replace("-", "_") + ".py")
    if spec["id"] == "usecases":
        test_path = os.path.join(JOBS, "test_usecases.py")
    job = {
        "id": spec["id"], "lane": "gpt-oss:120b", "worker": spec["worker"],
        "editable": [spec["file"]],
        "task": open(task_path, encoding="utf-8").read(),
        "tests": {os.path.basename(test_path): open(test_path, encoding="utf-8").read()},
        "support_files": {n: open(os.path.join(SATS, n), encoding="utf-8").read() for n in spec["support"]},
        "accept": "python -W ignore -m unittest " + spec["gate"],
        "max_repairs": 2, "max_tokens": 20000, "reasoning_budget": 6000, "timeout_s": 1200,
    }
    path = os.path.join(JOBS, spec["id"] + ".json")
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(job, fh, indent=2, ensure_ascii=False)
    return path


def newest_output(spec: dict) -> str | None:
    prefix = spec["id"] + "-"
    dirs = [d for d in os.listdir(os.path.join(ROOT, "work")) if d.startswith(prefix)]
    dirs.sort(reverse=True)
    for d in dirs:
        cand = os.path.join(ROOT, "work", d, spec["file"])
        if os.path.exists(cand):
            return cand
    return None


def gate_in_sats(spec: dict) -> tuple[bool, str]:
    r = subprocess.run([sys.executable, "-W", "ignore", "-m", "unittest", spec["gate"]],
                       cwd=SATS, capture_output=True, text=True)
    tail = (r.stderr or "").strip().splitlines()
    return r.returncode == 0, " | ".join(tail[-2:]) if tail else "no output"


def main() -> int:
    os.makedirs(os.path.dirname(LOG), exist_ok=True)
    open(LOG, "w", encoding="utf-8").close()
    results = []
    only = set(sys.argv[1:])
    queue = [s for s in QUEUE if not only or s["id"] in only]
    for spec in queue:
        log("=== %s -> lane %s (support: %s)" % (spec["id"], spec["worker"], spec["support"] or "none"))
        job_path = build_job(spec)
        t0 = time.time()
        r = subprocess.run([sys.executable, DISPATCH, job_path], cwd=ROOT, capture_output=True, text=True)
        out = (r.stdout or "") + (r.stderr or "")
        took = round(time.time() - t0, 1)
        for line in out.strip().splitlines()[-4:]:
            log("    " + line)

        if r.returncode != 0:
            log("FAILED: dispatch returned %d after %ss — stopping the campaign" % (r.returncode, took))
            results.append({"id": spec["id"], "state": "FAILED", "seconds": took})
            break

        produced = newest_output(spec)
        if not produced:
            log("FAILED: no %s produced — stopping" % spec["file"])
            results.append({"id": spec["id"], "state": "NO_OUTPUT", "seconds": took})
            break

        shutil.copy(produced, os.path.join(SATS, spec["file"]))
        gate_src = os.path.join(JOBS, "test_" + spec["id"].replace("-", "_") + ".py")
        shutil.copy(gate_src, os.path.join(SATS, os.path.basename(gate_src)))
        ok, detail = gate_in_sats(spec)
        log("    gate in sats/: %s  (%s)" % ("PASS" if ok else "FAIL", detail))
        results.append({"id": spec["id"], "state": "PROMOTED" if ok else "GATE_FAILED",
                        "seconds": took, "source": os.path.relpath(produced, ROOT), "gate": detail})
        if not ok:
            log("FAILED: the gate disagrees with the lane — stopping")
            break

    with open(SUMMARY, "w", encoding="utf-8") as fh:
        json.dump({"results": results}, fh, indent=2)
    log("=== campaign summary: %s" % json.dumps(results))
    return 0 if all(r["state"] == "PROMOTED" for r in results) and len(results) == len(queue) else 1


if __name__ == "__main__":
    raise SystemExit(main())
