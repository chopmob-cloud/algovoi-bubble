import json
import os
import sys
import subprocess
import re

python = sys.executable

DEFAULT_SUITES = [
    ("e2e attacks", [python, "-W", "ignore", "-m", "unittest", "test_e2e_attacks"]),
    ("hack gate",   [python, "-W", "ignore", "test_hack_gate.py"]),
]

def _parse_summary(text):
    """
    Parse a line like "SUMMARY: X / Y blocked" where X is the number of blocked attacks
    and Y is the total number of attempted attacks. Returns (attempted, blocked).
    """
    attempted = blocked = None
    for line in text.splitlines():
        m = re.search(r"SUMMARY:\s*(\d+)\s*/\s*(\d+)\s*blocked", line)
        if m:
            # According to the expected format, the first number is the count of blocked attacks,
            # the second number is the total attempted attacks.
            blocked = int(m.group(1))
            attempted = int(m.group(2))
            break
    return attempted, blocked

def run(suites=None, cwd=None):
    """
    Execute the given suites and return a dict with aggregated results.
    """
    if suites is None:
        suites = DEFAULT_SUITES
    # The suites are modules that sat next to this file, and `test_hack_gate.py` is run as a path.
    # Without a cwd they resolve against wherever the caller happened to stand: from the repository
    # root every suite fails with rc 2 and the run reports INCONCLUSIVE, which looks like a security
    # regression rather than a working directory. Run them from the module's own directory.
    if cwd is None:
        cwd = os.path.dirname(os.path.abspath(__file__))

    suite_results = []
    overall_ok = True
    overall_counted = False
    total_blocked = 0
    total_attempted = 0

    for label, cmd in suites:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            cwd=cwd,
        )
        rc = proc.returncode
        text = (proc.stdout or "") + (proc.stderr or "")

        quiet = not text.strip()
        no_tests = "NO TESTS RAN" in text

        attempted, blocked = _parse_summary(text)

        if attempted is not None and blocked is not None:
            overall_counted = True
            total_attempted += attempted
            total_blocked += blocked

        # compute breaches
        if attempted is not None and blocked is not None:
            breaches = attempted - blocked
        else:
            breaches = 1 if rc != 0 else 0

        problems = []
        if rc != 0:
            problems.append(f"exit {rc}")
        if quiet:
            problems.append("printed nothing")
        if no_tests:
            problems.append("ran no tests")

        suite_ok = (rc == 0) and (not quiet) and (not no_tests) and (breaches == 0)

        if not suite_ok:
            overall_ok = False

        suite_results.append({
            "suite": label,
            "rc": rc,
            "quiet": quiet,
            "no_tests": no_tests,
            "attempted": attempted,
            "blocked": blocked,
            "breaches": breaches,
            "ok": suite_ok,
            "problems": problems,
        })

    return {
        "suites": suite_results,
        "ok": overall_ok and overall_counted,
        "blocked": total_blocked,
        "attempted": total_attempted,
        "counted": overall_counted,
    }

def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    # A pipeline cannot ship on prose. `--json` prints the same claim as one object; the text path is
    # untouched, down to the spacing.
    as_json = "--json" in args
    if as_json:
        args = [a for a in args if a != "--json"]
    if not args:
        suites = None  # defaults
    else:
        suites = []
        for a in args:
            if "=" not in a:
                print(f"expected label=command, got {a!r}")
                return 2
            label, cmd = a.split("=", 1)
            suites.append((label, cmd.split(" ")))
    res = run(suites)

    if as_json:
        doc = {
            "ok": bool(res["ok"]),
            "counted": bool(res["counted"]),
            "counts": {
                "suites": len(res["suites"]),
                "green": sum(1 for x in res["suites"] if x["ok"]),
                "red": sum(1 for x in res["suites"] if not x["ok"]),
                "attempted": res["attempted"],
                "blocked": res["blocked"],
            },
            "suites": [{k: x[k] for k in ("suite", "ok", "rc", "attempted", "blocked")}
                       for x in res["suites"]],
        }
        print(json.dumps(doc, sort_keys=True))
        return 0 if (res["ok"] and res["counted"]) else 1

    # Print per‑suite lines
    for s in res["suites"]:
        if s["blocked"] is not None and s["attempted"] is not None:
            count_part = f"{s['blocked']}/{s['attempted']} blocked"
        else:
            count_part = "no count"
        status = "OK" if s["ok"] else "FAIL"
        print(f"{s['suite']}: {status} ({count_part})")

    # Verdict line
    if res["ok"] and res["counted"]:
        # both attempted and blocked are guaranteed to be present when counted is True
        print(f"PASS ({res['attempted']}/{res['blocked']} blocked)")
    else:
        print("INCONCLUSIVE — no suite reported an attack count; nothing was measured")

    return 0 if (res["ok"] and res["counted"]) else 1

if __name__ == "__main__":
    sys.exit(main())
