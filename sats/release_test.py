import argparse
import json
import os
import sys
import time
import glob
import subprocess
from typing import Any, Dict, List, Optional

# ----------------------------------------------------------------------
# Default checks
# ----------------------------------------------------------------------
DEFAULT_CHECKS: List[Dict[str, Any]] = [
    {
        "name": "unit suite",
        "cwd": "sats",
        "expect_rc": 0,
        "argv": [sys.executable, "-W", "ignore", "-m", "unittest", "discover", "-p", "test_*.py"],
    },
    {
        "name": "pack verify",
        "cwd": ".",
        "expect_rc": 1,
        "argv": [sys.executable, "sats/pack_verify.py", "archive/2026-12-01", "--json"],
        "counts_from": "json",
    },
    {
        "name": "stage view",
        "cwd": ".",
        "expect_rc": 1,
        "argv": [sys.executable, "sats/stage_manifest.py", "archive/2026-12-01/ledger.jsonl", "--json"],
        "counts_from": "json",
    },
    {
        "name": "citations",
        "cwd": ".",
        "expect_rc": 0,
        "argv": [sys.executable, "sats/referenced_files.py", "--exceptions",
                 "docs/REFERENCED-FILES.md", "--json", ".", "docs/*.md"],
        "counts_from": "json",
    },
    {
        "name": "security",
        "cwd": "sats",
        "expect_rc": 0,
        "argv": [sys.executable, "security_suite.py", "--json"],
        "counts_from": "json",
    },
]

# ----------------------------------------------------------------------
# Helper functions
# ----------------------------------------------------------------------
def _expand_globs(argv: List[str], cwd: str) -> (List[str], Optional[str]):
    """
    Expand bare glob tokens (those not preceded by a flag) against *cwd*.
    Returns the possibly expanded argv and an error message if a glob matches nothing.
    """
    expanded: List[str] = []
    i = 0
    while i < len(argv):
        token = argv[i]
        # Determine if token looks like a glob
        is_glob = any(ch in token for ch in "*?[")
        prev_is_flag = i > 0 and argv[i - 1].startswith("-")
        if is_glob and not prev_is_flag:
            matches = sorted(glob.glob(token, root_dir=cwd))
            if not matches:
                return argv, "matched nothing"
            expanded.extend(matches)
        else:
            expanded.append(token)
        i += 1
    return expanded, None


def _run_check(root: str, check: Dict[str, Any]) -> Dict[str, Any]:
    name = check.get("name")
    cwd_rel = check.get("cwd", ".")
    expect_rc = check.get("expect_rc")
    argv = check.get("argv", [])
    counts_from = check.get("counts_from")

    result: Dict[str, Any] = {
        "name": name,
        "cwd": cwd_rel,
        "expect_rc": expect_rc,
        "argv": argv,
        "rc": None,
        "ok": False,
        "seconds": 0.0,
        "tail": "",
        "counts": None,
    }

    abs_cwd = os.path.abspath(os.path.join(root, cwd_rel))
    if not os.path.isdir(abs_cwd):
        result["tail"] = "no such directory"
        return result

    # Expand globs
    argv_expanded, glob_err = _expand_globs(argv, abs_cwd)
    if glob_err:
        result["tail"] = glob_err
        return result

    start = time.time()
    try:
        proc = subprocess.run(
            argv_expanded,
            cwd=abs_cwd,
            capture_output=True,
            text=True,
        )
    except Exception as e:
        result["tail"] = str(e)
        result["seconds"] = time.time() - start
        return result
    end = time.time()
    result["seconds"] = end - start

    result["rc"] = proc.returncode
    stdout = proc.stdout.strip()
    # default tail is last line of stdout (or empty)
    result["tail"] = stdout.splitlines()[-1] if stdout else ""

    # Determine ok based on return code first
    rc_ok = (proc.returncode == expect_rc)

    # Handle counts_from if requested
    if counts_from == "json":
        try:
            parsed = json.loads(proc.stdout)
            result["counts"] = parsed.get("counts")
        except Exception:
            result["counts"] = None
            result["tail"] = "unparseable"
            rc_ok = False  # parsing failure forces failure
    else:
        result["counts"] = None

    result["ok"] = rc_ok
    return result


def run(root: str, checks: List[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Execute a list of checks against *root*.
    Returns a dict with overall status and per‑check results.
    """
    results: List[Dict[str, Any]] = []
    ok_count = 0
    for chk in checks:
        res = _run_check(root, chk)
        results.append(res)
        if res["ok"]:
            ok_count += 1

    total = len(checks)
    overall_ok = total > 0 and ok_count == total

    summary = {
        "ok": overall_ok,
        "counted": total,
        "checks": results,
        "counts": {"checks": total, "ok": ok_count, "failed": total - ok_count},
    }
    return summary


def report(res: Dict[str, Any], path: str) -> None:
    """Write *res* as JSON to *path*."""
    with open(path, "w", encoding="utf-8") as f:
        json.dump(res, f, indent=2, sort_keys=True)


def _parse_args(argv: List[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run release checks")
    parser.add_argument("--root", required=True, help="Root directory for checks")
    parser.add_argument("--only", help="Run only the named check")
    parser.add_argument("--json", dest="json_path", metavar="PATH",
                        help="write the run report to PATH")
    return parser.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    if argv is None:
        argv = sys.argv[1:]

    try:
        args = _parse_args(argv)
    except SystemExit as e:
        # argparse already printed error
        return e.code

    root = args.root
    if not os.path.isdir(root):
        # Emit the missing root path on stdout as required by the tests
        print(root)
        return 2

    selected = DEFAULT_CHECKS
    if args.only:
        matches = [c for c in DEFAULT_CHECKS if c.get("name") == args.only]
        if not matches:
            names = ", ".join(c.get("name") for c in DEFAULT_CHECKS)
            print(f"no such check: {args.only}. Available checks: {names}", file=sys.stderr)
            return 2
        selected = matches

    res = run(root, selected)

    verdict = "PASS" if res["ok"] else "FAIL"
    print(f"VERDICT: {verdict}")

    if args.json_path:
        report(res, args.json_path)

    # exit code: 0 on pass, 1 otherwise
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
