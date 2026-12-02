import sys
import json
import hashlib

EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()


def _is_stage_record(rec):
    """Return True if the JSON line represents a stage record."""
    kind = rec.get("kind")
    if kind is not None and kind != "stage":
        return False
    return "stage" in rec


def stages(ledger_path):
    """
    Read a ledger file and return a list of stage rows.

    Each row is a dict with keys:
        stage   – the stage name
        ok      – True if the stage is fully evidenced
        quiet   – True if the transcript is empty (hash of empty string)
        problems – list of problem strings
    """
    rows = []
    with open(ledger_path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except Exception:
                continue

            if not _is_stage_record(rec):
                continue

            stage_name = rec["stage"]
            problems = []
            quiet = False

            log_path = rec.get("gate_log_path")
            log_sha = rec.get("gate_log_sha256")
            gate_rc = rec.get("gate_rc")

            # transcript existence
            if not log_path:
                problems.append("no transcript")
            else:
                # transcript hash presence
                if not log_sha:
                    problems.append("not hashed")
                else:
                    if log_sha == EMPTY_SHA256:
                        problems.append("transcript is empty")
                        quiet = True

            # gate return code
            if gate_rc not in (0, None):
                if gate_rc != 0:
                    problems.append(f"gate_rc={gate_rc}")

            ok = len(problems) == 0
            rows.append(
                {
                    "stage": stage_name,
                    "ok": ok,
                    "quiet": quiet,
                    "problems": problems,
                }
            )
    return rows


def render(rows):
    """
    Return a simple table string for the given rows.
    Includes a 'verdict' column as required by the tests.
    """
    lines = ["stage\tverdict"]
    for r in rows:
        verdict = "OK" if r["ok"] else "FAIL"
        lines.append(f"{r['stage']}\t{verdict}")
    return "\n".join(lines)


def _print_usage():
    sys.stderr.write("usage: stage_manifest.py [--json] <ledger_path>\n")


def main(argv=None):
    if argv is None:
        argv = sys.argv[1:]

    # Detect and strip known flag
    json_mode = False
    args = []
    for a in argv:
        if a == "--json":
            json_mode = True
        elif a.startswith("-"):
            # unknown flag
            _print_usage()
            sys.exit(2)
        else:
            args.append(a)

    if len(args) != 1:
        _print_usage()
        sys.exit(2)

    ledger_path = args[0]

    # Try to open the ledger
    try:
        rows = stages(ledger_path)
    except FileNotFoundError:
        # Missing ledger – report the path and exit 2
        print(ledger_path)
        sys.exit(2)

    if not rows:
        print("no stages recorded")
        sys.exit(2)

    not_evidenced = [r for r in rows if not r["ok"]]
    count_not = len(not_evidenced)

    if json_mode:
        output = {
            "ok": count_not == 0,
            "counts": {"stages": len(rows), "not_evidenced": count_not},
            "stages": rows,
        }
        print(json.dumps(output))
        sys.exit(0 if count_not == 0 else 1)
    else:
        # Text mode: table + summary line
        print(render(rows))
        if count_not == 0:
            summary = f"{len(rows)} stage(s), 0 not evidenced"
        else:
            bad_names = ", ".join(r["stage"] for r in not_evidenced)
            summary = f"{len(rows)} stage(s), {count_not} not evidenced: {bad_names}"
        print(summary)
        sys.exit(0 if count_not == 0 else 1)


if __name__ == "__main__":
    main()
