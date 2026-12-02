import sys
import os
import json

# Import the bubble_merge library (read‑only)
import bubble_merge


def _print_usage_and_exit():
    print("usage: merge_cli.py <bubble-a> <bubble-b> [out-dir]")
    sys.exit(2)


def _ensure_directory(path):
    if not os.path.isdir(path):
        print(f"not a directory: {path}")
        sys.exit(2)


def _probe(a_dir, b_dir):
    """
    Perform a non‑mutating probe using bubble_merge.clash().
    Prints a JSON result that always contains an "action" field:
      - "merge"   if the bubbles are related
      - "refuse"  otherwise
    Exits with:
      0 – if related is true
      3 – otherwise
    """
    try:
        result = bubble_merge.clash(a_dir, b_dir)
    except bubble_merge.MergeError as e:
        payload = {"action": "refuse", "error": str(e)}
        print(json.dumps(payload, indent=2, sort_keys=True))
        sys.exit(3)

    payload = dict(result)  # shallow copy
    payload["action"] = "merge" if result.get("related") else "refuse"

    print(json.dumps(payload, indent=2, sort_keys=True))
    sys.exit(0 if result.get("related") else 3)


def _merge(a_dir, b_dir, out_dir):
    """
    Attempt to merge two bubbles.
    If they are unrelated, print a refusal line containing the word
    "refused" and exit 3 without creating out_dir.
    If they are related, perform the merge, print a line
    "merged into <out_dir>", then a JSON payload that includes
    an "action": "merge" field, then exit 0.
    """
    # Determine relationship first
    try:
        clash_res = bubble_merge.clash(a_dir, b_dir)
    except bubble_merge.MergeError as e:
        print(f"refused: {e}")
        sys.exit(3)

    if not clash_res.get("related"):
        reason = clash_res.get("reason", "unrelated bubbles")
        print(f"refused: {reason}")
        sys.exit(3)

    # Perform the actual merge
    try:
        merge_res = bubble_merge.merge(a_dir, b_dir, out_dir)
    except bubble_merge.MergeError as e:
        print(f"refused: {e}")
        sys.exit(3)

    # Keys required by the specification
    wanted_keys = [
        "relationship",
        "window",
        "alive",
        "tombstoned",
        "shared",
        "stronger_by",
    ]
    filtered = {k: merge_res[k] for k in wanted_keys if k in merge_res}
    filtered["action"] = "merge"

    # Inform the user where the merge was written
    print(f"merged into {out_dir}")

    # Emit the JSON payload
    print(json.dumps(filtered, indent=2, sort_keys=True))
    sys.exit(0)


def main():
    args = sys.argv[1:]

    # Too few arguments?
    if len(args) < 2:
        _print_usage_and_exit()

    a_path, b_path = args[0], args[1]

    # Validate that both inputs are existing directories
    _ensure_directory(a_path)
    _ensure_directory(b_path)

    if len(args) == 2:
        _probe(a_path, b_path)
    else:
        out_path = args[2]
        _merge(a_path, b_path, out_path)


if __name__ == "__main__":
    main()
