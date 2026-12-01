import os
import sys
import shutil
import json
import datetime
import tempfile

import seal_bubble as E
import bubble_sign as B
import verify_all as V


def _default_stamp():
    return datetime.date.today().isoformat()


def run(
    ledger_path,
    archive_root,
    operator_priv_path,
    operator_pub_path,
    stamp=None,
):
    """
    Perform the nightly operation.

    Returns a dict with keys:
        stamp, ok, bubbles, reasons, at, bubble
    """
    stamp = stamp or _default_stamp()
    now_iso = datetime.datetime.utcnow().replace(microsecond=0).isoformat() + "Z"
    reasons = []
    ok = False
    published_path = None

    # Ensure archive and runs directory exist
    os.makedirs(archive_root, exist_ok=True)
    runs_dir = os.path.join(archive_root, "_runs")
    os.makedirs(runs_dir, exist_ok=True)

    # Missing ledger handling – refusal, not exception
    if not os.path.isfile(ledger_path):
        reasons.append(f"ledger not found: {ledger_path}")
        bubbles = V.scan(archive_root, operator_pub_path).get("count", 0)
        entry = {
            "stamp": stamp,
            "ok": False,
            "bubbles": bubbles,
            "reasons": reasons,
            "at": now_iso,
            "bubble": None,
        }
        _write_log(runs_dir, stamp, entry)
        return entry

    # Create a staging directory inside the archive_root
    staging_dir = os.path.join(
        archive_root, f".staging-{stamp}-{next(tempfile._get_candidate_names())}"
    )
    try:
        # 1. Emit bubble
        try:
            emit_res = E.emit(ledger_path, staging_dir)
        except Exception as exc:
            raise ValueError(f"emit failed: {exc}")

        # 2. Sign manifest
        try:
            B.sign_manifest(staging_dir, operator_priv_path)
        except Exception as exc:
            raise ValueError(f"signing failed: {exc}")

        # 3. Verify bubble structure
        struct_res = E.verify_bubble(staging_dir)
        if not struct_res.get("ok"):
            raise ValueError(f"bubble verification failed: {struct_res.get('reasons')}")

        # 4. Verify manifest signature
        sign_res = B.verify_manifest(staging_dir, operator_pub_path)
        if not sign_res.get("ok"):
            raise ValueError(f"manifest signature verification failed: {sign_res.get('reasons')}")

        # All checks passed – publish
        target_path = os.path.join(archive_root, stamp)
        backup_path = None
        try:
            if os.path.isdir(target_path):
                backup_path = target_path + ".old"
                os.rename(target_path, backup_path)
            os.rename(staging_dir, target_path)
            # Cleanup backup if any
            if backup_path and os.path.isdir(backup_path):
                shutil.rmtree(backup_path, ignore_errors=True)
            published_path = target_path
            ok = True
        except OSError as exc:
            # Attempt to restore backup
            if backup_path and os.path.isdir(backup_path):
                os.rename(backup_path, target_path)
            raise

    except Exception as exc:
        reasons.append(str(exc))
        ok = False
    finally:
        # Remove staging directory if it still exists
        if os.path.isdir(staging_dir):
            shutil.rmtree(staging_dir, ignore_errors=True)

    # Count bubbles after operation
    bubbles = V.scan(archive_root, operator_pub_path).get("count", 0)

    entry = {
        "stamp": stamp,
        "ok": ok,
        "bubbles": bubbles,
        "reasons": reasons,
        "at": now_iso,
        "bubble": published_path,
    }
    _write_log(runs_dir, stamp, entry)
    return entry


def _write_log(runs_dir, stamp, entry):
    log_path = os.path.join(runs_dir, f"{stamp}.json")
    with open(log_path, "w", encoding="utf-8") as fh:
        json.dump(entry, fh, indent=2, sort_keys=True)


def main(argv=None):
    import argparse

    parser = argparse.ArgumentParser(
        description="Run nightly seal‑emit‑sign‑verify and publish a bubble."
    )
    parser.add_argument("ledger", help="Path to the ledger.jsonl")
    parser.add_argument("--archive", required=True, help="Archive root directory")
    parser.add_argument("--priv", required=True, help="Operator private key")
    parser.add_argument("--pub", required=True, help="Operator public key")
    parser.add_argument("--stamp", help="Stamp (YYYY‑MM‑DD)")

    args = parser.parse_args(argv)

    result = run(
        args.ledger,
        args.archive,
        args.priv,
        args.pub,
        stamp=args.stamp,
    )

    # Print status line and any reasons
    status = "OK" if result["ok"] else "FAIL"
    print(f"{status} {result['stamp']}")
    for r in result["reasons"]:
        print(r)

    # Determine exit code
    if not os.path.isfile(args.ledger):
        return 2
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
