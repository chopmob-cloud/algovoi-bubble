import argparse
import json
import os
import random
import shutil
import sys
import tempfile
import time
import hashlib

import sats_seal as L

# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #

def _hash_file(path: str) -> str:
    """SHA‑256 hex digest of a file's contents."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()


def _mutate_field(ledger_path: str, rnd: random.Random) -> str:
    """Change a non‑hash/signature field in a random block."""
    with open(ledger_path, "r", encoding="utf-8") as f:
        lines = [json.loads(l) for l in f if l.strip()]

    if not lines:
        return "no_blocks"

    idx = rnd.randrange(len(lines))
    block = lines[idx]

    # Choose a mutable key
    mutable_keys = [k for k in block.keys() if k not in ("sig", "block_hash", "prev_hash")]
    if not mutable_keys:
        return "no_mutable_key"

    key = rnd.choice(mutable_keys)
    old = block[key]
    # Simple mutation: if string, append suffix; if number, add 1; else stringify.
    if isinstance(old, str):
        block[key] = old + "_mut"
    elif isinstance(old, (int, float)):
        block[key] = old + 1
    else:
        block[key] = str(old) + "_mut"

    lines[idx] = block
    # Write back
    with open(ledger_path, "w", encoding="utf-8") as f:
        for blk in lines:
            f.write(json.dumps(blk, sort_keys=True) + "\n")
    return f"field_mutation:block{idx}:{key}"


def _mutate_truncate(ledger_path: str, rnd: random.Random) -> str:
    """Truncate the ledger to a prefix shorter than the full stage sequence."""
    with open(ledger_path, "r", encoding="utf-8") as f:
        lines = [l for l in f if l.strip()]

    # Need at least one line and fewer than 7 stage blocks.
    # Count stage blocks (they lack "kind" or have kind=="stage")
    stage_lines = [i for i, l in enumerate(lines) if json.loads(l).get("kind", "stage") == "stage"]
    if len(stage_lines) < 2:
        return "cannot_truncate"

    max_keep = stage_lines[0] + rnd.randint(1, len(stage_lines) - 1)
    new_lines = lines[:max_keep]

    with open(ledger_path, "w", encoding="utf-8") as f:
        for l in new_lines:
            f.write(l)
    return f"ledger_truncated:kept_{max_keep}_lines"


def _mutate_byte(ledger_path: str, rnd: random.Random) -> str:
    """Flip a random byte in the file."""
    with open(ledger_path, "rb") as f:
        data = bytearray(f.read())

    if not data:
        return "empty_file"

    pos = rnd.randrange(len(data))
    original = data[pos]
    data[pos] ^= 0xFF  # flip all bits
    with open(ledger_path, "wb") as f:
        f.write(data)
    return f"byte_corruption:offset_{pos}_orig_{original:#02x}"


def _apply_mutation(kind: str, ledger_path: str, rnd: random.Random) -> str:
    if kind == "field_mutation":
        return _mutate_field(ledger_path, rnd)
    if kind == "ledger_truncated":
        return _mutate_truncate(ledger_path, rnd)
    if kind == "byte_corruption":
        return _mutate_byte(ledger_path, rnd)
    raise ValueError(f"unknown mutation kind {kind}")


# --------------------------------------------------------------------------- #
# Core run implementation
# --------------------------------------------------------------------------- #

def run(cases: int = 40, seed: int = 0, workdir: str | None = None, verifier=None):
    start = time.time()
    if workdir is None:
        workdir = tempfile.mkdtemp(prefix="fuzz_verify_")
    else:
        os.makedirs(workdir, exist_ok=True)

    # Generate a single keypair for the whole run
    priv_path, pub_path = L.write_keypair(workdir)
    pub_key = L.load_pub(pub_path)

    # Use default verifier if none supplied
    if verifier is None:
        verifier = L.verify

    failures = []
    kinds = {}
    distinct_hashes = set()

    mutation_kinds = ["field_mutation", "ledger_truncated", "byte_corruption"]

    for case in range(cases):
        case_seed = seed + case
        rnd = random.Random(case_seed)

        case_dir = os.path.join(workdir, f"case_{case}")
        os.makedirs(case_dir, exist_ok=True)

        ledger_path = os.path.join(case_dir, "ledger.jsonl")

        # ------------------------------------------------------------------- #
        # Build pristine ledger
        # ------------------------------------------------------------------- #
        stage_files = {}
        for stage in L.REQUIRED_STAGES:
            # create artifact file
            art_path = os.path.join(case_dir, f"{stage}.bin")
            content = rnd.getrandbits(8 * 32).to_bytes(32, "big")
            with open(art_path, "wb") as f:
                f.write(content)
            stage_files[stage] = art_path

            # add stage block
            L.add_stage(
                ledger_path,
                L.load_priv(priv_path),
                stage=stage,
                artifact_path=art_path,
                gate_cmd="run",
                gate_rc=0,
                gate_log_path=None,
                model_id=f"model_{case}",
                host=f"host_{case}",
                residual_risk=0.0,
            )

        # Add reproductions (one per stage)
        for stage in L.REQUIRED_STAGES:
            transcript_path = os.path.join(case_dir, f"{stage}_transcript.txt")
            with open(transcript_path, "w", encoding="utf-8") as f:
                f.write(f"transcript for case {case} stage {stage}")
            transcript_sha = _hash_file(transcript_path)

            L.add_reproduction(
                ledger_path,
                L.load_priv(priv_path),
                stage=stage,
                host=f"rep_host_{case}_{stage}",
                verdict="PASS",
                transcript_sha256=transcript_sha,
                transcript_path=transcript_path,
                model_id=f"model_{case}",
                note="",
            )

        # Record distinct hash of pristine ledger
        distinct_hashes.add(_hash_file(ledger_path))

        # ------------------------------------------------------------------- #
        # Verify pristine ledger
        # ------------------------------------------------------------------- #
        try:
            res = verifier(ledger_path, pub_key)
            pristine_ok = bool(res.get("ok"))
        except Exception:
            pristine_ok = False

        kinds["pristine"] = kinds.get("pristine", 0) + 1
        if not pristine_ok:
            failures.append({
                "case": case,
                "kind": "pristine_rejected",
                "detail": "pristine ledger was rejected",
            })

        # ------------------------------------------------------------------- #
        # Apply a single mutation
        # ------------------------------------------------------------------- #
        mut_kind = mutation_kinds[case % len(mutation_kinds)]
        mutated_path = os.path.join(case_dir, "ledger_mutated.jsonl")
        shutil.copyfile(ledger_path, mutated_path)

        mut_detail = _apply_mutation(mut_kind, mutated_path, rnd)

        # Verify mutated ledger
        try:
            mut_res = verifier(mutated_path, pub_key)
            mutated_ok = bool(mut_res.get("ok"))
        except Exception:
            mutated_ok = False

        # Record mutation kind count
        kinds[mut_kind] = kinds.get(mut_kind, 0) + 1

        if mutated_ok:
            failures.append({
                "case": case,
                "kind": "mutation_accepted",
                "detail": f"mutation {mut_kind} was accepted ({mut_detail})",
            })

    elapsed = time.time() - start
    ok = len(failures) == 0

    report = {
        "ok": ok,
        "cases": cases,
        "failures": failures,
        "kinds": kinds,
        "distinct_ledgers": len(distinct_hashes),
        "elapsed_s": elapsed,
    }
    return report


# --------------------------------------------------------------------------- #
# CLI entry point
# --------------------------------------------------------------------------- #

def _main():
    parser = argparse.ArgumentParser(description="Fuzz harness for SATS ledger verifier")
    parser.add_argument("--cases", type=int, default=40, help="Number of cases to run")
    parser.add_argument("--seed", type=int, default=0, help="Random seed")
    parser.add_argument("--workdir", type=str, default=None, help="Working directory")
    parser.add_argument("--verifier", type=str, default=None,
                        help="Optional dotted path to verifier function (e.g., module.func)")

    args = parser.parse_args()

    verifier = None
    if args.verifier:
        mod_name, func_name = args.verifier.rsplit(".", 1)
        mod = __import__(mod_name, fromlist=[func_name])
        verifier = getattr(mod, func_name)

    result = run(cases=args.cases, seed=args.seed, workdir=args.workdir, verifier=verifier)
    json.dump(result, sys.stdout, indent=2)
    sys.stdout.flush()
    sys.exit(0 if result["ok"] else 1)


if __name__ == "__main__":
    _main()
