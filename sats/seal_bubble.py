import os
import json
import re
from datetime import datetime, timezone
from typing import Dict, List

import hashlib
import shutil

import sats_limits as LIM
import sats_seal as L

def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _load_manifest(out_dir: str) -> Dict:
    manifest_path = os.path.join(out_dir, "manifest.json")
    with open(manifest_path, "r", encoding="utf-8") as f:
        return json.load(f)


def emit(
    ledger_path: str,
    out_dir: str,
    root_path: str | None = None,
    epoch: int | None = None,
    issued_at: str | None = None,
) -> dict:
    """
    Emit a self‑contained bubble from *ledger_path* into *out_dir*.

    Returns a dict with keys:
        ok (bool), manifest (path), artifacts (int), ledger_sha256 (hex)
    """
    # Resolve paths
    ledger_path = os.path.abspath(ledger_path)
    ledger_dir = os.path.dirname(ledger_path)

    # Locate public key
    key_candidates = [
        os.path.join(ledger_dir, "key.pub.pem"),
        os.path.join(ledger_dir, "keys", "key.pub.pem"),
    ]
    pub_path = None
    for cand in key_candidates:
        if os.path.isfile(cand):
            pub_path = cand
            break
    if pub_path is None:
        raise ValueError("public key not found beside ledger")

    # Read ledger and collect blocks
    blocks: List[Dict] = []
    with open(ledger_path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                LIM.check_block_count(len(blocks) + 1)
            except LIM.LimitError as exc:
                raise ValueError(f"refusing to assemble a bubble: {exc}") from exc
            blocks.append(json.loads(line))

    # Gather referenced files: any key ending with "_path" and holding a non‑empty string
    referenced: List[Dict[str, str]] = []  # {"rel": ..., "abs": ...}
    seen_rels = set()
    for blk in blocks:
        for key, value in blk.items():
            if isinstance(value, str) and value and key.endswith("_path"):
                rel = value
                if rel in seen_rels:
                    continue
                seen_rels.add(rel)
                # The stored path comes from the ledger, so it is attacker-controlled data: rule it
                # out as a string before it is joined to the root or used as a copy destination.
                try:
                    LIM.check_path(rel)
                except LIM.LimitError as exc:
                    raise ValueError(f"refusing hostile path {rel!r}: {exc}") from exc
                parts = rel.split("/")
                abs_path = os.path.abspath(os.path.join(ledger_dir, *parts))
                if not (abs_path == os.path.abspath(ledger_dir)
                        or abs_path.startswith(os.path.abspath(ledger_dir) + os.sep)):
                    raise ValueError(f"referenced file escapes the ledger root: {rel}")
                referenced.append({"rel": rel, "abs": abs_path})

    # Verify all referenced files exist, and fit the caps, before any output is written
    total_bytes = os.path.getsize(ledger_path)
    for entry in referenced:
        if not os.path.isfile(entry["abs"]):
            raise ValueError(f"referenced file missing: {entry['rel']}")
        size = os.path.getsize(entry["abs"])
        try:
            LIM.check_artefact_size(size)
        except LIM.LimitError as exc:
            raise ValueError(str(exc)) from exc
        total_bytes += size
        if total_bytes > LIM.MAX_LEDGER_BYTES:
            raise ValueError(f"bubble would exceed {LIM.MAX_LEDGER_BYTES} bytes; refusing")

    # Prepare output directory (only after all checks passed)
    os.makedirs(out_dir, exist_ok=True)

    # Copy ledger
    out_ledger = os.path.join(out_dir, "ledger.jsonl")
    shutil.copy2(ledger_path, out_ledger)

    # Copy public key
    out_pub = os.path.join(out_dir, "key.pub.pem")
    shutil.copy2(pub_path, out_pub)

    # Copy referenced files preserving relative paths
    for entry in referenced:
        dest = os.path.join(out_dir, *entry["rel"].split("/"))
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        shutil.copy2(entry["abs"], dest)

    # Compute hashes for ledger and public key
    with open(out_ledger, "rb") as f:
        ledger_sha = _sha256_hex(f.read())
    with open(out_pub, "rb") as f:
        pub_sha = _sha256_hex(f.read())

    # Build manifest data (version 2 with attribution)
    stages = [blk.get("stage") for blk in blocks if blk.get("stage")]
    artifacts = []
    for blk in blocks:
        rel = blk.get("artifact_path")
        if rel:
            abs_path = os.path.abspath(os.path.join(ledger_dir, *rel.split("/")))
            with open(abs_path, "rb") as f:
                art_sha = _sha256_hex(f.read())
            artifacts.append({"path": rel, "sha256": art_sha})

    # Attribution fields
    # issued_at
    if issued_at is None:
        issued_at_val = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    else:
        issued_at_val = issued_at

    # epoch
    if epoch is not None:
        if not isinstance(epoch, int) or epoch < 1:
            raise ValueError("epoch must be a positive integer")
        epoch_val = epoch
    else:
        env = os.getenv("SATS_EPOCH", "1")
        if not env.isdecimal():
            raise ValueError("SATS_EPOCH must be a decimal integer")
        epoch_val = int(env)
        if epoch_val < 1:
            raise ValueError("epoch must be a positive integer")

    # signer (sha256 of public key bytes)
    signer_val = pub_sha

    # algo
    algo_val = "ML-DSA-87"

    # root_sha256
    if root_path is not None:
        if not os.path.isfile(root_path):
            raise ValueError("root_path does not exist")
        with open(root_path, "rb") as f:
            root_sha = _sha256_hex(f.read())
    else:
        root_sha = ""

    manifest = {
        "version": 2,
        "ledger_sha256": ledger_sha,
        "pub_sha256": pub_sha,
        "blocks": len(blocks),
        "stages": stages,
        "artifacts": artifacts,
        # attribution fields
        "issued_at": issued_at_val,
        "epoch": epoch_val,
        "signer": signer_val,
        "algo": algo_val,
        "root_sha256": root_sha,
    }

    manifest_path = os.path.join(out_dir, "manifest.json")
    with open(manifest_path, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2, sort_keys=True)

    return {
        "ok": True,
        "manifest": manifest_path,
        "artifacts": len(artifacts),
        "ledger_sha256": ledger_sha,
    }


def describe(out_dir: str) -> dict:
    """
    Read the manifest and return a dict with attribution information.
    Keys:
        version, issued_at, epoch, signer, algo, root_sha256,
        attributed, blocks, artifacts, ledger_sha256
    """
    manifest = {}
    try:
        manifest = _load_manifest(out_dir)
    except Exception:
        # If manifest cannot be read, return defaults (unlikely in normal flow)
        manifest = {}

    version = manifest.get("version", 1)

    # Base fields
    ledger_sha256 = manifest.get("ledger_sha256", "")
    blocks = manifest.get("blocks", 0)
    artifacts_list = manifest.get("artifacts", [])
    artifacts_cnt = len(artifacts_list)

    # Attribution fields (defaults for version 1)
    if version >= 2:
        issued_at = manifest.get("issued_at", "")
        epoch = manifest.get("epoch", 0)
        signer = manifest.get("signer", "")
        algo = manifest.get("algo", "")
        root_sha256 = manifest.get("root_sha256", "")
    else:
        issued_at = ""
        epoch = 0
        signer = ""
        algo = ""
        root_sha256 = ""

    # Determine if attributed
    attributed = bool(re.fullmatch(r"[0-9a-f]{64}", root_sha256))

    return {
        "version": version,
        "issued_at": issued_at,
        "epoch": epoch,
        "signer": signer,
        "algo": algo,
        "root_sha256": root_sha256,
        "attributed": attributed,
        "blocks": blocks,
        "artifacts": artifacts_cnt,
        "ledger_sha256": ledger_sha256,
    }


def verify_bubble(out_dir: str, *, min_epoch: int | None = None) -> dict:
    """
    Verify a bubble previously emitted by ``emit``.
    Returns a dict with keys:
        ok (bool), reasons (list of str), artifacts (int), blocks (int)
    """
    reasons: List[str] = []
    if min_epoch is not None and (not isinstance(min_epoch, int) or isinstance(min_epoch, bool)
                                  or min_epoch < 1):
        return {"ok": False, "reasons": ["min_epoch must be a positive integer"],
                "artifacts": 0, "blocks": 0}
    manifest_path = os.path.join(out_dir, "manifest.json")
    ledger_path = os.path.join(out_dir, "ledger.jsonl")
    pub_path = os.path.join(out_dir, "key.pub.pem")

    # Load manifest
    if not os.path.isfile(manifest_path):
        return {"ok": False, "reasons": ["manifest.json missing"], "artifacts": 0, "blocks": 0}
    try:
        manifest = _load_manifest(out_dir)
    except Exception as exc:
        return {"ok": False, "reasons": [f"failed to load manifest: {exc}"], "artifacts": 0, "blocks": 0}

    # Attribution checks for version >= 2
    version = manifest.get("version", 1)
    if version >= 2:
        required_fields = ["issued_at", "epoch", "signer", "algo", "root_sha256"]
        for field in required_fields:
            if field not in manifest:
                reasons.append(f"manifest lacks {field}")

        # issued_at format
        issued_at_val = manifest.get("issued_at")
        if isinstance(issued_at_val, str):
            if not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", issued_at_val):
                reasons.append("issued_at format invalid")
        else:
            reasons.append("issued_at not a string")

        # epoch type and range
        epoch_val = manifest.get("epoch")
        if not isinstance(epoch_val, int) or epoch_val < 1:
            reasons.append("epoch invalid")
        elif min_epoch is not None and epoch_val < min_epoch:
            reasons.append("epoch %d is below the required floor %d" % (epoch_val, min_epoch))

        # signer type
        signer_val = manifest.get("signer")
        if not isinstance(signer_val, str):
            reasons.append("signer not a string")

        # algo check
        algo_val = manifest.get("algo")
        if not isinstance(algo_val, str) or algo_val != "ML-DSA-87":
            reasons.append("algo invalid")

        # root_sha256 type (empty string allowed)
        root_val = manifest.get("root_sha256")
        if not isinstance(root_val, str):
            reasons.append("root_sha256 not a string")

    # Verify ledger hash
    if not os.path.isfile(ledger_path):
        reasons.append("ledger.jsonl missing")
    else:
        with open(ledger_path, "rb") as f:
            ledger_sha = _sha256_hex(f.read())
        if ledger_sha != manifest.get("ledger_sha256"):
            reasons.append("ledger hash mismatch")

    # Verify public key hash
    if not os.path.isfile(pub_path):
        reasons.append("key.pub.pem missing")
    else:
        with open(pub_path, "rb") as f:
            pub_sha = _sha256_hex(f.read())
        if pub_sha != manifest.get("pub_sha256"):
            reasons.append("public key hash mismatch")

    # Verify artifacts listed in manifest
    artifacts_list = manifest.get("artifacts", [])
    for art in artifacts_list:
        rel = art.get("path")
        expected_sha = art.get("sha256")
        if not rel:
            continue
        abs_path = os.path.abspath(os.path.join(out_dir, *rel.split("/")))
        if not os.path.isfile(abs_path):
            reasons.append(f"artifact missing: {rel}")
            continue
        with open(abs_path, "rb") as f:
            actual_sha = _sha256_hex(f.read())
        if actual_sha != expected_sha:
            reasons.append(f"artifact hash mismatch: {rel}")

    # Verify ledger signature and content via sats_seal.verify (without reproductions)
    if os.path.isfile(ledger_path) and os.path.isfile(pub_path):
        try:
            pub_key = L.load_pub(pub_path)
            verdict = L.verify(ledger_path, pub_key, require_reproductions=False)
            if not verdict.get("ok"):
                reasons.extend(verdict.get("reasons", []))
        except Exception as exc:
            reasons.append(f"sats_seal verification error: {exc}")

    # ---- New transcript verification logic ----
    # Only proceed if ledger file exists and was parsed successfully
    if os.path.isfile(ledger_path):
        try:
            with open(ledger_path, "r", encoding="utf-8") as f:
                ledger_blocks = [json.loads(line) for line in f if line.strip()]
        except Exception as exc:
            reasons.append(f"failed to read ledger for transcript checks: {exc}")
            ledger_blocks = []

        # Absolute path of bubble root for containment checks
        bubble_root = os.path.abspath(out_dir)

        for blk in ledger_blocks:
            kind = blk.get("kind", "stage")
            if kind != "reproduction":
                continue
            transcript_rel = blk.get("transcript_path")
            if not transcript_rel:
                continue  # nothing to verify for this block

            # Resolve path inside bubble
            resolved_path = os.path.abspath(os.path.join(out_dir, *transcript_rel.split("/")))
            # Ensure it stays within the bubble directory
            if not (resolved_path == bubble_root or resolved_path.startswith(bubble_root + os.sep)):
                reasons.append("transcript path escapes the bubble")
                continue

            # Check existence
            if not os.path.isfile(resolved_path):
                reasons.append(f"transcript missing: {transcript_rel}")
                continue

            # Verify hash
            try:
                file_bytes = L._read_file_bytes(resolved_path)  # reuse internal helper for consistency
                file_hash = _sha256_hex(file_bytes)
                expected_hash = blk.get("transcript_sha256")
                if file_hash != expected_hash:
                    reasons.append(f"transcript hash mismatch: {transcript_rel}")
            except Exception as exc:
                reasons.append(f"error reading transcript {transcript_rel}: {exc}")

    ok = len(reasons) == 0
    return {
        "ok": ok,
        "reasons": reasons,
        "artifacts": len(artifacts_list),
        "blocks": manifest.get("blocks", 0),
    }
