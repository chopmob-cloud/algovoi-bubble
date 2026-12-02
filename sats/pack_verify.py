"""Verify a pack the way a stranger would: manifest, artifacts, signature, logs, reproductions, ledger.

One command the packer runs before the pack leaves the build. It exits non-zero and names the file, so
nothing in the review's sections A and E can reach a buyer again.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys

FURNITURE = {"manifest.json", "manifest.sig", "key.pub.pem", "ledger.jsonl"}


def _sha(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _finding(code: str, file: str, detail: str) -> dict:
    return {"code": code, "file": file, "detail": detail}


def _walk(pack: str):
    for dirpath, _dirs, names in os.walk(pack):
        for name in names:
            full = os.path.join(dirpath, name)
            yield os.path.relpath(full, pack).replace("\\", "/"), full


def check_blocks(pack: str, blocks) -> list[dict]:
    out: list[dict] = []
    for b in blocks:
        idx = b.get("index")
        kind = b.get("kind", "stage")
        if b.get("gate_rc", 0) != 0:
            out.append(_finding("LEDGER_INVALID", "ledger.jsonl", "block %s gate_rc=%s" % (idx, b.get("gate_rc"))))
        if kind == "stage":
            rel = b.get("gate_log_path")
            recorded = b.get("gate_log_sha256")
            if rel:
                full = os.path.join(pack, rel)
                if not os.path.isfile(full):
                    out.append(_finding("LEDGER_INVALID", rel, "gate log recorded by block %s is absent" % idx))
                elif os.path.getsize(full) == 0:
                    out.append(_finding("EMPTY_FILE", rel,
                                        "block %s records an empty transcript as a passed stage" % idx))
                elif recorded and _sha(full) != recorded:
                    out.append(_finding("LOG_HASH", rel,
                                        "block %s records %s…, file is %s…" % (idx, str(recorded)[:12], _sha(full)[:12])))
        elif kind == "reproduction":
            rel = b.get("transcript_path")
            recorded = b.get("transcript_sha256") or b.get("transcript_hash")
            if not recorded:
                out.append(_finding("REPRO_UNHASHED", rel or "ledger.jsonl",
                                    "block %s records a reproduction verdict with no transcript hash, "
                                    "so the claim cannot be checked" % idx))
                continue
            if not rel:
                out.append(_finding("LEDGER_INVALID", "ledger.jsonl", "reproduction block %s names no transcript" % idx))
                continue
            full = os.path.join(pack, rel)
            if not os.path.isfile(full):
                out.append(_finding("LEDGER_INVALID", rel, "transcript for block %s is not in the pack" % idx))
            elif not recorded:
                out.append(_finding("REPRO_UNHASHED", rel,
                                    "block %s records a transcript but no hash, so it cannot be checked" % idx))
            elif _sha(full) != recorded:
                out.append(_finding("HASH_MISMATCH", rel,
                                    "block %s records %s…, file is %s…" % (idx, str(recorded)[:12], _sha(full)[:12])))
    return out


def verify(pack: str, candidates=None) -> dict:
    findings: list[dict] = []
    checked = 0
    manifest_path = os.path.join(pack, "manifest.json")
    if not os.path.isfile(manifest_path):
        return {"ok": False, "findings": [_finding("MISSING_MANIFEST", "manifest.json", "no manifest in the pack")],
                "key": None, "checked": 0}
    try:
        with open(manifest_path, encoding="utf-8") as fh:
            manifest = json.load(fh)
        arts = manifest["artifacts"]
        assert isinstance(arts, list)
    except Exception as exc:
        return {"ok": False, "findings": [_finding("MANIFEST_INVALID", "manifest.json", "cannot use manifest: %s" % exc)],
                "key": None, "checked": 0}

    listed = set()
    for a in arts:
        rel = a.get("path")
        if not rel:
            findings.append(_finding("MANIFEST_INVALID", "manifest.json", "artifact with no path"))
            continue
        listed.add(rel)
        full = os.path.join(pack, rel)
        checked += 1
        if not os.path.isfile(full):
            findings.append(_finding("HASH_MISMATCH", rel, "listed in the manifest but absent from the pack"))
        elif os.path.getsize(full) == 0:
            findings.append(_finding("EMPTY_FILE", rel, "listed artifact is zero bytes"))
        elif not a.get("sha256"):
            findings.append(_finding("ARTIFACT_UNHASHED", rel,
                                     "manifest records no sha256 for this artifact, so its bytes cannot be checked"))
        elif _sha(full) != a["sha256"]:
            findings.append(_finding("HASH_MISMATCH", rel, "recorded %s…, file is %s…"
                                     % (str(a["sha256"])[:12], _sha(full)[:12])))

    for rel, _full in _walk(pack):
        top = rel.split("/")[0]
        if rel in listed or rel in FURNITURE or top == "logs":
            continue
        findings.append(_finding("EXTRA_FILE", rel, "in the pack but not in the manifest"))

    if not os.path.isfile(os.path.join(pack, "manifest.sig")):
        findings.append(_finding("SIGNATURE", "manifest.sig", "the pack is not signed"))
    else:
        try:
            import bubble_sign
            res = bubble_sign.verify_manifest(pack, os.path.join(pack, "key.pub.pem"))
            if not res.get("ok"):
                findings.append(_finding("SIGNATURE", "manifest.sig", "; ".join(res.get("reasons") or ["did not verify"])))
        except Exception as exc:
            findings.append(_finding("SIGNATURE", "manifest.sig", "cannot verify: %s" % exc))

    key = None
    ledger = os.path.join(pack, "ledger.jsonl")
    if os.path.isfile(ledger):
        if candidates is None:
            candidates = [os.path.join(pack, n) for n in sorted(os.listdir(pack)) if n.endswith(".pub.pem")]
        try:
            import ledger_key
            res = ledger_key.resolve(ledger, candidates)
            key = res.get("key")
            if not res.get("verified"):
                findings.append(_finding("NO_KEY", "ledger.jsonl", res.get("reason", "no candidate key verifies")))
        except Exception:
            key = None
        try:
            with open(ledger, encoding="utf-8") as fh:
                blocks = [json.loads(line) for line in fh if line.strip()]
            findings.extend(check_blocks(pack, blocks))
        except Exception as exc:
            findings.append(_finding("LEDGER_INVALID", "ledger.jsonl", "cannot parse: %s" % exc))

    return {"ok": not findings, "findings": findings, "key": key, "checked": checked}


def _ledger_blocks(pack: str) -> int:
    """Lines a reader would count as ledger blocks — the number the pack claims to carry."""
    ledger = os.path.join(pack, "ledger.jsonl")
    if not os.path.isfile(ledger):
        return 0
    try:
        with open(ledger, encoding="utf-8") as fh:
            return sum(1 for line in fh if line.strip())
    except OSError:
        return 0


def main(argv) -> int:
    as_json = "--json" in argv
    args = [a for a in argv if not a.endswith(".py") and a != "--json"] or []
    if len(args) != 1:
        print("usage: pack_verify.py <pack_dir> [--json]")
        return 2
    pack = args[0]
    if not os.path.isdir(pack):
        print("not a directory: %s" % pack)
        return 2
    r = verify(pack)
    if as_json:
        # One object, and the same verdict the text mode reaches: the format changes, the answer does not.
        print(json.dumps({"ok": r["ok"],
                          "counts": {"artifacts": r["checked"],
                                     "findings": len(r["findings"]),
                                     "ledger_blocks": _ledger_blocks(pack)},
                          "findings": r["findings"]}, indent=2, sort_keys=True))
        return 0 if r["ok"] else 1
    for f in r["findings"]:
        print("%-16s %-40s %s" % (f["code"], f["file"], f["detail"]))
    print("%s: %d artifact(s) checked, %d finding(s)%s"
          % ("PASS" if r["ok"] else "FAIL", r["checked"], len(r["findings"]),
             ", ledger key %s" % os.path.basename(r["key"]) if r["key"] else ""))
    return 0 if r["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
