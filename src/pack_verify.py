# SPDX-License-Identifier: Apache-2.0
"""Verify a pack the way a stranger would: manifest, artifacts, signature, logs, reproductions, ledger.

One command the packer runs before the pack leaves the build. It exits non-zero and names the file, so
nothing in the review's sections A and E can reach a buyer again.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys

import sats_limits as LIM

FURNITURE = {"manifest.json", "manifest.sig", "key.pub.pem", "ledger.jsonl"}


def _safe_join(pack: str, rel: str):
    """Join *rel* under *pack*, refusing traversal, absolute paths and symlink escapes."""
    try:
        LIM.check_path(rel)
    except LIM.LimitError:
        return None
    root = os.path.realpath(pack)
    full = os.path.abspath(os.path.join(pack, rel))
    real = os.path.realpath(full)
    root_n = os.path.normcase(root)
    real_n = os.path.normcase(real)
    if not (real_n == root_n or real_n.startswith(root_n + os.sep)):
        return None
    return real


def _within_root(pack: str, path: str) -> bool:
    root = os.path.normcase(os.path.realpath(pack))
    real = os.path.normcase(os.path.realpath(path))
    return real == root or real.startswith(root + os.sep)


def _furniture_path(pack: str, name: str):
    """Return the path of a pack furniture file, or None if it escapes the pack."""
    full = os.path.join(pack, name)
    return full if _within_root(pack, full) else None


def _sha(path: str):
    h = hashlib.sha256()
    try:
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
    except OSError:
        return None
    return h.hexdigest()


def _finding(code: str, file: str, detail: str) -> dict:
    return {"code": code, "file": file, "detail": detail}


def _canonical_rel(rel: str) -> str:
    """Canonical pack-relative key: OS-aware separators and redundant segments, forward slashes."""
    normalized = os.path.normpath(rel)
    if os.sep != "/":
        normalized = normalized.replace(os.sep, "/")
    return normalized


def _walk_rel(pack: str, full: str) -> str:
    return _canonical_rel(os.path.relpath(full, pack))


def _walk(pack: str, errors=None):
    def _onerror(exc):
        if errors is not None:
            name = exc.filename if exc.filename else pack
            rel = _walk_rel(pack, name)
            errors.append(_finding("UNREADABLE", rel, "cannot list directory: %s" % exc))

    for dirpath, dirs, names in os.walk(pack, onerror=_onerror):
        for d in list(dirs):
            full = os.path.join(dirpath, d)
            if os.path.islink(full):
                dirs.remove(d)
                yield _walk_rel(pack, full), full
        for name in names:
            full = os.path.join(dirpath, name)
            yield _walk_rel(pack, full), full


def check_blocks(pack: str, blocks) -> list[dict]:
    out: list[dict] = []
    for b in blocks:
        if not isinstance(b, dict):
            out.append(_finding("LEDGER_INVALID", "ledger.jsonl", "block is not a JSON object"))
            continue
        idx = b.get("index")
        kind = b.get("kind", "stage")
        if kind == "stage":
            gate_rc = b.get("gate_rc")
            if isinstance(gate_rc, bool) or not isinstance(gate_rc, int) or gate_rc != 0:
                out.append(_finding("LEDGER_INVALID", "ledger.jsonl",
                                    "block %s gate_rc=%r" % (idx, gate_rc)))
            rel = b.get("gate_log_path")
            recorded = b.get("gate_log_sha256")
            if not isinstance(rel, str) or not rel:
                out.append(_finding("LEDGER_INVALID", "ledger.jsonl",
                                    "stage block %s records no gate log" % idx))
            elif not recorded:
                out.append(_finding("LEDGER_INVALID", rel,
                                    "stage block %s records no gate log hash" % idx))
            else:
                full = _safe_join(pack, rel)
                if full is None:
                    out.append(_finding("LEDGER_INVALID", str(rel),
                                        "gate log path escapes the pack at block %s" % idx))
                elif not os.path.isfile(full):
                    out.append(_finding("LEDGER_INVALID", rel, "gate log recorded by block %s is absent" % idx))
                elif os.path.getsize(full) == 0:
                    out.append(_finding("EMPTY_FILE", rel,
                                        "block %s records an empty transcript as a passed stage" % idx))
                else:
                    try:
                        LIM.check_artefact_size(os.path.getsize(full))
                    except LIM.LimitError as exc:
                        out.append(_finding("LIMIT", rel, str(exc)))
                    else:
                        actual = _sha(full)
                        if actual is None:
                            out.append(_finding("UNREADABLE", rel,
                                                "cannot read gate log recorded by block %s" % idx))
                        elif actual != recorded:
                            out.append(_finding("LOG_HASH", rel,
                                                "block %s records %s…, file is %s…"
                                                % (idx, str(recorded)[:12], actual[:12])))
        elif kind == "reproduction":
            verdict = b.get("verdict")
            if verdict != "PASS":
                out.append(_finding("LEDGER_INVALID", "ledger.jsonl",
                                    "reproduction block %s has verdict %r, not 'PASS'" % (idx, verdict)))
            rel = b.get("transcript_path")
            recorded = b.get("transcript_sha256") or b.get("transcript_hash")
            if not recorded:
                label = rel if isinstance(rel, str) and rel else "ledger.jsonl"
                out.append(_finding("REPRO_UNHASHED", label,
                                    "block %s records a reproduction verdict with no transcript hash, "
                                    "so the claim cannot be checked" % idx))
                continue
            if not isinstance(rel, str) or not rel:
                out.append(_finding("LEDGER_INVALID", "ledger.jsonl", "reproduction block %s names no transcript" % idx))
                continue
            full = _safe_join(pack, rel)
            if full is None:
                out.append(_finding("LEDGER_INVALID", str(rel),
                                    "transcript path escapes the pack at block %s" % idx))
            elif not os.path.isfile(full):
                out.append(_finding("LEDGER_INVALID", rel, "transcript for block %s is not in the pack" % idx))
            elif os.path.getsize(full) == 0:
                out.append(_finding("EMPTY_FILE", rel,
                                    "transcript for block %s is zero bytes" % idx))
            else:
                try:
                    LIM.check_artefact_size(os.path.getsize(full))
                except LIM.LimitError as exc:
                    out.append(_finding("LIMIT", rel, str(exc)))
                else:
                    actual = _sha(full)
                    if actual is None:
                        out.append(_finding("UNREADABLE", rel,
                                            "cannot read transcript for block %s" % idx))
                    elif actual != recorded:
                        out.append(_finding("HASH_MISMATCH", rel,
                                            "block %s records %s…, file is %s…"
                                            % (idx, str(recorded)[:12], actual[:12])))
        else:
            out.append(_finding("LEDGER_INVALID", "ledger.jsonl",
                                "block %s has unrecognised kind %r" % (idx, kind)))
    return out


def _read_ledger(pack: str):
    """Parse ledger.jsonl if present. Returns (blocks_or_None, findings)."""
    ledger = _furniture_path(pack, "ledger.jsonl")
    if ledger is None:
        return None, [_finding("LEDGER_INVALID", "ledger.jsonl", "ledger path escapes the pack")]
    if not os.path.isfile(ledger):
        return None, [_finding("LEDGER_INVALID", "ledger.jsonl",
                                "ledger.jsonl is missing or not a regular file")]
    if os.path.getsize(ledger) == 0:
        return None, [_finding("LEDGER_INVALID", "ledger.jsonl", "ledger is empty")]
    try:
        LIM.check_ledger_size(os.path.getsize(ledger))
    except LIM.LimitError as exc:
        return None, [_finding("LIMIT", "ledger.jsonl", str(exc))]
    try:
        with open(ledger, encoding="utf-8") as fh:
            blocks = []
            for line in fh:
                if line.strip():
                    LIM.check_block_count(len(blocks) + 1)
                    blocks.append(json.loads(line))
        if not blocks:
            return None, [_finding("LEDGER_INVALID", "ledger.jsonl", "ledger is empty")]
        return blocks, []
    except LIM.LimitError as exc:
        return None, [_finding("LIMIT", "ledger.jsonl", str(exc))]
    except Exception as exc:
        return None, [_finding("LEDGER_INVALID", "ledger.jsonl", "cannot parse: %s" % exc)]


def verify(pack: str, candidates=None, *, trusted_pub_path=None) -> dict:
    findings: list[dict] = []
    checked = 0
    manifest_path = _furniture_path(pack, "manifest.json")
    if manifest_path is None:
        return {"ok": False, "findings": [_finding("MANIFEST_INVALID", "manifest.json", "manifest path escapes the pack")],
                "anchor": None, "checked": 0}
    if not os.path.isfile(manifest_path):
        return {"ok": False, "findings": [_finding("MISSING_MANIFEST", "manifest.json", "no manifest in the pack")],
                "anchor": None, "checked": 0}
    try:
        try:
            LIM.check_artefact_size(os.path.getsize(manifest_path))
        except LIM.LimitError as exc:
            raise ValueError(str(exc)) from exc
        with open(manifest_path, encoding="utf-8") as fh:
            manifest = json.load(fh)
        if not isinstance(manifest, dict):
            raise ValueError("manifest must be a JSON object")
        arts = manifest["artifacts"]
        if not isinstance(arts, list):
            raise ValueError("manifest artifacts must be a list")
        if not arts:
            raise ValueError("manifest artifacts must not be empty")
    except Exception as exc:
        return {"ok": False, "findings": [_finding("MANIFEST_INVALID", "manifest.json", "cannot use manifest: %s" % exc)],
                "anchor": None, "checked": 0}

    listed = set()
    for a in arts:
        if not isinstance(a, dict):
            findings.append(_finding("MANIFEST_INVALID", "manifest.json", "artifact entry is not an object"))
            continue
        rel = a.get("path")
        if not isinstance(rel, str) or not rel:
            findings.append(_finding("MANIFEST_INVALID", "manifest.json", "artifact with no path"))
            continue
        full = _safe_join(pack, rel)
        if full is None:
            findings.append(_finding("MANIFEST_INVALID", rel, "artifact path escapes the pack"))
            continue
        listed.add(_canonical_rel(rel))
        checked += 1
        if not os.path.isfile(full):
            findings.append(_finding("HASH_MISMATCH", rel, "listed in the manifest but absent from the pack"))
        elif os.path.getsize(full) == 0:
            findings.append(_finding("EMPTY_FILE", rel, "listed artifact is zero bytes"))
        else:
            try:
                LIM.check_artefact_size(os.path.getsize(full))
            except LIM.LimitError as exc:
                findings.append(_finding("LIMIT", rel, str(exc)))
                continue
            if not a.get("sha256"):
                findings.append(_finding("ARTIFACT_UNHASHED", rel,
                                         "manifest records no sha256 for this artifact, so its bytes cannot be checked"))
            else:
                actual = _sha(full)
                if actual is None:
                    findings.append(_finding("UNREADABLE", rel, "listed artifact cannot be read"))
                elif actual != a["sha256"]:
                    findings.append(_finding("HASH_MISMATCH", rel, "recorded %s…, file is %s…"
                                             % (str(a["sha256"])[:12], actual[:12])))

    blocks, ledger_findings = _read_ledger(pack)
    findings.extend(ledger_findings)
    referenced = set()
    if blocks is not None:
        for b in blocks:
            if not isinstance(b, dict):
                continue
            kind = b.get("kind", "stage")
            if kind == "stage":
                val = b.get("gate_log_path")
            elif kind == "reproduction":
                val = b.get("transcript_path")
            else:
                continue
            if isinstance(val, str) and val:
                referenced.add(_canonical_rel(val))

    walk_errors: list[dict] = []
    for rel, _full in _walk(pack, walk_errors):
        if rel in listed or rel in FURNITURE:
            continue
        if rel in referenced:
            continue
        findings.append(_finding("EXTRA_FILE", rel, "in the pack but not in the manifest or ledger"))
    findings.extend(walk_errors)

    for name in sorted(FURNITURE):
        full = os.path.join(pack, name)
        if os.path.lexists(full) and _furniture_path(pack, name) is None:
            findings.append(_finding("EXTRA_FILE", name, "furniture path escapes the pack"))

    sig_path = _furniture_path(pack, "manifest.sig")
    if sig_path is None:
        findings.append(_finding("SIGNATURE", "manifest.sig", "signature path escapes the pack"))
    elif not os.path.isfile(sig_path):
        findings.append(_finding("SIGNATURE", "manifest.sig", "the pack is not signed"))
    elif not isinstance(trusted_pub_path, str) or not trusted_pub_path:
        findings.append(_finding("NO_TRUST_ANCHOR", "manifest.sig",
                                 "caller must supply a trusted operator public key to verify the manifest"))
    elif not os.path.isfile(trusted_pub_path):
        findings.append(_finding("NO_TRUST_ANCHOR", "manifest.sig",
                                 "trusted key not found: %s" % trusted_pub_path))
    else:
        try:
            import bubble_sign
            res = bubble_sign.verify_manifest(pack, trusted_pub_path)
            if not res.get("ok"):
                findings.append(_finding("SIGNATURE", "manifest.sig", "; ".join(res.get("reasons") or ["did not verify"])))
        except Exception as exc:
            findings.append(_finding("SIGNATURE", "manifest.sig", "cannot verify: %s" % exc))

    anchor = None
    ledger = _furniture_path(pack, "ledger.jsonl")
    if blocks is not None:
        if ledger is None or not os.path.isfile(ledger):
            findings.append(_finding("LEDGER_INVALID", "ledger.jsonl",
                                     "ledger disappeared or is not a regular file"))
        else:
            if candidates is None:
                candidates = [trusted_pub_path] if isinstance(trusted_pub_path, str) and trusted_pub_path else []
            try:
                import ledger_key
                res = ledger_key.resolve(ledger, candidates)
                anchor = res.get("anchor")
                if not res.get("verified"):
                    findings.append(_finding("NO_KEY", "ledger.jsonl", res.get("reason", "no candidate key verifies")))
            except Exception as exc:
                anchor = None
                findings.append(_finding("LEDGER_INVALID", "ledger.jsonl", "key resolution failed: %s" % exc))
            findings.extend(check_blocks(pack, blocks))

    return {"ok": not findings, "findings": findings, "anchor": anchor, "checked": checked}


def _ledger_blocks(pack: str) -> int:
    """Lines a reader would count as ledger blocks — the number the pack claims to carry."""
    ledger = _furniture_path(pack, "ledger.jsonl")
    if ledger is None or not os.path.isfile(ledger):
        return 0
    try:
        LIM.check_ledger_size(os.path.getsize(ledger))
        with open(ledger, encoding="utf-8") as fh:
            return sum(1 for line in fh if line.strip())
    except (OSError, UnicodeDecodeError, LIM.LimitError):
        return 0


def main(argv) -> int:
    args = list(argv)
    as_json = "--json" in args
    if as_json:
        args.remove("--json")
    trusted_path = None
    if "--key" in args:
        i = args.index("--key")
        if i + 1 >= len(args):
            print("usage: pack_verify.py <pack_dir> --key <trusted_pub.pem> [--json]")
            return 2
        trusted_path = args[i + 1]
        del args[i:i + 2]
    if len(args) != 1 or not trusted_path:
        print("usage: pack_verify.py <pack_dir> --key <trusted_pub.pem> [--json]")
        return 2
    pack = args[0]
    if not os.path.isdir(pack):
        print("not a directory: %s" % pack)
        return 2
    r = verify(pack, trusted_pub_path=trusted_path)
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
             ", ledger anchor %s" % os.path.basename(r["anchor"]) if r["anchor"] else ""))
    return 0 if r["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
