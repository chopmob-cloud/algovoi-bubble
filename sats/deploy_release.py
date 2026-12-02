"""Build, verify, install and roll back a release of this tree.

A release is deterministic: the same tree produces the same archive bytes and the same sha256, so a
hash can be quoted in a report and checked later. Integrity is carried inside the archive
(`MANIFEST.json`), so an archive altered after the fact is refused at install time rather than
unpacked.

    python deploy_release.py build    --root . --out releases [--name dot239] [--dry-run]
    python deploy_release.py verify   --archive PATH
    python deploy_release.py install  --archive PATH --target DIR [--dry-run]
    python deploy_release.py rollback --target DIR
    python deploy_release.py status   --target DIR
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import sys
import zipfile

import safe_extract

MANIFEST_NAME = "MANIFEST.json"
DEFAULT_INCLUDE = ("sats", "docs")
EXCLUDE_DIRS = {"__pycache__", ".git", ".pytest_cache", "logs"}   # runtime evidence is not shipped
EXCLUDE_SUFFIX = (".pyc", ".pyo")
STAMP = (1980, 1, 1, 0, 0, 0)          # fixed: zip metadata must not vary between builds


def _sha(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def manifest(root: str, include=DEFAULT_INCLUDE) -> dict:
    files = []
    for top in include:
        start = os.path.join(root, top)
        if not os.path.isdir(start):
            continue
        for dirpath, dirnames, filenames in os.walk(start):
            dirnames[:] = sorted(d for d in dirnames if d not in EXCLUDE_DIRS)
            for name in sorted(filenames):
                if name.endswith(EXCLUDE_SUFFIX) or name in EXCLUDE_DIRS:
                    continue
                full = os.path.join(dirpath, name)
                rel = os.path.relpath(full, root).replace(os.sep, "/")
                files.append({"path": rel, "bytes": os.path.getsize(full), "sha256": _sha(full)})
    files.sort(key=lambda f: f["path"])
    root_hash = hashlib.sha256("".join("%s:%s\n" % (f["path"], f["sha256"]) for f in files).encode()).hexdigest()
    return {"files": files, "count": len(files), "root_hash": root_hash}


def build(root: str, out_dir: str, name: str = "dot239", include=DEFAULT_INCLUDE, dry_run: bool = False) -> dict:
    m = manifest(root, include)
    archive = os.path.join(out_dir, "%s-%s.zip" % (name, m["root_hash"][:8]))
    if dry_run:
        return {"archive": archive, "root_hash": m["root_hash"], "files": m["count"], "sha256": None,
                "dry_run": True}
    os.makedirs(out_dir, exist_ok=True)
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_STORED) as z:
        info = zipfile.ZipInfo(MANIFEST_NAME, date_time=STAMP)
        info.external_attr = 0o644 << 16
        z.writestr(info, json.dumps(m, indent=2, sort_keys=True))
        for f in m["files"]:
            info = zipfile.ZipInfo(f["path"], date_time=STAMP)
            info.external_attr = 0o644 << 16
            z.writestr(info, open(os.path.join(root, f["path"]), "rb").read())
    return {"archive": archive, "root_hash": m["root_hash"], "files": m["count"], "sha256": _sha(archive),
            "dry_run": False}


def verify_archive(path: str) -> dict:
    if not os.path.isfile(path):
        return {"ok": False, "reason": "no such archive: %s" % path, "root_hash": None, "files": 0}
    try:
        return _verify_archive(path)
    except (zipfile.BadZipFile, OSError, ValueError) as exc:
        # A corrupted archive must come back as a refusal with a reason, never as a traceback:
        # an exception here would crash the installer halfway through its decision.
        return {"ok": False, "reason": "archive cannot be read: %s" % exc, "root_hash": None, "files": 0}


def _verify_archive(path: str) -> dict:
    with zipfile.ZipFile(path) as z:
        try:
            m = json.loads(z.read(MANIFEST_NAME))
        except KeyError:
            return {"ok": False, "reason": "archive carries no %s" % MANIFEST_NAME, "root_hash": None, "files": 0}
        bad = []
        for f in m["files"]:
            try:
                data = z.read(f["path"])
            except KeyError:
                bad.append("%s missing" % f["path"])
                continue
            if hashlib.sha256(data).hexdigest() != f["sha256"]:
                bad.append("%s altered" % f["path"])
        recomputed = hashlib.sha256(
            "".join("%s:%s\n" % (f["path"], f["sha256"]) for f in m["files"]).encode()).hexdigest()
        if recomputed != m["root_hash"]:
            bad.append("manifest root_hash does not cover its own entries")
    return {"ok": not bad, "reason": "; ".join(bad) if bad else None,
            "root_hash": m["root_hash"], "files": len(m["files"])}


def smoke(dest: str) -> dict:
    """Prove the extracted tree runs before it is pointed at.

    Hash equality says the bytes are the ones that were built; it says nothing about whether they can
    be imported. `sats/seal_process.py` shipped for weeks with an unterminated string precisely because
    nothing ever tried to open it.
    """
    checks = []
    sats = os.path.join(dest, "sats")
    where = "sats" if os.path.isdir(sats) else "."
    checks.append(_run("compiles", [sys.executable, "-m", "compileall", "-q", where], dest, 0))
    cli = os.path.join(sats, "stage_manifest.py")
    if os.path.isfile(cli):
        checks.append(_run("cli usage", [sys.executable, cli], dest, 2))
    return {"ok": all(c["ok"] for c in checks), "checks": checks, "skipped": False}


def _run(name: str, argv, cwd: str, expect: int) -> dict:
    import subprocess
    try:
        p = subprocess.run(argv, cwd=cwd, capture_output=True, text=True, timeout=300)
    except (OSError, subprocess.SubprocessError) as exc:
        return {"name": name, "ok": False, "rc": None, "tail": "could not run: %s" % exc}
    tail = ((p.stdout or "") + (p.stderr or "")).strip().splitlines()
    return {"name": name, "ok": p.returncode == expect, "rc": p.returncode,
            "tail": tail[-1][:120] if tail else ""}


def install(archive: str, target: str, dry_run: bool = False) -> dict:
    v = verify_archive(archive)
    if not v["ok"]:
        return {"ok": False, "reason": "refused: %s" % v["reason"], "installed_at": None, "previous": None}
    releases = os.path.join(target, "releases")
    dest = os.path.join(releases, v["root_hash"][:8])
    current = os.path.join(target, "CURRENT")
    previous = os.path.join(target, "PREVIOUS")
    prev = open(current, encoding="utf-8").read().strip() if os.path.isfile(current) else None
    if dry_run:
        return {"ok": True, "installed_at": dest, "previous": prev, "dry_run": True}
    target_existed = os.path.isdir(target)
    os.makedirs(releases, exist_ok=True)
    if os.path.isdir(dest):
        shutil.rmtree(dest)
    tmp = dest + ".partial"
    # extractall writes whatever path a member names; the extractor refuses escapes, links,
    # duplicate names and anything resolving outside tmp, before a byte is written.
    ex = safe_extract.safe_extract(archive, tmp)
    if not ex["ok"]:
        shutil.rmtree(tmp, ignore_errors=True)
        if not target_existed:
            # A refusal must leave no trace: not the staging directory, not the target shell we
            # created to hold it. Same rule the smoke failure already follows.
            shutil.rmtree(target, ignore_errors=True)
        detail = ", ".join("%s:%s" % (r["member"], r["reason"]) for r in ex["refused"][:3])
        return {"ok": False, "reason": "archive refused: %s%s" % (ex["reason"], (" [%s]" % detail) if detail else ""),
                "installed_at": None, "previous": prev}
    os.remove(os.path.join(tmp, MANIFEST_NAME))
    # Verify what landed, not what we believe we extracted: a truncated or filtered write shows up
    # here and nowhere else.
    with zipfile.ZipFile(archive) as z:
        mf = json.loads(z.read(MANIFEST_NAME))
    wrong = [f["path"] for f in mf["files"]
             if not os.path.isfile(os.path.join(tmp, f["path"]))
             or _sha(os.path.join(tmp, f["path"])) != f["sha256"]]
    if wrong:
        shutil.rmtree(tmp, ignore_errors=True)
        return {"ok": False, "reason": "installed tree does not match the manifest: %s" % ", ".join(wrong[:3]),
                "installed_at": None, "previous": prev}
    sm = smoke(tmp)
    if not sm["ok"]:
        bad = ", ".join("%s rc=%s %s" % (c["name"], c["rc"], c["tail"]) for c in sm["checks"] if not c["ok"])
        shutil.rmtree(tmp, ignore_errors=True)
        if not target_existed:
            shutil.rmtree(target, ignore_errors=True)
        return {"ok": False, "reason": "installed tree failed its smoke test: %s" % bad,
                "installed_at": None, "previous": prev, "smoke": sm}
    os.replace(tmp, dest)
    if prev and prev != dest:
        with open(previous, "w", encoding="utf-8") as fh:
            fh.write(prev + "\n")
    with open(current + ".new", "w", encoding="utf-8") as fh:
        fh.write(dest + "\n")
    os.replace(current + ".new", current)
    return {"ok": True, "installed_at": dest, "previous": prev, "dry_run": False, "smoke": sm}


def rollback(target: str) -> dict:
    current = os.path.join(target, "CURRENT")
    previous = os.path.join(target, "PREVIOUS")
    if not os.path.isfile(previous):
        return {"ok": False, "reason": "no previous release to roll back to", "now_at": None}
    prev = open(previous, encoding="utf-8").read().strip()
    if not os.path.isdir(prev):
        return {"ok": False, "reason": "previous release is missing: %s" % prev, "now_at": None}
    now = open(current, encoding="utf-8").read().strip() if os.path.isfile(current) else None
    with open(current + ".new", "w", encoding="utf-8") as fh:
        fh.write(prev + "\n")
    os.replace(current + ".new", current)
    os.remove(previous)
    return {"ok": True, "now_at": prev, "rolled_back_from": now}


def _arg(args, flag, default=None):
    return args[args.index(flag) + 1] if flag in args and args.index(flag) + 1 < len(args) else default


def main(argv=None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if not args or args[0] in ("-h", "--help"):
        print(__doc__.strip().splitlines()[0])
        return 2
    cmd, rest = args[0], args[1:]
    dry = "--dry-run" in rest
    if cmd == "build":
        root = _arg(rest, "--root", ".")
        out = _arg(rest, "--out", "releases")
        name = _arg(rest, "--name", "dot239")
        if not os.path.isdir(root):
            print("no such directory: %s" % root)
            return 2
        r = build(root, out, name, dry_run=dry)
        print(json.dumps(r, indent=2, sort_keys=True))
        return 0
    if cmd == "verify":
        a = _arg(rest, "--archive")
        if not a:
            print("usage: deploy_release.py verify --archive PATH")
            return 2
        r = verify_archive(a)
        print(json.dumps(r, indent=2, sort_keys=True))
        return 0 if r["ok"] else 1
    if cmd == "install":
        a, t = _arg(rest, "--archive"), _arg(rest, "--target")
        if not a or not t:
            print("usage: deploy_release.py install --archive PATH --target DIR")
            return 2
        r = install(a, t, dry_run=dry)
        print(json.dumps(r, indent=2, sort_keys=True))
        return 0 if r["ok"] else 1
    if cmd == "rollback":
        t = _arg(rest, "--target")
        if not t:
            print("usage: deploy_release.py rollback --target DIR")
            return 2
        r = rollback(t)
        print(json.dumps(r, indent=2, sort_keys=True))
        return 0 if r["ok"] else 1
    if cmd == "status":
        t = _arg(rest, "--target")
        if not t:
            print("usage: deploy_release.py status --target DIR")
            return 2
        cur = os.path.join(t, "CURRENT")
        prev = os.path.join(t, "PREVIOUS")
        print(json.dumps({"current": open(cur).read().strip() if os.path.isfile(cur) else None,
                          "previous": open(prev).read().strip() if os.path.isfile(prev) else None},
                         indent=2, sort_keys=True))
        return 0
    print("unknown command: %s" % cmd)
    return 2


if __name__ == "__main__":
    sys.exit(main())
