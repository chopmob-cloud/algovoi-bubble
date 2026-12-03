import argparse
import ast
import json
import os
import sys
import importlib.metadata
from importlib.metadata import PackageNotFoundError

HOST_PROVIDED = ("proxmox_connectivity",)


def parse_lock(path):
    """
    Parse a pip-compile style requirements.lock file.

    Returns:
        dict: {
            name (lowercase): {
                "version": str,
                "hashes": [hex strings],
            },
            ...
        }
    """
    pins = {}
    if not os.path.isfile(path):
        return pins

    with open(path, encoding="utf-8") as fh:
        lines = fh.readlines()

    buffer = ""
    for raw in lines:
        line = raw.rstrip("\n")
        stripped = line.strip()
        # ignore comments and blank lines
        if not stripped or stripped.startswith("#"):
            continue

        # handle line continuation
        if line.rstrip().endswith("\\"):
            # remove the trailing backslash and any surrounding whitespace
            line = line.rstrip()
            line = line[:-1].rstrip()
            buffer += line + " "
            continue
        else:
            buffer += line

        # now buffer holds a full entry
        parts = buffer.split()
        if not parts:
            buffer = ""
            continue

        # first part is name==version
        name_version = parts[0]
        if "==" not in name_version:
            # malformed entry; skip
            buffer = ""
            continue
        name, version = name_version.split("==", 1)
        name = name.lower()
        hashes = []
        for token in parts[1:]:
            if token.startswith("--hash=sha256:"):
                digest = token.split(":", 1)[1].lower()
                hashes.append(digest)
        pins[name] = {"version": version, "hashes": hashes}
        buffer = ""

    return pins


def _iter_py_files(root):
    """Yield absolute paths of .py files in root/*.py and root/sats/*.py (non‑recursive)."""
    # top‑level .py files
    for entry in os.listdir(root):
        if entry.endswith(".py"):
            full = os.path.join(root, entry)
            if os.path.isfile(full):
                yield full
    # sats/*.py
    sats_dir = os.path.join(root, "sats")
    if os.path.isdir(sats_dir):
        for entry in os.listdir(sats_dir):
            if entry.endswith(".py"):
                full = os.path.join(sats_dir, entry)
                if os.path.isfile(full):
                    yield full


def declared_imports(root):
    """
    Scan Python files and return a set of top‑level imported module names,
    filtered according to the specification.
    """
    imports = set()
    stdlib = getattr(sys, "stdlib_module_names", set())

    for path in _iter_py_files(root):
        try:
            with open(path, encoding="utf-8") as fh:
                source = fh.read()
            tree = ast.parse(source, filename=path)
        except SyntaxError:
            # unparsable files are ignored here; audit will record them.
            continue

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".", 1)[0]
                    imports.add(top)
            elif isinstance(node, ast.ImportFrom):
                if node.level != 0 or not node.module:
                    continue
                top = node.module.split(".", 1)[0]
                imports.add(top)

    filtered = set()
    for name in imports:
        lname = name.lower()
        if not lname or lname.startswith("_"):
            continue
        if lname in stdlib:
            continue
        # check if module exists as a file or package inside the tree
        if os.path.isfile(os.path.join(root, f"{lname}.py")):
            continue
        if os.path.isfile(os.path.join(root, "sats", f"{lname}.py")):
            continue
        if os.path.isdir(os.path.join(root, lname)):
            continue
        filtered.add(lname)

    return filtered


def audit(lock_path, root):
    """
    Perform the audit as described in the specification.
    Returns a dict with the required keys.
    """
    pins = parse_lock(lock_path)

    # pinned dict for report
    pinned_report = {name: info["version"] for name, info in pins.items()}

    # hashless entries
    hashless = sorted([name for name, info in pins.items() if not info.get("hashes")])

    # declared imports
    declared = declared_imports(root)

    # host provided handling
    host_provided = sorted([name for name in declared if name in HOST_PROVIDED])

    # unpinned (excluding host provided)
    unpinned = sorted([name for name in declared if name not in pins and name not in HOST_PROVIDED])

    # missing and version mismatches
    missing = []
    version_mismatch = []
    for name, info in pins.items():
        try:
            installed_version = importlib.metadata.version(name)
        except PackageNotFoundError:
            missing.append(name)
            continue
        if installed_version != info["version"]:
            version_mismatch.append(
                {"name": name, "locked": info["version"], "installed": installed_version}
            )

    # unparsable files detection
    unparsable = []
    for path in _iter_py_files(root):
        try:
            with open(path, encoding="utf-8") as fh:
                source = fh.read()
            ast.parse(source, filename=path)
        except SyntaxError:
            unparsable.append(path)

    ok = not (unpinned or missing or version_mismatch or hashless or unparsable)

    report = {
        "ok": ok,
        "pinned": pinned_report,
        "unpinned": unpinned,
        "missing": sorted(missing),
        "version_mismatch": version_mismatch,
        "hashless": hashless,
        "unparsable": sorted(unparsable),
        "host_provided": host_provided,
    }
    return report


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lock", default="requirements.lock")
    parser.add_argument("--root", default=".")
    args = parser.parse_args()

    report = audit(lock_path=args.lock, root=args.root)
    json.dump(report, sys.stdout, sort_keys=True)
    sys.stdout.write("\n")
    sys.exit(0 if report["ok"] else 1)


if __name__ == "__main__":
    main()
