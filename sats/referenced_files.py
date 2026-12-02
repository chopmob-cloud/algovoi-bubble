import glob
import json
import os
import sys
import re
from collections import defaultdict
from typing import List, Dict, Any

# Allowed file extensions (case‑insensitive)
_EXTENSIONS = {
    ".py", ".md", ".json", ".jsonl", ".pem", ".log",
    ".txt", ".yaml", ".yml", ".sh", ".cmd",
}


def _build_file_maps(root: str):
    """
    Walk *root* and build two lookup tables:
    * rel_map: lower‑cased relative path (with forward slashes) → absolute path
    * base_map: lower‑cased basename → list of absolute paths having that basename
    """
    rel_map: Dict[str, str] = {}
    base_map: Dict[str, List[str]] = defaultdict(list)

    for dirpath, _, filenames in os.walk(root):
        for fname in filenames:
            full_path = os.path.join(dirpath, fname)
            rel_path = os.path.relpath(full_path, root)
            rel_path_norm = rel_path.replace(os.sep, "/")
            rel_map[rel_path_norm.lower()] = full_path
            base_map[fname.lower()].append(full_path)

    return rel_map, base_map


def _extract_citations(text: str) -> List[str]:
    """
    Return a list of tokens that look like file names with one of the allowed extensions.
    Tokens may appear inside back‑ticks or plain text.
    """
    # Build a regex that matches a word containing a dot‑extension from the allowed set.
    # Accept path separators / or \ and hyphens/underscores.
    ext_pattern = "|".join(ext.lstrip(".") for ext in _EXTENSIONS)
    # The pattern captures sequences that may include directories, dots, hyphens, underscores.
    pattern = re.compile(
        rf"\b[\w./\\-]+\.(?:{ext_pattern})\b",
        re.IGNORECASE,
    )
    return pattern.findall(text)


def _normalize_token(token: str) -> str:
    """
    Normalise a citation token for lookup:
    * Convert backslashes to forward slashes.
    * Strip a leading "./" or ".\" if present.
    * Lower‑case for case‑insensitive matching.
    """
    token = token.replace("\\", "/")
    if token.startswith("./"):
        token = token[2:]
    elif token.startswith(".\\"):
        token = token[2:]
    return token.lower()


def load_exceptions(path: str) -> set:
    """Names a document may cite without shipping them: a `| name | reason |` table, nothing else.

    Silence is not an exception. A name is excused only when a row states why it is absent, so the
    bundle can show a buyer the difference between "we forgot" and "this tool is not in the bundle".
    """
    allowed = set()
    try:
        lines = open(path, "r", encoding="utf-8", errors="replace").read().splitlines()
    except OSError:
        return allowed
    for line in lines:
        line = line.strip()
        if not line.startswith("|"):
            continue
        cells = [c.strip().strip("`") for c in line.strip("|").split("|")]
        if not cells or not cells[0]:
            continue
        if cells[0].lower() == "name" or set(cells[0]) <= set("-: "):
            continue
        if len(cells) > 1 and cells[1]:
            allowed.add(cells[0])
    return allowed


def scan(root: str, docs: List[str], exceptions=None) -> Dict[str, Any]:
    """
    Scan *docs* for citations, resolve them against *root* and return a report.

    The report dict contains:
        "cited"   – mapping token → list of document paths that cite it
        "missing" – list of tokens that could not be resolved (unique)
        "present" – count of distinct tokens that were successfully resolved
    """
    rel_map, base_map = _build_file_maps(root)
    # Windows paths are case-insensitive and docs are written by hand: compare case-folded, or a
    # citation of `Bubble/run_nightly.cmd` reports the file as missing while it sits in the tree.
    rel_fold = {k.lower(): v for k, v in rel_map.items()}
    base_fold = {k.lower(): v for k, v in base_map.items()}

    cited: Dict[str, List[str]] = defaultdict(list)

    # Gather citations per document
    for doc_path in docs:
        try:
            with open(doc_path, "r", encoding="utf-8") as fh:
                content = fh.read()
        except OSError:
            raise

        tokens = _extract_citations(content)
        for token in tokens:
            # Record the document for this token (avoid duplicate entries per doc)
            if doc_path not in cited[token]:
                cited[token].append(doc_path)

    missing_set = set()
    present_set = set()

    for token in cited.keys():
        norm = _normalize_token(token)

        resolved = False
        # 1. Exact relative path under root
        if norm.lower() in rel_fold:
            resolved = True
        else:
            # 2. Basename lookup (case-insensitive)
            base = os.path.basename(norm).lower()
            if base in base_fold:
                resolved = True

        if resolved:
            present_set.add(token)
        else:
            missing_set.add(token)

    allowed = {str(a).lower() for a in (exceptions or ())}
    excused = {t for t in missing_set
               if t.lower() in allowed or os.path.basename(_normalize_token(t)).lower() in allowed}

    result = {
        "cited": dict(cited),
        "missing": sorted(missing_set - excused),
        "present": len(present_set),
        "excepted": sorted(excused),
    }
    return result


def main(argv: List[str]) -> int:
    """
    CLI entry point.

    *argv* is expected to be ``[root, doc1, doc2, ...]``.
    Prints each missing token together with the documents that cite it,
    followed by a one‑line summary. Returns ``1`` if anything is missing,
    otherwise ``0``.
    """
    args = list(argv or ())
    as_json = "--json" in args
    args = [a for a in args if a != "--json"]
    exceptions = set()
    exceptions_path = None
    if "--exceptions" in args:
        i = args.index("--exceptions")
        if i + 1 >= len(args):
            print("Usage: referenced_files.py [--exceptions FILE] [--json] <root> <doc> [<doc> ...]")
            return 1
        exceptions_path = args[i + 1]
        exceptions = load_exceptions(exceptions_path)
        args = args[:i] + args[i + 2:]

    if len(args) < 2:
        print("Usage: referenced_files.py [--exceptions FILE] [--json] <root> <doc> [<doc> ...]")
        return 1

    # A shell that does not expand (or a caller passing argv directly) hands us "docs/*.md" as a
    # literal name. Opening it fails, the doc is skipped, and the check reports a clean zero that
    # measured nothing — the exact failure this repository keeps finding. Expand here and refuse a
    # pattern that matches nothing.
    expanded: List[str] = []
    for token in args[1:]:
        if any(ch in token for ch in "*?["):
            hits = sorted(glob.glob(token))
            if not hits:
                print(f"glob matched nothing: {token}")
                return 2
            expanded.extend(hits)
        else:
            expanded.append(token)
    args = [args[0]] + expanded
    if len(args) < 2:
        print("no documents to check")
        return 2

    root = args[0]
    # The exceptions file explains absences; it is not itself a subject of the check, or its own
    # disposition column would accuse it of citing files it is describing.
    docs = [d for d in args[1:]
            if exceptions_path is None or os.path.normcase(os.path.abspath(d)) != os.path.normcase(os.path.abspath(exceptions_path))]

    report = scan(root, docs, exceptions)

    if as_json:
        # Same verdict, machine-readable: the release report counts this check like the others.
        print(json.dumps({"ok": not report["missing"],
                          "counts": {"present": report["present"],
                                     "missing": len(report["missing"]),
                                     "excepted": len(report.get("excepted", []))},
                          "missing": report["missing"]}, indent=2, sort_keys=True))
        return 1 if report["missing"] else 0

    for token in report["missing"]:
        citing_docs = ", ".join(os.path.basename(p) for p in report["cited"].get(token, []))
        print(f"{token}: {citing_docs}")

    print(
        f"Present: {report['present']}, Missing: {len(report['missing'])}, "
        f"Excepted: {len(report.get('excepted', []))}"
    )

    return 1 if report["missing"] else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
