class DiagnoseError(ValueError):
    """Raised when the diagnostic cannot be performed (e.g., missing root)."""
    pass


import os
import ast
from typing import Dict, List, Set


def _list_py_files(root: str) -> List[str]:
    """Return all .py files in the directory (non‑recursive)."""
    try:
        entries = os.listdir(root)
    except Exception as exc:
        raise DiagnoseError(f"cannot list directory {root!r}: {exc}") from exc

    return [name for name in entries if name.endswith(".py")]


def _is_test_file(name: str) -> bool:
    """A test file is any .py file whose basename starts with 'test_'."""
    return name.startswith("test_") and name.endswith(".py")


def _parse_imports(file_path: str) -> Set[str]:
    """
    Parse a Python file and return the set of top‑level module names it imports.
    Only absolute imports are considered; relative imports are ignored.
    """
    try:
        with open(file_path, "r", encoding="utf-8") as f:
            source = f.read()
    except Exception as exc:
        # If a file cannot be read, treat it as importing nothing.
        return set()

    try:
        tree = ast.parse(source, filename=file_path)
    except SyntaxError:
        # Invalid syntax – treat as importing nothing.
        return set()

    imported: Set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".", 1)[0]
                imported.add(top)
        elif isinstance(node, ast.ImportFrom):
            # Skip relative imports (node.level > 0) and empty module names.
            if node.level != 0 or not node.module:
                continue
            top = node.module.split(".", 1)[0]
            imported.add(top)
    return imported


def inventory(root: str) -> Dict[str, object]:
    """
    Analyse a directory tree and return a dictionary describing the Python
    modules it contains.

    The dictionary has the keys:
        - "modules": sorted list of non‑test *.py files.
        - "wired":   modules imported by at least one non‑test module.
        - "inert":   modules imported only by test files.
        - "untested": modules that are not imported anywhere.
        - "tests":   number of test files found.
    """
    if not os.path.isdir(root):
        raise DiagnoseError(f"root directory does not exist: {root!r}")

    py_files = _list_py_files(root)

    # Separate test files from regular modules.
    test_files = [name for name in py_files if _is_test_file(name)]
    module_files = [name for name in py_files if not _is_test_file(name)]

    # Sort module list as required.
    modules = sorted(module_files)

    # Mapping from module name (without .py) to its filename.
    name_to_file = {os.path.splitext(fname)[0]: fname for fname in modules}

    # Build a reverse‑lookup: for each module, which files import it.
    importers: Dict[str, Set[str]] = {fname: set() for fname in modules}

    # Examine every .py file (including tests) for imports.
    for fname in py_files:
        full_path = os.path.join(root, fname)
        imported_names = _parse_imports(full_path)

        for imported in imported_names:
            if imported in name_to_file:
                target_file = name_to_file[imported]
                importers[target_file].add(fname)

    wired: List[str] = []
    inert: List[str] = []
    untested: List[str] = []

    for mod in modules:
        callers = importers.get(mod, set())
        # Determine if any caller is a non‑test module.
        non_test_callers = {c for c in callers if not _is_test_file(c)}
        test_callers = {c for c in callers if _is_test_file(c)}

        if non_test_callers:
            wired.append(mod)
        elif test_callers:
            inert.append(mod)
        else:
            untested.append(mod)

    # Ensure deterministic ordering.
    wired.sort()
    inert.sort()
    untested.sort()

    return {
        "modules": modules,
        "wired": wired,
        "inert": inert,
        "untested": untested,
        "tests": len(test_files),
    }


def report(root: str) -> Dict[str, object]:
    """
    Produce a diagnostic report for the given root directory.

    The report contains:
        - "inventory": the raw inventory dictionary.
        - "claims": an integer (total number of modules).
        - "generated_by": a short identifier of this tool.
        - "findings": a list of human‑readable strings describing inert and
          untested modules.
    """
    inv = inventory(root)

    findings: List[str] = []

    for mod in inv["inert"]:
        findings.append(f"Module {mod} is only imported by its test suite.")

    for mod in inv["untested"]:
        findings.append(f"Module {mod} is not imported anywhere in the code base.")

    # Ensure there is at least one finding; if none, add a generic note.
    if not findings:
        findings.append("All modules are wired; no inert or untested modules detected.")

    report_dict: Dict[str, object] = {
        "inventory": inv,
        "claims": len(inv["modules"]),
        "generated_by": "diagnose.py",
        "findings": findings,
    }

    return report_dict
